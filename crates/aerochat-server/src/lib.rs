//! AeroChat 零知识密文中继服务端：双栈 QUIC (UDP) + 抗量子加密 TCP-Mux、在线设备感知与有界内存密文补发

use aerochat_proto::crypto::{random_hex, verify_auth_mac};
use aerochat_proto::frame::{read_frame, write_frame};
use aerochat_proto::mux::{AeroConn, TcpMuxSession};
use aerochat_proto::tls::{build_server_config, generate_self_signed_cert};
use aerochat_proto::types::{ControlMessage, EncryptedEnvelope, OnlinePeer, PROTOCOL_VERSION};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// 内存密文缓存最大条数（仅驻留内存不落盘，防止小内存 VPS OOM）
pub const MAX_BACKLOG_COUNT: usize = 40;
/// 内存密文缓存总 ciphertext_b64 字节上限（24 MiB）
pub const MAX_BACKLOG_BYTES: usize = 24 * 1024 * 1024;
/// 实时语音通话单包 Base64 长度上限（单个 16 kHz PCM 帧通常约 2–4 KiB，防止超大包滥用广播）
pub const MAX_CALL_OP_PAYLOAD_B64_LEN: usize = 96 * 1024;

/// 服务端启动配置
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// 主控与密文中继监听地址（同时监听 UDP QUIC 与同端口加密 TCP-Mux，默认 0.0.0.0:7553）
    pub bind_addr: SocketAddr,
    /// 可选 Web 网页版与 WebSocket 监听地址（None 时自动绑定为 bind_addr 端口 +1，如 0.0.0.0:7554；若 bind_addr 为 0 则自动分配端口）
    pub web_bind_addr: Option<SocketAddr>,
    /// 共享认证令牌（绝不明文传输，仅用于防重放 HMAC-SHA256 认证与 TCP-Mux 传输密钥派生）
    pub token: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 7553),
            web_bind_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 7554)),
            token: "aerochat-change-me".to_string(),
        }
    }
}

/// 服务端运行句柄（提供实际绑定地址、自签名证书指纹及优雅关闭能力）
pub struct ServerHandle {
    pub quic_addr: SocketAddr,
    pub tcp_mux_addr: SocketAddr,
    pub web_addr: SocketAddr,
    pub cert_fingerprint: String,
    shutdown: CancellationToken,
}

impl ServerHandle {
    /// 优雅关闭服务端及全部客户端会话
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// 等待直至服务端收到关闭信号
    pub async fn wait_shutdown(&self) {
        self.shutdown.cancelled().await;
    }
}

/// 服务端全局共享状态（完全零知识：不持有任何房间密钥，仅转发和缓存随机密文信封）
struct ServerState {
    config: ServerConfig,
    /// 在线成员表（session_id -> OnlinePeer）
    online_peers: DashMap<String, OnlinePeer>,
    /// 在线客户端控制信道（session_id -> mpsc::Sender<ControlMessage>）
    chat_clients: DashMap<String, mpsc::Sender<ControlMessage>>,
    /// 有界内存密文缓存（严格限制 <= 40 条且总 ciphertext_b64 体积 <= 24 MiB）
    backlog: RwLock<VecDeque<EncryptedEnvelope>>,
    /// 限时短邀请票据表（short_ticket -> expires_at_ms），超时自动失效且不暴露主令牌
    invite_tickets: DashMap<String, i64>,
    shutdown: CancellationToken,
}

/// 认证身份级别：仅主令牌拥有者（房主）可签发新的 5 分钟短邀请票据
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthRole {
    Owner,
    GuestTicket,
}

impl ServerState {
    /// 将新密文信封写入有界内存缓存，严格控制条数与总字节上限防止小内存 VPS OOM
    async fn cache_envelope(&self, envelope: EncryptedEnvelope) {
        let incoming_bytes = envelope.ciphertext_b64.len();
        if incoming_bytes > MAX_BACKLOG_BYTES {
            warn!(
                msg_id = %envelope.msg_id,
                bytes = incoming_bytes,
                "单条密文体积超过缓存总上限，跳过缓存仅即时广播"
            );
            return;
        }

        let mut backlog = self.backlog.write().await;
        // 避免重复缓存相同 msg_id
        if backlog.iter().any(|e| e.msg_id == envelope.msg_id) {
            return;
        }

        let mut total_bytes: usize = backlog.iter().map(|e| e.ciphertext_b64.len()).sum();
        while backlog.len() >= MAX_BACKLOG_COUNT || total_bytes + incoming_bytes > MAX_BACKLOG_BYTES
        {
            if let Some(evicted) = backlog.pop_front() {
                total_bytes = total_bytes.saturating_sub(evicted.ciphertext_b64.len());
            } else {
                break;
            }
        }
        backlog.push_back(envelope);
    }

    /// 构造当前在线成员列表快照（按 client_id 去重并按上线时间排序）并向全体在线客户端广播
    fn broadcast_presence(&self) {
        let mut by_client: HashMap<String, OnlinePeer> = HashMap::new();
        for entry in self.online_peers.iter() {
            let peer = entry.value().clone();
            match by_client.get(&peer.client_id) {
                Some(existing) if existing.connected_at_ms > peer.connected_at_ms => {}
                _ => {
                    by_client.insert(peer.client_id.clone(), peer);
                }
            }
        }

        let mut peers: Vec<OnlinePeer> = by_client.into_values().collect();
        peers.sort_by(|a, b| {
            a.connected_at_ms
                .cmp(&b.connected_at_ms)
                .then_with(|| a.client_id.cmp(&b.client_id))
        });

        let msg = ControlMessage::PresenceList { peers };
        for client in self.chat_clients.iter() {
            let _ = client.value().try_send(msg.clone());
        }
    }

    /// 将密文信封向除发送方外的全部在线客户端盲广播
    fn broadcast_envelope(&self, sender_session_id: &str, envelope: EncryptedEnvelope) {
        let msg = ControlMessage::Envelope { envelope };
        for client in self.chat_clients.iter() {
            if client.key() != sender_session_id {
                let _ = client.value().try_send(msg.clone());
            }
        }
    }

    /// 将实时语音通话密文数据包向除发送方外的全部在线客户端盲广播（不写入 backlog）
    fn broadcast_call_op(&self, sender_session_id: &str, room_hash: String, payload_b64: String) {
        let msg = ControlMessage::CallOp {
            room_hash,
            payload_b64,
        };
        for client in self.chat_clients.iter() {
            if client.key() != sender_session_id {
                let _ = client.value().try_send(msg.clone());
            }
        }
    }

    /// 清理已过期的限时短票据
    fn prune_expired_tickets(&self) {
        let now_ms = Utc::now().timestamp_millis();
        self.invite_tickets.retain(|_, exp| *exp > now_ms);
    }

    /// 签发一个易读 11 位限时短邀请票据（形如 tk_a7x3m9p2，默认 300 秒有效，上限 3600 秒）
    fn issue_invite_ticket(&self, ttl_secs: u64) -> (String, i64) {
        self.prune_expired_tickets();
        let clamped_ttl = ttl_secs.clamp(30, 3600);
        let short = &random_hex(4); // 8 位十六进制随机短码
        let ticket = format!("tk_{}", short);
        let expires_at_ms = Utc::now().timestamp_millis() + (clamped_ttl as i64) * 1000;
        self.invite_tickets.insert(ticket.clone(), expires_at_ms);
        (ticket, expires_at_ms)
    }

    /// 校验客户端 HMAC 响应：优先匹配永久主令牌（Owner），其次匹配未过期的 5 分钟短票据（GuestTicket）
    fn verify_client_auth(
        &self,
        nonce: &str,
        client_id: &str,
        timestamp: i64,
        mac_hex: &str,
    ) -> Option<AuthRole> {
        let now_secs = Utc::now().timestamp();
        if verify_auth_mac(
            &self.config.token,
            nonce,
            client_id,
            timestamp,
            now_secs,
            mac_hex,
        ) {
            return Some(AuthRole::Owner);
        }
        self.prune_expired_tickets();
        let now_ms = Utc::now().timestamp_millis();
        for entry in self.invite_tickets.iter() {
            if *entry.value() > now_ms
                && verify_auth_mac(entry.key(), nonce, client_id, timestamp, now_secs, mac_hex)
            {
                return Some(AuthRole::GuestTicket);
            }
        }
        None
    }
}

/// 启动 AeroChat 双栈服务端（同时监听 UDP QUIC 与同端口抗量子加密 TCP-Mux）
pub async fn start_server(config: ServerConfig) -> Result<ServerHandle> {
    let mut san = Vec::new();
    if !config.bind_addr.ip().is_unspecified() {
        san.push(config.bind_addr.ip().to_string());
    }
    let (cert, key, cert_fingerprint) = generate_self_signed_cert(&san)?;
    let quic_server_cfg = build_server_config(cert, key)?;

    // 1. 启动 UDP QUIC Endpoint
    let endpoint = quinn::Endpoint::server(quic_server_cfg, config.bind_addr)
        .with_context(|| format!("绑定 QUIC 服务端地址失败: {}", config.bind_addr))?;
    let quic_addr = endpoint.local_addr()?;

    // 2. 在同端口启动抗量子加密 TCP-Mux 监听器（UDP 受限时客户端无缝回退）
    let tcp_listener = match TcpListener::bind(quic_addr).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(SocketAddr::new(config.bind_addr.ip(), 0))
            .await
            .with_context(|| format!("绑定 TCP-Mux 监听地址失败: {}", quic_addr))?,
    };
    let tcp_mux_addr = tcp_listener.local_addr()?;

    // 3. 启动 Web 网页端与 WebSocket 监听器（点开链接即可免安装加密聊天，与桌面/安卓互通）
    let desired_web = config.web_bind_addr.unwrap_or_else(|| {
        if config.bind_addr.port() == 0 {
            SocketAddr::new(config.bind_addr.ip(), 0)
        } else {
            SocketAddr::new(config.bind_addr.ip(), config.bind_addr.port().saturating_add(1))
        }
    });
    let web_listener = match TcpListener::bind(desired_web).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(SocketAddr::new(config.bind_addr.ip(), 0))
            .await
            .with_context(|| format!("绑定 Web/WS 监听地址失败: {}", desired_web))?,
    };
    let web_addr = web_listener.local_addr()?;

    let shutdown = CancellationToken::new();
    let state = Arc::new(ServerState {
        config,
        online_peers: DashMap::new(),
        chat_clients: DashMap::new(),
        backlog: RwLock::new(VecDeque::with_capacity(MAX_BACKLOG_COUNT)),
        invite_tickets: DashMap::new(),
        shutdown: shutdown.clone(),
    });

    // 后台任务 1：QUIC (UDP) 接入循环
    let quic_state = state.clone();
    tokio::spawn(async move {
        run_quic_accept_loop(endpoint, quic_state).await;
    });

    // 后台任务 2：加密 TCP-Mux 接入循环
    let tcp_state = state.clone();
    tokio::spawn(async move {
        run_tcp_mux_accept_loop(tcp_listener, tcp_state).await;
    });

    // 后台任务 3：Web 单页聊天室 + RFC 6455 WebSocket 接入循环
    let web_state = state.clone();
    tokio::spawn(async move {
        run_web_accept_loop(web_listener, web_state).await;
    });

    info!(
        quic = %quic_addr,
        tcp_mux = %tcp_mux_addr,
        web = %web_addr,
        fingerprint = %cert_fingerprint,
        "AeroChat 三栈服务端启动完成 (QUIC UDP + 加密 TCP-Mux + Web/WebSocket)"
    );

    Ok(ServerHandle {
        quic_addr,
        tcp_mux_addr,
        web_addr,
        cert_fingerprint,
        shutdown,
    })
}

/// 接受 QUIC (UDP) 客户端连接
async fn run_quic_accept_loop(endpoint: quinn::Endpoint, state: Arc<ServerState>) {
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => {
                endpoint.close(0u32.into(), b"server shutdown");
                break;
            }
            incoming = endpoint.accept() => {
                let Some(connecting) = incoming else { break };
                let st = state.clone();
                tokio::spawn(async move {
                    match connecting.await {
                        Ok(conn) => {
                            let peer = conn.remote_address();
                            info!(peer = %peer, transport = "QUIC", "新客户端建立传输连接");
                            if let Err(e) = handle_client_connection(AeroConn::Quic(conn), st).await {
                                debug!(peer = %peer, error = %e, "QUIC 客户端会话结束");
                            }
                        }
                        Err(e) => {
                            debug!("QUIC 传输握手失败: {}", e);
                        }
                    }
                });
            }
        }
    }
}

/// 接受抗量子加密 TCP-Mux 客户端连接（与 QUIC 共用完全一致的控制面协议）
async fn run_tcp_mux_accept_loop(listener: TcpListener, state: Arc<ServerState>) {
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            res = listener.accept() => {
                let (tcp, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("TCP-Mux accept 异常: {}", e);
                        continue;
                    }
                };
                let st = state.clone();
                tokio::spawn(async move {
                    match TcpMuxSession::establish(tcp, &st.config.token, false).await {
                        Ok(sess) => {
                            info!(peer = %peer, transport = "TCP-Mux", "新客户端建立加密 TCP 多路复用连接");
                            if let Err(e) = handle_client_connection(AeroConn::TcpMux(sess), st).await {
                                debug!(peer = %peer, error = %e, "TCP-Mux 客户端会话结束");
                            }
                        }
                        Err(e) => {
                            debug!(peer = %peer, error = %e, "TCP-Mux 加密握手失败");
                        }
                    }
                });
            }
        }
    }
}

/// 处理单个客户端的全生命周期：Hello -> AuthChallenge -> AuthResponse(HMAC) -> AuthResult -> 控制循环
async fn handle_client_connection(conn: AeroConn, state: Arc<ServerState>) -> Result<()> {
    let peer = conn.remote_address();
    let ctrl_stream = conn
        .accept_bi()
        .await
        .context("等待客户端打开控制双向流失败")?;
    let (mut ctrl_recv, mut ctrl_send) = ctrl_stream.into_split();

    // 1. 接收客户端 Hello 首帧（QUIC 需首帧落字节触发服务端 accept_bi）
    match read_frame::<_, ControlMessage>(&mut ctrl_recv).await? {
        ControlMessage::Hello { version } if version == PROTOCOL_VERSION => {}
        ControlMessage::Hello { version } => {
            bail!("客户端协议版本不兼容: {}", version);
        }
        other => bail!("期望 Hello 首帧，收到: {:?}", other),
    }

    // 2. 下发防重放随机挑战
    let nonce = random_hex(16);
    write_frame(
        &mut ctrl_send,
        &ControlMessage::AuthChallenge {
            version: PROTOCOL_VERSION,
            nonce: nonce.clone(),
            server_time: Utc::now().timestamp(),
        },
    )
    .await?;

    // 3. 接收并校验 HMAC-SHA256 认证响应（支持永久主令牌或 5 分钟限时短票据）
    let auth_msg: ControlMessage = read_frame(&mut ctrl_recv).await?;
    let (client_id, device_name, auth_role) = match auth_msg {
        ControlMessage::AuthResponse {
            version,
            client_id,
            device_name,
            timestamp,
            mac_hex,
        } => {
            if version != PROTOCOL_VERSION {
                let _ = write_frame(
                    &mut ctrl_send,
                    &ControlMessage::AuthResult {
                        ok: false,
                        message: format!("协议版本不兼容: {}", version),
                        assigned_client_id: String::new(),
                    },
                )
                .await;
                bail!("客户端协议版本不兼容: {}", version);
            }
            let Some(role) = state.verify_client_auth(&nonce, &client_id, timestamp, &mac_hex) else {
                let _ = write_frame(
                    &mut ctrl_send,
                    &ControlMessage::AuthResult {
                        ok: false,
                        message: "令牌认证失败、5 分钟限时邀请已过期或系统时钟偏差超过 5 分钟"
                            .to_string(),
                        assigned_client_id: String::new(),
                    },
                )
                .await;
                bail!("客户端 {} 令牌校验失败", peer);
            };
            let cid = if client_id.trim().is_empty() {
                uuid::Uuid::new_v4().to_string()
            } else {
                client_id.trim().to_string()
            };
            let dname = if device_name.trim().is_empty() {
                "AeroChat-Device".to_string()
            } else {
                device_name.trim().to_string()
            };
            (cid, dname, role)
        }
        other => bail!("认证阶段收到非法控制消息: {:?}", other),
    };

    // 4. 回复认证成功
    write_frame(
        &mut ctrl_send,
        &ControlMessage::AuthResult {
            ok: true,
            message: "认证通过".to_string(),
            assigned_client_id: client_id.clone(),
        },
    )
    .await?;

    let session_id = uuid::Uuid::new_v4().to_string();
    let transport = conn.transport_label().to_string();
    let online_peer = OnlinePeer {
        client_id: client_id.clone(),
        device_name: device_name.clone(),
        transport: transport.clone(),
        connected_at_ms: Utc::now().timestamp_millis(),
    };

    info!(
        session_id = %session_id,
        client_id = %client_id,
        device_name = %device_name,
        peer = %peer,
        transport = %transport,
        "客户端认证通过并上线"
    );

    // 5. 启动写协程并登记在线成员与发送队列
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlMessage>(256);
    let client_cancel = state.shutdown.child_token();
    let writer_cancel = client_cancel.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = writer_cancel.cancelled() => break,
                msg = ctrl_rx.recv() => {
                    let Some(m) = msg else { break };
                    if write_frame(&mut ctrl_send, &m).await.is_err() {
                        writer_cancel.cancel();
                        break;
                    }
                }
            }
        }
    });

    state.chat_clients.insert(session_id.clone(), ctrl_tx.clone());
    state.online_peers.insert(session_id.clone(), online_peer);

    // 向全体在线客户端广播最新的 PresenceList
    state.broadcast_presence();

    // 向新上线客户端自动补发内存中的全部密文缓存（客户端自行尝试用本地房间密钥解密）
    let backlog_snapshot: Vec<EncryptedEnvelope> = {
        let backlog = state.backlog.read().await;
        backlog.iter().cloned().collect()
    };
    for envelope in backlog_snapshot {
        if ctrl_tx
            .send(ControlMessage::Envelope { envelope })
            .await
            .is_err()
        {
            break;
        }
    }

    // 6. 主控制流读循环
    loop {
        let frame_res = tokio::select! {
            _ = client_cancel.cancelled() => break,
            res = read_frame::<_, ControlMessage>(&mut ctrl_recv) => res,
        };
        let msg = match frame_res {
            Ok(m) => m,
            Err(e) => {
                debug!(session_id = %session_id, error = %e, "读取控制消息结束");
                break;
            }
        };

        match msg {
            ControlMessage::Ping { seq, client_ms } => {
                let pong = ControlMessage::Pong {
                    seq,
                    client_ms,
                    server_ms: Utc::now().timestamp_millis(),
                };
                if ctrl_tx.send(pong).await.is_err() {
                    break;
                }
            }
            ControlMessage::SubscribeRooms { room_hashes } => {
                debug!(
                    session_id = %session_id,
                    rooms = room_hashes.len(),
                    "客户端更新匿名房间指纹订阅列表"
                );
            }
            ControlMessage::Envelope { envelope } => {
                let msg_id = envelope.msg_id.clone();
                let ct_len = envelope.ciphertext_b64.len();
                debug!(
                    session_id = %session_id,
                    msg_id = %msg_id,
                    ciphertext_bytes = ct_len,
                    "收到加密信封，写入有界缓存并盲广播"
                );
                // 缓存密文（严格限 40 条且总密文 <= 24 MiB）
                state.cache_envelope(envelope.clone()).await;
                // 向发送方回送确认回执
                let _ = ctrl_tx
                    .send(ControlMessage::EnvelopeAck { msg_id })
                    .await;
                // 向其余所有在线客户端盲广播密文信封
                state.broadcast_envelope(&session_id, envelope);
            }
            ControlMessage::CallOp {
                room_hash,
                payload_b64,
            } => {
                if payload_b64.is_empty() || payload_b64.len() > MAX_CALL_OP_PAYLOAD_B64_LEN {
                    warn!(
                        session_id = %session_id,
                        bytes = payload_b64.len(),
                        "忽略长度非法的实时通话数据包"
                    );
                } else {
                    // 通话数据绝不进入内存密文缓存，仅实时转发给其他在线客户端
                    state.broadcast_call_op(&session_id, room_hash, payload_b64);
                }
            }
            ControlMessage::CreateInviteTicket {
                request_id,
                ttl_secs,
            } => {
                let reply = if auth_role == AuthRole::Owner {
                    let (ticket, expires_at_ms) = state.issue_invite_ticket(ttl_secs);
                    ControlMessage::InviteTicketResult {
                        request_id,
                        ok: true,
                        ticket,
                        expires_at_ms,
                        message: "已签发限时短邀请票据".to_string(),
                    }
                } else {
                    ControlMessage::InviteTicketResult {
                        request_id,
                        ok: false,
                        ticket: String::new(),
                        expires_at_ms: 0,
                        message: "仅持有主令牌的房主可签发新的限时邀请链接".to_string(),
                    }
                };
                let _ = ctrl_tx.send(reply).await;
            }
            other => {
                debug!(session_id = %session_id, msg = ?other, "忽略非预期控制消息");
            }
        }
    }

    // 7. 会话清理与下线广播
    client_cancel.cancel();
    writer_task.abort();
    state.chat_clients.remove(&session_id);
    state.online_peers.remove(&session_id);
    state.broadcast_presence();
    conn.close(b"session ended");

    info!(
        session_id = %session_id,
        client_id = %client_id,
        device_name = %device_name,
        "客户端已下线并同步广播最新在线列表"
    );
    Ok(())
}

/// 接受 Web HTTP 静态单页访问与 RFC 6455 WebSocket 加密聊天客户端连接
async fn run_web_accept_loop(listener: TcpListener, state: Arc<ServerState>) {
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            res = listener.accept() => {
                let (tcp, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Web/WS accept 异常: {}", e);
                        continue;
                    }
                };
                let st = state.clone();
                tokio::spawn(async move {
                    match aerochat_web::ws::serve_http_or_ws(tcp, aerochat_web::WEB_CHAT_HTML).await {
                        Ok(None) => {} // 已返回单页 HTML
                        Ok(Some(ws)) => {
                            info!(peer = %peer, transport = "WebSocket", "新 Web 浏览器建立连接");
                            if let Err(e) = handle_web_ws_client(ws, st).await {
                                debug!(peer = %peer, error = %e, "WebSocket 客户端会话结束");
                            }
                        }
                        Err(e) => {
                            debug!(peer = %peer, error = %e, "Web/WS 请求处理结束");
                        }
                    }
                });
            }
        }
    }
}

async fn read_ws_ctrl(r: &mut aerochat_web::ws::WsReadHalf) -> Result<ControlMessage> {
    use aerochat_web::ws::WsIncoming;
    match r.read_message().await? {
        WsIncoming::Text(txt) => serde_json::from_str::<ControlMessage>(&txt)
            .context("反序列化 WebSocket 控制消息失败"),
        WsIncoming::Close => bail!("WebSocket 连接已关闭"),
        WsIncoming::Binary(_) => bail!("WebSocket 仅接受 JSON 文本控制帧"),
    }
}

/// 处理单个 Web 浏览器 WebSocket 会话（与 QUIC/TCP-Mux 客户端共用同一在线成员表、密文缓存与盲广播总线）
async fn handle_web_ws_client(
    ws: aerochat_web::ws::WsConn,
    state: Arc<ServerState>,
) -> Result<()> {
    use aerochat_web::ws::WsIncoming;

    let peer = ws.peer_addr();
    let (mut ws_read, ws_write) = ws.into_split();

    // 0. 读取 Hello 首帧
    match read_ws_ctrl(&mut ws_read).await? {
        ControlMessage::Hello { version } if version == PROTOCOL_VERSION => {}
        ControlMessage::Hello { version } => bail!("Web 客户端协议版本不兼容: {}", version),
        other => bail!("Web 握手期望 Hello，收到 {:?}", other),
    }

    // 1. 下发防重放挑战
    let nonce = random_hex(16);
    let challenge = ControlMessage::AuthChallenge {
        version: PROTOCOL_VERSION,
        nonce: nonce.clone(),
        server_time: Utc::now().timestamp(),
    };
    ws_write.send_text(&serde_json::to_string(&challenge)?).await?;

    // 2. 校验客户端防重放 HMAC-SHA256 认证（支持永久主令牌或 5 分钟限时短票据）
    let (client_id, device_name, auth_role) = match read_ws_ctrl(&mut ws_read).await? {
        ControlMessage::AuthResponse {
            version,
            client_id,
            device_name,
            timestamp,
            mac_hex,
        } => {
            if version != PROTOCOL_VERSION {
                let fail = ControlMessage::AuthResult {
                    ok: false,
                    message: format!("协议版本不兼容: {}", version),
                    assigned_client_id: String::new(),
                };
                let _ = ws_write.send_text(&serde_json::to_string(&fail)?).await;
                bail!("Web 客户端版本不兼容");
            }
            let Some(role) = state.verify_client_auth(&nonce, &client_id, timestamp, &mac_hex) else {
                let fail = ControlMessage::AuthResult {
                    ok: false,
                    message: "邀请链接已过期（超过 5 分钟）或令牌无效，请向房主重新索取".to_string(),
                    assigned_client_id: String::new(),
                };
                let _ = ws_write.send_text(&serde_json::to_string(&fail)?).await;
                bail!("Web 客户端 {:?} 令牌认证失败", peer);
            };
            let cid = if client_id.trim().is_empty() {
                uuid::Uuid::new_v4().to_string()
            } else {
                client_id
            };
            let dname = if device_name.trim().is_empty() {
                "Web-Browser".to_string()
            } else {
                device_name
            };
            (cid, dname, role)
        }
        other => bail!("Web 握手收到非法消息: {:?}", other),
    };

    let ok_msg = ControlMessage::AuthResult {
        ok: true,
        message: "Web 零知识认证通过".to_string(),
        assigned_client_id: client_id.clone(),
    };
    ws_write.send_text(&serde_json::to_string(&ok_msg)?).await?;

    // 3. 注册会话并启动写协程
    let session_id = uuid::Uuid::new_v4().to_string();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlMessage>(128);
    let client_cancel = state.shutdown.child_token();

    let w_cancel = client_cancel.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = w_cancel.cancelled() => break,
                msg = ctrl_rx.recv() => {
                    let Some(m) = msg else { break };
                    let Ok(txt) = serde_json::to_string(&m) else { continue };
                    if ws_write.send_text(&txt).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = ws_write.send_close().await;
    });

    state.chat_clients.insert(session_id.clone(), ctrl_tx.clone());
    state.online_peers.insert(
        session_id.clone(),
        OnlinePeer {
            client_id: client_id.clone(),
            device_name: device_name.clone(),
            transport: "WebSocket (E2EE)".to_string(),
            connected_at_ms: Utc::now().timestamp_millis(),
        },
    );
    state.broadcast_presence();

    // 补发最近密文缓存
    {
        let cached: Vec<EncryptedEnvelope> = state.backlog.read().await.iter().cloned().collect();
        for env in cached {
            let _ = ctrl_tx.try_send(ControlMessage::Envelope { envelope: env });
        }
    }

    // 4. WebSocket 控制读循环
    loop {
        let incoming = tokio::select! {
            _ = client_cancel.cancelled() => break,
            res = ws_read.read_message() => res,
        };
        let msg = match incoming {
            Ok(WsIncoming::Text(txt)) => match serde_json::from_str::<ControlMessage>(&txt) {
                Ok(m) => m,
                Err(_) => continue,
            },
            Ok(WsIncoming::Close) | Err(_) => break,
            Ok(WsIncoming::Binary(_)) => continue,
        };

        match msg {
            ControlMessage::Ping { seq, client_ms } => {
                let _ = ctrl_tx
                    .send(ControlMessage::Pong {
                        seq,
                        client_ms,
                        server_ms: Utc::now().timestamp_millis(),
                    })
                    .await;
            }
            ControlMessage::Envelope { envelope } => {
                let msg_id = envelope.msg_id.clone();
                state.cache_envelope(envelope.clone()).await;
                let _ = ctrl_tx.send(ControlMessage::EnvelopeAck { msg_id }).await;
                state.broadcast_envelope(&session_id, envelope);
            }
            ControlMessage::CallOp {
                room_hash,
                payload_b64,
            } => {
                if payload_b64.is_empty() || payload_b64.len() > MAX_CALL_OP_PAYLOAD_B64_LEN {
                    warn!(bytes = payload_b64.len(), "忽略长度非法的 Web 实时通话数据包");
                } else {
                    state.broadcast_call_op(&session_id, room_hash, payload_b64);
                }
            }
            ControlMessage::CreateInviteTicket {
                request_id,
                ttl_secs,
            } => {
                let reply = if auth_role == AuthRole::Owner {
                    let (ticket, expires_at_ms) = state.issue_invite_ticket(ttl_secs);
                    ControlMessage::InviteTicketResult {
                        request_id,
                        ok: true,
                        ticket,
                        expires_at_ms,
                        message: "已签发限时短邀请票据".to_string(),
                    }
                } else {
                    ControlMessage::InviteTicketResult {
                        request_id,
                        ok: false,
                        ticket: String::new(),
                        expires_at_ms: 0,
                        message: "访客不可签发新的邀请链接，请由房主签发".to_string(),
                    }
                };
                let _ = ctrl_tx.send(reply).await;
            }
            _ => {}
        }
    }

    client_cancel.cancel();
    writer_task.abort();
    state.chat_clients.remove(&session_id);
    state.online_peers.remove(&session_id);
    state.broadcast_presence();
    Ok(())
}
