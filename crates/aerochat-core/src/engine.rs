//! AeroChat 客户端核心调度引擎：QUIC/TCP-Mux 双栈抗量子传输、断线重连、心跳测速、多房间端到端加密文字、高清图片与语音消息收发

use crate::config::{
    load_config_from, resolve_config_path, save_config_to, set_portable_mode, ChatAppConfig,
};
use aerochat_proto::crypto::{
    compute_auth_mac, open_bytes, open_payload, room_hash, seal_bytes, seal_payload,
    E2eeKeyMaterial,
};
use aerochat_proto::frame::{read_frame, write_frame};
use aerochat_proto::mux::{AeroConn, TcpMuxSession};
use aerochat_proto::tls::build_client_config;
use aerochat_proto::types::{
    ChatMessageView, ChatPayload, ChatRoomConfig, ControlMessage, EncryptedEnvelope, LogEntry,
    OnlinePeer, MAX_AUDIO_DURATION_MS, MAX_AUDIO_RAW_BYTES, MAX_IMAGE_RAW_BYTES, PROTOCOL_VERSION,
};
use aerochat_server::{start_server, ServerConfig, ServerHandle};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_util::sync::CancellationToken;

/// 本地保留的最大已解密消息条数
const MAX_LOCAL_MESSAGES: usize = 200;
/// 本地保留的最大原始密文缓存条数（供修改密钥或新增房间后立即重解）
const MAX_LOCAL_RAW_ENVELOPES: usize = 100;
/// 本地原始密文缓存体积上限（32 MiB，避免长时间接收大图后内存无限增长）
const MAX_LOCAL_RAW_BYTES: usize = 32 * 1024 * 1024;
/// 本地运行日志条数上限
const MAX_LOGS: usize = 300;

/// 客户端连接状态枚举
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
}

/// 内置本机测试服务端运行状态
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalServerStatus {
    pub running: bool,
    pub addr: String,
    pub web_url: String,
}

/// 推送给桌面端与安卓端渲染的全量状态快照
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatSnapshot {
    pub connection_state: ConnectionState,
    pub transport_label: String,
    pub status_message: String,
    pub rtt_ms: Option<u64>,
    pub portable_mode: bool,
    pub config_path: String,
    pub config: ChatAppConfig,
    pub online_peers: Vec<OnlinePeer>,
    pub messages: Vec<ChatMessageView>,
    pub logs: Vec<LogEntry>,
    pub local_server: LocalServerStatus,
}

/// 引擎已解密的实时语音通话数据包（桌面端与 Android 前端按短间隔轮询取走）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallInboxItem {
    pub room_id: String,
    /// 解密后的通话信令/音频帧 JSON：{ kind, call_id, from, to, ... }
    pub payload: serde_json::Value,
}

/// 当前活跃网络会话句柄
struct ActiveSession {
    conn: AeroConn,
    ctrl_tx: mpsc::Sender<ControlMessage>,
    cancel: CancellationToken,
}

/// 内置本机测试服运行时句柄
struct LocalServerRuntime {
    handle: ServerHandle,
    status: LocalServerStatus,
}

impl Drop for LocalServerRuntime {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

/// AeroChat 跨平台核心引擎（线程安全，供 Tauri 桌面端、Android JNI 及端到端集成测试共享）
pub struct AeroChatEngine {
    config: RwLock<ChatAppConfig>,
    config_path: RwLock<PathBuf>,
    portable_mode: RwLock<bool>,

    conn_state: RwLock<ConnectionState>,
    transport_label: RwLock<String>,
    status_message: RwLock<String>,
    rtt_ms: RwLock<Option<u64>>,
    online_peers: RwLock<Vec<OnlinePeer>>,

    /// 当前活跃主控会话
    session: RwLock<Option<Arc<ActiveSession>>>,
    /// 连接守护重连循环的取消令牌
    connect_loop_cancel: Mutex<Option<CancellationToken>>,

    /// 本地已解密消息视图列表（按时间递增，去重）
    messages: RwLock<VecDeque<ChatMessageView>>,
    /// 本地已收到的密文信封缓存（用于新增房间或修正密钥后即时重解）
    raw_envelopes: RwLock<VecDeque<EncryptedEnvelope>>,
    /// 实时语音通话收件队列（服务端盲转发后本地解密，仅存内存、由前端轮询取走）
    call_inbox: Mutex<VecDeque<CallInboxItem>>,
    /// 结构化运行日志队列
    logs: RwLock<VecDeque<LogEntry>>,

    /// 内置本机联调测试服务端
    local_server: Mutex<Option<LocalServerRuntime>>,
    /// 限时短邀请票据等待表（request_id -> oneshot）
    ticket_waiters: Mutex<std::collections::HashMap<String, tokio::sync::oneshot::Sender<ControlMessage>>>,
}

impl AeroChatEngine {
    /// 创建客户端引擎并自动从便携路径或 `%APPDATA%\AeroChat\aerochat.json` 加载配置
    pub fn new() -> Result<Arc<Self>> {
        let (path, portable) = resolve_config_path();
        let cfg = load_config_from(&path).unwrap_or_default();
        Ok(Self::from_config(cfg, path, portable))
    }

    /// 使用指定配置与存储路径创建引擎（便于安卓私密目录接入与自动化测试隔离）
    pub fn from_config(
        mut cfg: ChatAppConfig,
        config_path: PathBuf,
        portable_mode: bool,
    ) -> Arc<Self> {
        cfg.ensure_valid();
        Arc::new(Self {
            config: RwLock::new(cfg),
            config_path: RwLock::new(config_path),
            portable_mode: RwLock::new(portable_mode),
            conn_state: RwLock::new(ConnectionState::Disconnected),
            transport_label: RwLock::new(String::new()),
            status_message: RwLock::new("未连接中转服务端".to_string()),
            rtt_ms: RwLock::new(None),
            online_peers: RwLock::new(Vec::new()),
            session: RwLock::new(None),
            connect_loop_cancel: Mutex::new(None),
            messages: RwLock::new(VecDeque::with_capacity(MAX_LOCAL_MESSAGES)),
            raw_envelopes: RwLock::new(VecDeque::with_capacity(MAX_LOCAL_RAW_ENVELOPES)),
            call_inbox: Mutex::new(VecDeque::new()),
            logs: RwLock::new(VecDeque::with_capacity(MAX_LOGS)),
            local_server: Mutex::new(None),
            ticket_waiters: Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// 写入一条结构化运行日志
    pub async fn push_log(&self, level: &str, target: &str, message: impl Into<String>) {
        let entry = LogEntry {
            timestamp_ms: Utc::now().timestamp_millis(),
            level: level.to_string(),
            target: target.to_string(),
            message: message.into(),
        };
        let mut logs = self.logs.write().await;
        if logs.len() >= MAX_LOGS {
            logs.pop_front();
        }
        logs.push_back(entry);
    }

    /// 将当前内存配置持久化到磁盘
    async fn save_config(&self) -> Result<()> {
        let cfg = self.config.read().await.clone();
        let path = self.config_path.read().await.clone();
        save_config_to(&path, &cfg)
    }

    /// 启动抗弱网双栈连接守护（QUIC 2s 优先 + 自动无缝切换 ML-KEM-768 加密 TCP-Mux + 指数退避自动重连）
    pub async fn connect(self: &Arc<Self>) -> Result<()> {
        self.disconnect().await;

        let server_addr = self.config.read().await.server_addr.trim().to_string();
        if server_addr.is_empty() {
            bail!("请先填写中转服务端地址");
        }

        let cancel = CancellationToken::new();
        *self.connect_loop_cancel.lock().await = Some(cancel.clone());
        *self.conn_state.write().await = ConnectionState::Connecting;
        *self.transport_label.write().await = String::new();
        *self.status_message.write().await = format!("正在连接 {} ...", server_addr);

        let engine = self.clone();
        tokio::spawn(async move {
            engine.run_resilient_connection_loop(cancel).await;
        });
        Ok(())
    }

    /// 断开当前传输会话并停止自动重连守护
    pub async fn disconnect(&self) {
        if let Some(c) = self.connect_loop_cancel.lock().await.take() {
            c.cancel();
        }
        if let Some(sess) = self.session.write().await.take() {
            sess.cancel.cancel();
            sess.conn.close(b"user disconnect");
        }
        *self.conn_state.write().await = ConnectionState::Disconnected;
        *self.transport_label.write().await = String::new();
        *self.rtt_ms.write().await = None;
        self.online_peers.write().await.clear();
        self.call_inbox.lock().await.clear();
        *self.status_message.write().await = "已断开连接".to_string();
        self.push_log("INFO", "transport", "连接已手动断开").await;
    }

    /// 更新设备名、服务器地址、令牌与客户端常规设置；若处于连接状态且关键连接参数变更则自动重连
    pub async fn update_server(
        self: &Arc<Self>,
        device_name: String,
        server_addr: String,
        server_token: String,
        auto_connect: bool,
        minimize_to_tray: bool,
    ) -> Result<()> {
        let addr_clean = server_addr.trim().to_string();
        if addr_clean.is_empty() {
            bail!("服务器地址不能为空");
        }
        let name_clean = device_name.trim().to_string();
        let token_clean = server_token.trim().to_string();

        let need_reconnect = {
            let mut cfg = self.config.write().await;
            let final_name = if name_clean.is_empty() {
                cfg.device_name.clone()
            } else {
                name_clean
            };
            let changed = cfg.device_name != final_name
                || cfg.server_addr != addr_clean
                || cfg.server_token != token_clean;
            cfg.device_name = final_name;
            cfg.server_addr = addr_clean;
            cfg.server_token = token_clean;
            cfg.auto_connect = auto_connect;
            cfg.minimize_to_tray = minimize_to_tray;
            changed
        };
        self.save_config().await?;
        self.push_log("INFO", "config", "已更新服务器与设备配置").await;

        let state = self.conn_state.read().await.clone();
        if need_reconnect && state != ConnectionState::Disconnected {
            self.disconnect().await;
            self.connect().await?;
        }
        Ok(())
    }

    /// 新增或编辑加密聊天室（防呆：禁止不同房间重复使用相同 room_code；保存后自动重解已收到的密文缓存）
    pub async fn upsert_room(
        &self,
        mut room: ChatRoomConfig,
        set_active: bool,
    ) -> Result<ChatRoomConfig> {
        room.room_code = room.room_code.trim().to_string();
        room.secret = room.secret.trim().to_string();
        room.name = room.name.trim().to_string();

        if room.room_code.is_empty() {
            bail!("房间暗号不能为空");
        }
        if room.secret.is_empty() {
            bail!("端到端加密密钥不能为空");
        }
        if room.name.is_empty() {
            room.name = room.room_code.clone();
        }
        if room.id.trim().is_empty() {
            room.id = format!("room-{}", uuid::Uuid::new_v4());
        } else {
            room.id = room.id.trim().to_string();
        }

        let room_hashes = {
            let mut cfg = self.config.write().await;
            // 防呆校验：禁止不同房间使用相同 room_code，避免房间路由与密钥归属歧义
            if let Some(conflict) = cfg
                .rooms
                .iter()
                .find(|r| r.id != room.id && r.room_code.trim() == room.room_code)
            {
                bail!(
                    "房间暗号「{}」已被房间「{}」使用，请为不同房间设置唯一的暗号",
                    room.room_code,
                    conflict.name
                );
            }

            if let Some(existing) = cfg.rooms.iter_mut().find(|r| r.id == room.id) {
                *existing = room.clone();
            } else {
                cfg.rooms.push(room.clone());
            }
            if set_active || cfg.active_room_id.trim().is_empty() {
                cfg.active_room_id = room.id.clone();
            }
            cfg.rooms
                .iter()
                .map(|r| room_hash(&r.room_code))
                .collect::<Vec<_>>()
        };

        self.save_config().await?;
        self.push_log(
            "INFO",
            "room",
            format!("已保存加密房间「{}」", room.name),
        )
        .await;

        // 若已在线，同步更新匿名房间哈希订阅列表
        if let Some(sess) = self.session.read().await.clone() {
            let _ = sess
                .ctrl_tx
                .try_send(ControlMessage::SubscribeRooms { room_hashes });
        }

        // 重解内存中已收到的密文信封（解决先收密文、后建房或更正密钥的场景）
        self.redecrypt_cached_envelopes().await;

        Ok(room)
    }

    /// 删除指定加密房间（至少保留 1 个房间）
    pub async fn remove_room(&self, room_id: &str) -> Result<()> {
        let (removed_name, room_hashes) = {
            let mut cfg = self.config.write().await;
            if cfg.rooms.len() <= 1 {
                bail!("至少需要保留 1 个加密房间");
            }
            let pos = cfg
                .rooms
                .iter()
                .position(|r| r.id == room_id)
                .ok_or_else(|| anyhow!("未找到指定房间: {}", room_id))?;
            let removed = cfg.rooms.remove(pos);
            if cfg.active_room_id == room_id {
                cfg.active_room_id = cfg.rooms[0].id.clone();
            }
            let hashes = cfg
                .rooms
                .iter()
                .map(|r| room_hash(&r.room_code))
                .collect::<Vec<_>>();
            (removed.name, hashes)
        };

        self.save_config().await?;
        self.messages.write().await.retain(|m| m.room_id != room_id);

        if let Some(sess) = self.session.read().await.clone() {
            let _ = sess
                .ctrl_tx
                .try_send(ControlMessage::SubscribeRooms { room_hashes });
        }

        self.push_log("INFO", "room", format!("已删除加密房间「{}」", removed_name))
            .await;
        Ok(())
    }

    /// 切换当前选中的加密聊天室
    pub async fn select_room(&self, room_id: &str) -> Result<()> {
        {
            let mut cfg = self.config.write().await;
            if !cfg.rooms.iter().any(|r| r.id == room_id) {
                bail!("未找到指定房间: {}", room_id);
            }
            cfg.active_room_id = room_id.to_string();
        }
        self.save_config().await
    }

    /// 在指定房间发送一条端到端加密文字消息
    pub async fn send_text(&self, room_id: &str, text: String) -> Result<ChatMessageView> {
        if text.trim().is_empty() {
            bail!("消息内容不能为空");
        }
        let sess = self
            .session
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("尚未连接中转服务端，请先建立连接"))?;

        let (room, client_id, device_name) = {
            let cfg = self.config.read().await;
            let room = cfg
                .rooms
                .iter()
                .find(|r| r.id == room_id)
                .cloned()
                .ok_or_else(|| anyhow!("未找到指定房间: {}", room_id))?;
            (room, cfg.client_id.clone(), cfg.device_name.clone())
        };

        // 在工作线程池执行 XChaCha20-Poly1305 加密，避免阻塞 Tokio 网络协程
        let room_code_for_enc = room.room_code.clone();
        let secret_for_enc = room.secret.clone();
        let text_for_enc = text.clone();
        let ciphertext_b64 = tokio::task::spawn_blocking(move || {
            seal_payload(
                &room_code_for_enc,
                &secret_for_enc,
                &ChatPayload::Text { text: text_for_enc },
            )
        })
        .await
        .context("加密文字消息工作线程异常退出")??;

        let msg_id = uuid::Uuid::new_v4().to_string();
        let timestamp_ms = Utc::now().timestamp_millis();
        let envelope = EncryptedEnvelope {
            msg_id: msg_id.clone(),
            room_hash: room_hash(&room.room_code),
            sender_id: client_id.clone(),
            sender_name: device_name.clone(),
            timestamp_ms,
            ciphertext_b64,
        };

        sess.ctrl_tx
            .send(ControlMessage::Envelope {
                envelope: envelope.clone(),
            })
            .await
            .map_err(|_| anyhow!("发送通道已关闭，当前连接可能已中断"))?;

        let view = ChatMessageView {
            msg_id,
            room_id: room.id,
            room_code: room.room_code,
            sender_id: client_id,
            sender_name: device_name,
            is_mine: true,
            msg_kind: "text".to_string(),
            text,
            image_data_url: None,
            image_name: None,
            image_size: None,
            audio_data_url: None,
            audio_name: None,
            audio_size: None,
            audio_duration_ms: None,
            timestamp_ms,
        };

        self.cache_local_envelope(envelope).await;
        self.append_message_view(view.clone()).await;
        Ok(view)
    }

    /// 在指定房间发送一条端到端加密图片消息（校验 MIME 与 <= MAX_IMAGE_RAW_BYTES，使用 spawn_blocking 并行加密不阻塞网络协程）
    pub async fn send_image(
        &self,
        room_id: &str,
        caption: String,
        file_name: String,
        mime_type: String,
        image_b64: String,
    ) -> Result<ChatMessageView> {
        let norm_mime = normalize_image_mime(&mime_type)?;
        let sess = self
            .session
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("尚未连接中转服务端，请先建立连接"))?;

        let (room, client_id, device_name) = {
            let cfg = self.config.read().await;
            let room = cfg
                .rooms
                .iter()
                .find(|r| r.id == room_id)
                .cloned()
                .ok_or_else(|| anyhow!("未找到指定房间: {}", room_id))?;
            (room, cfg.client_id.clone(), cfg.device_name.clone())
        };

        let clean_name = if file_name.trim().is_empty() {
            format!("image.{}", mime_extension(&norm_mime))
        } else {
            file_name.trim().to_string()
        };
        let clean_b64 = strip_data_url_prefix(&image_b64);

        // 将 Base64 解码校验、体积检查与大块 XChaCha20-Poly1305 加密下沉到阻塞线程池执行
        let enc_room_code = room.room_code.clone();
        let enc_secret = room.secret.clone();
        let enc_caption = caption.clone();
        let enc_name = clean_name.clone();
        let enc_mime = norm_mime.clone();
        let enc_b64 = clean_b64.clone();

        let (ciphertext_b64, size_bytes) = tokio::task::spawn_blocking(move || -> Result<(String, usize)> {
            let raw_bytes = base64::engine::general_purpose::STANDARD
                .decode(&enc_b64)
                .context("图片 Base64 数据解码失败")?;
            if raw_bytes.is_empty() {
                bail!("图片内容为空");
            }
            if raw_bytes.len() > MAX_IMAGE_RAW_BYTES {
                bail!(
                    "图片原始大小超出上限（{:.2} MiB > {:.2} MiB）",
                    raw_bytes.len() as f64 / (1024.0 * 1024.0),
                    MAX_IMAGE_RAW_BYTES as f64 / (1024.0 * 1024.0)
                );
            }
            let size = raw_bytes.len();
            let payload = ChatPayload::Image {
                caption: enc_caption,
                file_name: enc_name,
                mime_type: enc_mime,
                image_b64: enc_b64,
                size_bytes: size,
            };
            let ct = seal_payload(&enc_room_code, &enc_secret, &payload)?;
            Ok((ct, size))
        })
        .await
        .context("加密图片工作线程异常退出")??;

        let msg_id = uuid::Uuid::new_v4().to_string();
        let timestamp_ms = Utc::now().timestamp_millis();
        let envelope = EncryptedEnvelope {
            msg_id: msg_id.clone(),
            room_hash: room_hash(&room.room_code),
            sender_id: client_id.clone(),
            sender_name: device_name.clone(),
            timestamp_ms,
            ciphertext_b64,
        };

        sess.ctrl_tx
            .send(ControlMessage::Envelope {
                envelope: envelope.clone(),
            })
            .await
            .map_err(|_| anyhow!("发送通道已关闭，当前连接可能已中断"))?;

        let data_url = format!("data:{};base64,{}", norm_mime, clean_b64);
        let view = ChatMessageView {
            msg_id,
            room_id: room.id,
            room_code: room.room_code,
            sender_id: client_id,
            sender_name: device_name,
            is_mine: true,
            msg_kind: "image".to_string(),
            text: caption,
            image_data_url: Some(data_url),
            image_name: Some(clean_name.clone()),
            image_size: Some(size_bytes),
            audio_data_url: None,
            audio_name: None,
            audio_size: None,
            audio_duration_ms: None,
            timestamp_ms,
        };

        self.cache_local_envelope(envelope).await;
        self.append_message_view(view.clone()).await;
        self.push_log(
            "INFO",
            "chat",
            format!("已端到端加密发送图片 {} ({} 字节)", clean_name, size_bytes),
        )
        .await;
        Ok(view)
    }

    /// 在指定房间发送一条端到端加密语音消息（浏览器/WebView MediaRecorder 或原生录音产出的 Opus/AAC 等音频）
    pub async fn send_audio(
        &self,
        room_id: &str,
        file_name: String,
        mime_type: String,
        audio_b64: String,
        duration_ms: u64,
    ) -> Result<ChatMessageView> {
        let norm_mime = normalize_audio_mime(&mime_type)?;
        if duration_ms == 0 {
            bail!("语音时长必须大于 0");
        }
        if duration_ms > MAX_AUDIO_DURATION_MS {
            bail!(
                "语音时长超出上限（{:.1} 秒 > {:.1} 秒）",
                duration_ms as f64 / 1000.0,
                MAX_AUDIO_DURATION_MS as f64 / 1000.0
            );
        }
        let sess = self
            .session
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("尚未连接中转服务端，请先建立连接"))?;

        let (room, client_id, device_name) = {
            let cfg = self.config.read().await;
            let room = cfg
                .rooms
                .iter()
                .find(|r| r.id == room_id)
                .cloned()
                .ok_or_else(|| anyhow!("未找到指定房间: {}", room_id))?;
            (room, cfg.client_id.clone(), cfg.device_name.clone())
        };

        let clean_name = if file_name.trim().is_empty() {
            format!(
                "voice-{}.{}",
                Utc::now().timestamp_millis(),
                audio_mime_extension(&norm_mime)
            )
        } else {
            file_name.trim().to_string()
        };
        let clean_b64 = strip_data_url_prefix(&audio_b64);

        // 将 Base64 解码校验、体积检查与大块加密下沉到阻塞线程池，避免阻塞网络协程
        let enc_room_code = room.room_code.clone();
        let enc_secret = room.secret.clone();
        let enc_name = clean_name.clone();
        let enc_mime = norm_mime.clone();
        let enc_b64 = clean_b64.clone();
        let (ciphertext_b64, size_bytes) =
            tokio::task::spawn_blocking(move || -> Result<(String, usize)> {
                let raw_bytes = base64::engine::general_purpose::STANDARD
                    .decode(&enc_b64)
                    .context("语音 Base64 数据解码失败")?;
                if raw_bytes.is_empty() {
                    bail!("语音内容为空");
                }
                if raw_bytes.len() > MAX_AUDIO_RAW_BYTES {
                    bail!(
                        "语音原始大小超出上限（{:.2} MiB > {:.2} MiB）",
                        raw_bytes.len() as f64 / (1024.0 * 1024.0),
                        MAX_AUDIO_RAW_BYTES as f64 / (1024.0 * 1024.0)
                    );
                }
                let size = raw_bytes.len();
                let payload = ChatPayload::Audio {
                    file_name: enc_name,
                    mime_type: enc_mime,
                    audio_b64: enc_b64,
                    size_bytes: size,
                    duration_ms,
                };
                let ct = seal_payload(&enc_room_code, &enc_secret, &payload)?;
                Ok((ct, size))
            })
            .await
            .context("加密语音工作线程异常退出")??;

        let msg_id = uuid::Uuid::new_v4().to_string();
        let timestamp_ms = Utc::now().timestamp_millis();
        let envelope = EncryptedEnvelope {
            msg_id: msg_id.clone(),
            room_hash: room_hash(&room.room_code),
            sender_id: client_id.clone(),
            sender_name: device_name.clone(),
            timestamp_ms,
            ciphertext_b64,
        };

        sess.ctrl_tx
            .send(ControlMessage::Envelope {
                envelope: envelope.clone(),
            })
            .await
            .map_err(|_| anyhow!("发送通道已关闭，当前连接可能已中断"))?;

        let data_url = format!("data:{};base64,{}", norm_mime, clean_b64);
        let view = ChatMessageView {
            msg_id,
            room_id: room.id,
            room_code: room.room_code,
            sender_id: client_id,
            sender_name: device_name,
            is_mine: true,
            msg_kind: "audio".to_string(),
            text: String::new(),
            image_data_url: None,
            image_name: None,
            image_size: None,
            audio_data_url: Some(data_url),
            audio_name: Some(clean_name.clone()),
            audio_size: Some(size_bytes),
            audio_duration_ms: Some(duration_ms),
            timestamp_ms,
        };

        self.cache_local_envelope(envelope).await;
        self.append_message_view(view.clone()).await;
        self.push_log(
            "INFO",
            "chat",
            format!(
                "已端到端加密发送语音 {}（{:.1} 秒，{} 字节）",
                clean_name,
                duration_ms as f64 / 1000.0,
                size_bytes
            ),
        )
        .await;
        Ok(view)
    }

    /// 发送一条端到端加密的实时语音通话数据包（信令或 16 kHz PCM 音频帧）。
    /// payload 在本地用房间密钥派生出的 XChaCha20-Poly1305 密钥加密后，才交给服务端按 room_hash 盲转发。
    pub async fn send_call_payload(&self, room_id: &str, payload: serde_json::Value) -> Result<()> {
        if !payload.is_object() {
            bail!("通话数据包必须是 JSON 对象");
        }
        let json = serde_json::to_vec(&payload).context("序列化通话数据包失败")?;
        if json.len() > 64 * 1024 {
            bail!("通话数据包过大（{} 字节 > 65536 字节）", json.len());
        }

        let (room_hash_value, ciphertext_b64) = {
            let cfg = self.config.read().await;
            let room = cfg
                .rooms
                .iter()
                .find(|r| r.id == room_id)
                .cloned()
                .ok_or_else(|| anyhow!("未找到指定房间: {}", room_id))?;
            let hash = room_hash(&room.room_code);
            let key = E2eeKeyMaterial::derive(
                room.secret.trim(),
                &format!("room:{}", room.room_code.trim()),
            );
            let sealed = seal_bytes(&key, &json).context("加密通话数据包失败")?;
            (
                hash,
                base64::engine::general_purpose::STANDARD.encode(sealed),
            )
        };

        let sess = self
            .session
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("尚未连接中转服务端，请先建立连接"))?;
        sess.ctrl_tx
            .send(ControlMessage::CallOp {
                room_hash: room_hash_value,
                payload_b64: ciphertext_b64,
            })
            .await
            .map_err(|_| anyhow!("发送通道已关闭，当前连接可能已中断"))?;
        Ok(())
    }

    /// 取出并清空已解密的实时通话收件队列（由桌面端/Android 前端以短间隔轮询）
    pub async fn poll_call_payloads(&self) -> Vec<CallInboxItem> {
        let mut inbox = self.call_inbox.lock().await;
        inbox.drain(..).collect()
    }

    /// 清空指定房间的本地已解密消息及对应密文缓存
    pub async fn clear_room_messages(&self, room_id: &str) {
        let target_hash = {
            let cfg = self.config.read().await;
            cfg.rooms
                .iter()
                .find(|r| r.id == room_id)
                .map(|r| room_hash(&r.room_code))
        };

        self.messages.write().await.retain(|m| m.room_id != room_id);
        if let Some(rh) = target_hash {
            self.raw_envelopes
                .write()
                .await
                .retain(|e| e.room_hash != rh);
        }
    }

    /// 启动内置本机测试服务端并自动连接（便于单机开箱体验与端到端联调）
    pub async fn start_local_test_server(self: &Arc<Self>) -> Result<LocalServerStatus> {
        {
            let guard = self.local_server.lock().await;
            if let Some(rt) = guard.as_ref() {
                return Ok(rt.status.clone());
            }
        }

        let token = {
            let cfg = self.config.read().await;
            let t = cfg.server_token.trim().to_string();
            if t.is_empty() {
                "aerochat-local-test".to_string()
            } else {
                t
            }
        };

        let server_cfg = ServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            web_bind_addr: None,
            token: token.clone(),
        };
        let handle = start_server(server_cfg).await?;
        let addr = handle.quic_addr.to_string();
        let web_url = format!("http://{}", handle.web_addr);
        let status = LocalServerStatus {
            running: true,
            addr: addr.clone(),
            web_url,
        };

        *self.local_server.lock().await = Some(LocalServerRuntime {
            handle,
            status: status.clone(),
        });

        {
            let mut cfg = self.config.write().await;
            cfg.server_addr = addr.clone();
            cfg.server_token = token;
        }
        self.save_config().await?;
        self.push_log(
            "INFO",
            "local-server",
            format!("内置本机测试服已启动于 {}，正在自动连接...", addr),
        )
        .await;

        self.connect().await?;
        Ok(status)
    }

    /// 停止内置本机测试服务端
    pub async fn stop_local_test_server(&self) {
        if let Some(rt) = self.local_server.lock().await.take() {
            rt.handle.shutdown();
            self.push_log("INFO", "local-server", "已停止内置本机测试服务端")
                .await;
        }
    }

    /// 向服务端申请签发一个 5 分钟（或指定 TTL）限时短邀请票据（不含永久主令牌，防止链接被转发滥用）
    pub async fn create_invite_ticket(&self, ttl_secs: u64) -> Result<(String, i64)> {
        let sess = self
            .session
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("请先连接服务器后再生成 5 分钟限时邀请链接"))?;
        let request_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.ticket_waiters
            .lock()
            .await
            .insert(request_id.clone(), tx);

        if sess
            .ctrl_tx
            .send(ControlMessage::CreateInviteTicket {
                request_id: request_id.clone(),
                ttl_secs,
            })
            .await
            .is_err()
        {
            self.ticket_waiters.lock().await.remove(&request_id);
            bail!("控制信道已断开，无法签发限时票据");
        }

        let res = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| anyhow!("等待服务端签发限时邀请票据超时"))?
            .map_err(|_| anyhow!("票据等待通道已关闭"))?;

        match res {
            ControlMessage::InviteTicketResult {
                ok: true,
                ticket,
                expires_at_ms,
                ..
            } => {
                self.push_log(
                    "INFO",
                    "invite",
                    format!("已签发 {} 秒限时短邀请票据 {}", ttl_secs, ticket),
                )
                .await;
                Ok((ticket, expires_at_ms))
            }
            ControlMessage::InviteTicketResult {
                ok: false, message, ..
            } => bail!("{}", message),
            _ => bail!("收到异常票据应答"),
        }
    }

    /// 一键切换便携模式（exe 同级 `aerochat.json` <-> `%APPDATA%\AeroChat\aerochat.json`）
    pub async fn toggle_portable_mode(&self, enable: bool) -> Result<(String, bool)> {
        let cfg = self.config.read().await.clone();
        let (new_path, is_portable) = set_portable_mode(enable, &cfg)?;
        *self.config_path.write().await = new_path.clone();
        *self.portable_mode.write().await = is_portable;
        self.push_log(
            "INFO",
            "config",
            format!(
                "已切换至{}：{}",
                if is_portable {
                    "便携模式"
                } else {
                    "标准系统目录模式"
                },
                new_path.display()
            ),
        )
        .await;
        Ok((new_path.display().to_string(), is_portable))
    }

    /// 获取当前引擎全量快照（供 UI 轮询/渲染或测试断言）
    pub async fn snapshot(&self) -> ChatSnapshot {
        let local_server = self
            .local_server
            .lock()
            .await
            .as_ref()
            .map(|rt| rt.status.clone())
            .unwrap_or_default();

        ChatSnapshot {
            connection_state: self.conn_state.read().await.clone(),
            transport_label: self.transport_label.read().await.clone(),
            status_message: self.status_message.read().await.clone(),
            rtt_ms: *self.rtt_ms.read().await,
            portable_mode: *self.portable_mode.read().await,
            config_path: self.config_path.read().await.display().to_string(),
            config: self.config.read().await.clone(),
            online_peers: self.online_peers.read().await.clone(),
            messages: self.messages.read().await.iter().cloned().collect(),
            logs: self.logs.read().await.iter().cloned().collect(),
            local_server,
        }
    }

    // ======================= 内部连接与加密处理逻辑 =======================

    /// 指数退避自动重连守护循环
    async fn run_resilient_connection_loop(self: Arc<Self>, cancel: CancellationToken) {
        let mut backoff_ms = 500u64;
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let (server_addr, server_token) = {
                let cfg = self.config.read().await;
                (
                    cfg.server_addr.trim().to_string(),
                    cfg.server_token.trim().to_string(),
                )
            };
            if server_addr.is_empty() {
                *self.conn_state.write().await = ConnectionState::Disconnected;
                *self.status_message.write().await = "未配置中转服务端地址".to_string();
                break;
            }

            self.push_log(
                "INFO",
                "transport",
                format!("正在连接中转服务端 {} ...", server_addr),
            )
            .await;

            match self
                .establish_and_serve_once(&server_addr, &server_token, &cancel)
                .await
            {
                Ok(()) => {
                    if cancel.is_cancelled() {
                        break;
                    }
                    backoff_ms = 500;
                }
                Err(e) => {
                    if cancel.is_cancelled() {
                        break;
                    }
                    self.push_log("WARN", "transport", format!("连接中断或失败: {:#}", e))
                        .await;
                    *self.status_message.write().await = format!("重连中: {}", e);
                }
            }

            // 清理本次断开的会话状态
            *self.session.write().await = None;
            *self.rtt_ms.write().await = None;
            *self.transport_label.write().await = String::new();
            self.online_peers.write().await.clear();
            self.call_inbox.lock().await.clear();

            if cancel.is_cancelled() {
                break;
            }
            *self.conn_state.write().await = ConnectionState::Reconnecting;
            self.push_log(
                "INFO",
                "transport",
                format!("{}ms 后自动尝试重连...", backoff_ms),
            )
            .await;

            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
            backoff_ms = (backoff_ms * 2).min(5000);
        }
    }

    /// 单次建连：2s 优先 QUIC (UDP)，失败后无缝回退至抗量子 ML-KEM-768 加密 TCP-Mux
    async fn establish_and_serve_once(
        self: &Arc<Self>,
        server_addr: &str,
        server_token: &str,
        outer_cancel: &CancellationToken,
    ) -> Result<()> {
        // 1. 解析目标地址（支持 IP:Port 与 域名:Port）
        let remote_addr: SocketAddr = if let Ok(sock) = server_addr.parse::<SocketAddr>() {
            sock
        } else {
            tokio::net::lookup_host(server_addr)
                .await
                .with_context(|| format!("解析服务端地址 {} 失败", server_addr))?
                .next()
                .ok_or_else(|| anyhow!("服务端地址 {} 解析结果为空", server_addr))?
        };

        // 2. 目标为 loopback 时显式绑定 127.0.0.1 / ::1，防止 Windows 沙盒或多网卡路由绑定 0.0.0.0 失败
        let bind_ip = if remote_addr.is_ipv6() {
            if remote_addr.ip().is_loopback() {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            }
        } else if remote_addr.ip().is_loopback() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };

        let client_cfg = build_client_config(None)?;
        let mut endpoint = quinn::Endpoint::client(SocketAddr::new(bind_ip, 0))
            .with_context(|| format!("绑定本地 UDP QUIC 套接字 {} 失败", bind_ip))?;
        endpoint.set_default_client_config(client_cfg);

        // 3. IP 地址做 SNI 时自动回退为 aerochat.local
        let sni = extract_sni(server_addr);
        let quic_conn_res: Result<quinn::Connection, String> = match endpoint.connect(remote_addr, &sni) {
            Ok(connecting) => match tokio::time::timeout(Duration::from_secs(2), connecting).await {
                Ok(Ok(qconn)) => Ok(qconn),
                Ok(Err(e)) => Err(format!("QUIC 握手失败: {}", e)),
                Err(_) => Err("QUIC 2s 连接超时".to_string()),
            },
            Err(e) => Err(format!("发起 QUIC 连接失败: {}", e)),
        };

        let (conn, quic_endpoint_guard): (AeroConn, Option<quinn::Endpoint>) = match quic_conn_res {
            Ok(qconn) => (AeroConn::Quic(qconn), Some(endpoint)),
            Err(reason) => {
                endpoint.close(0u32.into(), b"fallback to tcp-mux");
                self.push_log(
                    "INFO",
                    "transport",
                    format!(
                        "UDP QUIC 通道不可用（{}），自动无缝切换至 ML-KEM-768 加密 TCP-Mux...",
                        reason
                    ),
                )
                .await;
                let tcp = tokio::time::timeout(
                    Duration::from_secs(6),
                    TcpStream::connect(remote_addr),
                )
                .await
                .context("加密 TCP-Mux 连接超时")?
                .with_context(|| format!("连接 TCP 服务端 {} 失败", remote_addr))?;
                let mux_sess = tokio::time::timeout(
                    Duration::from_secs(6),
                    TcpMuxSession::establish(tcp, server_token, true),
                )
                .await
                .context("ML-KEM-768 加密 TCP-Mux 握手超时")??;
                (AeroConn::TcpMux(mux_sess), None)
            }
        };

        // 4. 打开主控双向流并完成 Hello -> AuthChallenge -> AuthResponse(HMAC) -> AuthResult 握手
        let ctrl_stream = conn.open_bi().await.context("打开主控双向流失败")?;
        let (mut ctrl_recv, mut ctrl_send) = ctrl_stream.into_split();

        write_frame(
            &mut ctrl_send,
            &ControlMessage::Hello {
                version: PROTOCOL_VERSION,
            },
        )
        .await?;

        let nonce = match read_frame::<_, ControlMessage>(&mut ctrl_recv).await? {
            ControlMessage::AuthChallenge { nonce, .. } => nonce,
            other => bail!("期望 AuthChallenge，收到: {:?}", other),
        };

        let (client_id, device_name, room_hashes) = {
            let cfg = self.config.read().await;
            let hashes = cfg
                .rooms
                .iter()
                .map(|r| room_hash(&r.room_code))
                .collect::<Vec<_>>();
            (cfg.client_id.clone(), cfg.device_name.clone(), hashes)
        };

        let now = Utc::now().timestamp();
        let mac_hex = compute_auth_mac(server_token, &nonce, &client_id, now);
        write_frame(
            &mut ctrl_send,
            &ControlMessage::AuthResponse {
                version: PROTOCOL_VERSION,
                client_id,
                device_name,
                timestamp: now,
                mac_hex,
            },
        )
        .await?;

        match read_frame::<_, ControlMessage>(&mut ctrl_recv).await? {
            ControlMessage::AuthResult { ok: true, .. } => {}
            ControlMessage::AuthResult {
                ok: false, message, ..
            } => bail!("服务端拒绝认证: {}", message),
            other => bail!("收到非预期认证响应: {:?}", other),
        }

        // 5. 握手成功，登记活跃会话并启动写协程 + 3s 心跳测速协程
        let sess_cancel = outer_cancel.child_token();
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlMessage>(256);
        let active_sess = Arc::new(ActiveSession {
            conn: conn.clone(),
            ctrl_tx: ctrl_tx.clone(),
            cancel: sess_cancel.clone(),
        });

        let label = conn.transport_label().to_string();
        *self.session.write().await = Some(active_sess);
        *self.conn_state.write().await = ConnectionState::Connected;
        *self.transport_label.write().await = label.clone();
        *self.status_message.write().await = format!("已连接 {} ({})", server_addr, label);
        self.push_log(
            "INFO",
            "transport",
            format!("{} 握手与防重放 HMAC 认证成功", label),
        )
        .await;

        let writer_cancel = sess_cancel.clone();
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

        // 立即上报匿名房间哈希订阅列表
        let _ = ctrl_tx
            .send(ControlMessage::SubscribeRooms { room_hashes })
            .await;

        // 3s 心跳测 RTT 协程
        let hb_tx = ctrl_tx.clone();
        let hb_cancel = sess_cancel.clone();
        let heartbeat_task = tokio::spawn(async move {
            let mut seq = 1u64;
            let mut ticker = tokio::time::interval(Duration::from_secs(3));
            loop {
                tokio::select! {
                    _ = hb_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let ping = ControlMessage::Ping {
                            seq,
                            client_ms: Utc::now().timestamp_millis(),
                        };
                        seq = seq.wrapping_add(1);
                        if hb_tx.send(ping).await.is_err() {
                            hb_cancel.cancel();
                            break;
                        }
                    }
                }
            }
        });

        // 6. 主控读循环：处理心跳回执、在线成员广播与密文信封
        let mut loop_err: Option<anyhow::Error> = None;
        loop {
            let frame_res = tokio::select! {
                _ = sess_cancel.cancelled() => break,
                res = read_frame::<_, ControlMessage>(&mut ctrl_recv) => res,
            };
            let msg = match frame_res {
                Ok(m) => m,
                Err(e) => {
                    loop_err = Some(e);
                    break;
                }
            };

            match msg {
                ControlMessage::Pong { client_ms, .. } => {
                    let rtt = (Utc::now().timestamp_millis() - client_ms).max(0) as u64;
                    *self.rtt_ms.write().await = Some(rtt);
                }
                ControlMessage::PresenceList { peers } => {
                    *self.online_peers.write().await = peers;
                }
                ControlMessage::Envelope { envelope } => {
                    self.handle_incoming_envelope(envelope).await;
                }
                ControlMessage::CallOp {
                    room_hash: room_hash_hex,
                    payload_b64,
                } => {
                    self.handle_incoming_call_op(room_hash_hex, payload_b64).await;
                }
                ControlMessage::EnvelopeAck { msg_id } => {
                    tracing::debug!(msg_id = %msg_id, "服务端已确认并广播密文信封");
                }
                ControlMessage::InviteTicketResult {
                    request_id,
                    ok,
                    ticket,
                    expires_at_ms,
                    message,
                } => {
                    if let Some(tx) = self.ticket_waiters.lock().await.remove(&request_id) {
                        let _ = tx.send(ControlMessage::InviteTicketResult {
                            request_id,
                            ok,
                            ticket,
                            expires_at_ms,
                            message,
                        });
                    }
                }
                _ => {}
            }
        }

        // 7. 清理资源
        sess_cancel.cancel();
        writer_task.abort();
        heartbeat_task.abort();
        conn.close(b"session ended");
        if let Some(ep) = quic_endpoint_guard {
            ep.close(0u32.into(), b"session ended");
        }

        if let Some(err) = loop_err {
            if !outer_cancel.is_cancelled() {
                return Err(err);
            }
        }
        Ok(())
    }

    /// 缓存原始密文信封到本地有界队列（去重并限制条数与总字节）
    async fn cache_local_envelope(&self, envelope: EncryptedEnvelope) {
        let incoming_bytes = envelope.ciphertext_b64.len();
        if incoming_bytes > MAX_LOCAL_RAW_BYTES {
            return;
        }
        let mut cache = self.raw_envelopes.write().await;
        if cache.iter().any(|e| e.msg_id == envelope.msg_id) {
            return;
        }
        let mut total_bytes: usize = cache.iter().map(|e| e.ciphertext_b64.len()).sum();
        while cache.len() >= MAX_LOCAL_RAW_ENVELOPES
            || total_bytes + incoming_bytes > MAX_LOCAL_RAW_BYTES
        {
            if let Some(old) = cache.pop_front() {
                total_bytes = total_bytes.saturating_sub(old.ciphertext_b64.len());
            } else {
                break;
            }
        }
        cache.push_back(envelope);
    }

    /// 将已解密消息写入本地视图列表（按 msg_id 去重并按时间递增排序）
    async fn append_message_view(&self, view: ChatMessageView) {
        let mut msgs = self.messages.write().await;
        if msgs.iter().any(|m| m.msg_id == view.msg_id) {
            return;
        }
        msgs.push_back(view);
        // 保持时间顺序（补发历史密文或重解缓存后依然按时间轴排列）
        let mut sorted: Vec<ChatMessageView> = msgs.drain(..).collect();
        sorted.sort_by_key(|m| m.timestamp_ms);
        if sorted.len() > MAX_LOCAL_MESSAGES {
            let drop_n = sorted.len() - MAX_LOCAL_MESSAGES;
            sorted.drain(0..drop_n);
        }
        msgs.extend(sorted);
    }

    /// 处理一条从服务端收到的密文信封：先缓存密文，再查找匹配房间并在工作线程池解密
    async fn handle_incoming_envelope(&self, envelope: EncryptedEnvelope) {
        self.cache_local_envelope(envelope.clone()).await;

        // 若本地已有该 msg_id 的已解密视图，直接跳过
        if self
            .messages
            .read()
            .await
            .iter()
            .any(|m| m.msg_id == envelope.msg_id)
        {
            return;
        }

        let (my_client_id, matched_room) = {
            let cfg = self.config.read().await;
            let room = cfg
                .rooms
                .iter()
                .find(|r| room_hash(&r.room_code) == envelope.room_hash)
                .cloned();
            (cfg.client_id.clone(), room)
        };

        let Some(room) = matched_room else {
            return;
        };

        if let Some(view) = try_decrypt_envelope_blocking(envelope, room, my_client_id).await {
            self.append_message_view(view).await;
        } else {
            self.push_log(
                "WARN",
                "e2ee",
                "收到匹配房间的密文信封，但本地密钥认证解密失败（对方可能使用了不同密钥）",
            )
            .await;
        }
    }

    /// 处理服务端盲转发来的实时通话数据包：用匹配房间密钥认证解密后推入收件队列
    async fn handle_incoming_call_op(&self, room_hash_hex: String, payload_b64: String) {
        let matched_room = {
            let cfg = self.config.read().await;
            cfg.rooms
                .iter()
                .find(|r| room_hash(&r.room_code) == room_hash_hex)
                .cloned()
        };
        let Some(room) = matched_room else {
            return;
        };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(payload_b64.trim()) else {
            return;
        };
        let key = E2eeKeyMaterial::derive(
            room.secret.trim(),
            &format!("room:{}", room.room_code.trim()),
        );
        let Ok(plain) = open_bytes(&key, &raw) else {
            // 密钥不匹配或密文被篡改：按零知识原则静默丢弃
            return;
        };
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&plain) else {
            return;
        };
        if !payload.is_object() {
            return;
        }
        let mut inbox = self.call_inbox.lock().await;
        // 队列封顶，防止前端长期不轮询时内存无限增长
        if inbox.len() >= 2048 {
            inbox.pop_front();
        }
        inbox.push_back(CallInboxItem {
            room_id: room.id,
            payload,
        });
    }

    /// 使用当前房间配置重新尝试解密所有尚未解开的本地密文缓存
    async fn redecrypt_cached_envelopes(&self) {
        let (my_client_id, rooms) = {
            let cfg = self.config.read().await;
            (cfg.client_id.clone(), cfg.rooms.clone())
        };
        let existing_ids: HashSet<String> = self
            .messages
            .read()
            .await
            .iter()
            .map(|m| m.msg_id.clone())
            .collect();
        let envelopes: Vec<EncryptedEnvelope> = self
            .raw_envelopes
            .read()
            .await
            .iter()
            .filter(|e| !existing_ids.contains(&e.msg_id))
            .cloned()
            .collect();

        for env in envelopes {
            let Some(room) = rooms
                .iter()
                .find(|r| room_hash(&r.room_code) == env.room_hash)
                .cloned()
            else {
                continue;
            };
            if let Some(view) =
                try_decrypt_envelope_blocking(env, room, my_client_id.clone()).await
            {
                self.append_message_view(view).await;
            }
        }
    }
}

/// 在 Tokio 阻塞线程池并行执行 XChaCha20-Poly1305 解密，防止大图解密阻塞网络事件循环
async fn try_decrypt_envelope_blocking(
    envelope: EncryptedEnvelope,
    room: ChatRoomConfig,
    my_client_id: String,
) -> Option<ChatMessageView> {
    tokio::task::spawn_blocking(move || {
        let payload = open_payload(&room.room_code, &room.secret, &envelope.ciphertext_b64).ok()?;
        let is_mine = envelope.sender_id == my_client_id;
        let view = match payload {
            ChatPayload::Text { text } => ChatMessageView {
                msg_id: envelope.msg_id,
                room_id: room.id,
                room_code: room.room_code,
                sender_id: envelope.sender_id,
                sender_name: envelope.sender_name,
                is_mine,
                msg_kind: "text".to_string(),
                text,
                image_data_url: None,
                image_name: None,
                image_size: None,
                audio_data_url: None,
                audio_name: None,
                audio_size: None,
                audio_duration_ms: None,
                timestamp_ms: envelope.timestamp_ms,
            },
            ChatPayload::Image {
                caption,
                file_name,
                mime_type,
                image_b64,
                size_bytes,
            } => {
                let norm_mime = normalize_image_mime(&mime_type).ok()?;
                let data_url = format!("data:{};base64,{}", norm_mime, image_b64.trim());
                ChatMessageView {
                    msg_id: envelope.msg_id,
                    room_id: room.id,
                    room_code: room.room_code,
                    sender_id: envelope.sender_id,
                    sender_name: envelope.sender_name,
                    is_mine,
                    msg_kind: "image".to_string(),
                    text: caption,
                    image_data_url: Some(data_url),
                    image_name: Some(file_name),
                    image_size: Some(size_bytes),
                    audio_data_url: None,
                    audio_name: None,
                    audio_size: None,
                    audio_duration_ms: None,
                    timestamp_ms: envelope.timestamp_ms,
                }
            }
            ChatPayload::Audio {
                file_name,
                mime_type,
                audio_b64,
                size_bytes,
                duration_ms,
            } => {
                let norm_mime = normalize_audio_mime(&mime_type).ok()?;
                let data_url = format!("data:{};base64,{}", norm_mime, audio_b64.trim());
                ChatMessageView {
                    msg_id: envelope.msg_id,
                    room_id: room.id,
                    room_code: room.room_code,
                    sender_id: envelope.sender_id,
                    sender_name: envelope.sender_name,
                    is_mine,
                    msg_kind: "audio".to_string(),
                    text: String::new(),
                    image_data_url: None,
                    image_name: None,
                    image_size: None,
                    audio_data_url: Some(data_url),
                    audio_name: Some(file_name),
                    audio_size: Some(size_bytes),
                    audio_duration_ms: Some(duration_ms),
                    timestamp_ms: envelope.timestamp_ms,
                }
            }
        };
        Some(view)
    })
    .await
    .ok()
    .flatten()
}

/// 提取 QUIC TLS SNI：若目标主机为 IPv4/IPv6 字面量则统一回退为 aerochat.local
fn extract_sni(server_addr: &str) -> String {
    let trimmed = server_addr.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if let Some((h, _port)) = trimmed.rsplit_once(':') {
        h
    } else {
        trimmed
    };
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        "aerochat.local".to_string()
    } else {
        host.to_string()
    }
}

/// 校验并规范化受支持的图片 MIME 类型
fn normalize_image_mime(mime: &str) -> Result<String> {
    match mime.trim().to_ascii_lowercase().as_str() {
        "image/png" => Ok("image/png".to_string()),
        "image/jpeg" | "image/jpg" => Ok("image/jpeg".to_string()),
        "image/webp" => Ok("image/webp".to_string()),
        "image/gif" => Ok("image/gif".to_string()),
        other => bail!("不支持的图片 MIME 类型: {}（仅支持 PNG/JPEG/WebP/GIF）", other),
    }
}

/// 根据图片 MIME 返回默认扩展名
fn mime_extension(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        _ => "bin",
    }
}

/// 校验并规范化受支持的语音 MIME 类型（剥离 `;codecs=opus` 等参数）
fn normalize_audio_mime(mime: &str) -> Result<String> {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "audio/webm" => Ok("audio/webm".to_string()),
        "audio/ogg" => Ok("audio/ogg".to_string()),
        "audio/mp4" | "audio/x-m4a" | "audio/m4a" => Ok("audio/mp4".to_string()),
        "audio/mpeg" | "audio/mp3" => Ok("audio/mpeg".to_string()),
        "audio/wav" | "audio/x-wav" | "audio/wave" => Ok("audio/wav".to_string()),
        "audio/aac" => Ok("audio/aac".to_string()),
        other => bail!(
            "不支持的语音 MIME 类型: {}（仅支持 WebM/Ogg/MP4/MP3/WAV/AAC）",
            other
        ),
    }
}

/// 根据语音 MIME 返回默认文件扩展名
fn audio_mime_extension(mime: &str) -> &'static str {
    match mime {
        "audio/webm" => "webm",
        "audio/ogg" => "ogg",
        "audio/mp4" => "m4a",
        "audio/mpeg" => "mp3",
        "audio/wav" => "wav",
        "audio/aac" => "aac",
        _ => "bin",
    }
}

/// 兼容去掉可能携带的 `data:...;base64,` 前缀，返回纯 Base64 字符串
fn strip_data_url_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((_, rest)) = trimmed.split_once(";base64,") {
        rest.trim().to_string()
    } else {
        trimmed.to_string()
    }
}
