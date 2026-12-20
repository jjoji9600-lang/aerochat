//! AeroChat 端到端集成测试：真实双栈服务端 + 多客户端在线感知、E2EE 文字/高清 PNG 图片互通、错密钥隔离与后上线密文补发

use aerochat_core::config::ChatAppConfig;
use aerochat_core::engine::{AeroChatEngine, ConnectionState};
use aerochat_proto::types::ChatRoomConfig;
use aerochat_server::{start_server, ServerConfig};
use base64::Engine as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// 构造隔离临时配置文件路径，避免污染本机真实配置
fn temp_cfg_path(tag: &str) -> PathBuf {
    std::env::temp_dir()
        .join(format!("aerochat_e2e_{}_{}", tag, uuid::Uuid::new_v4()))
        .join("aerochat.json")
}

/// 构造客户端配置
fn make_client_config(
    client_id: &str,
    device_name: &str,
    server_addr: &str,
    server_token: &str,
    room: ChatRoomConfig,
) -> ChatAppConfig {
    ChatAppConfig {
        client_id: client_id.to_string(),
        device_name: device_name.to_string(),
        server_addr: server_addr.to_string(),
        server_token: server_token.to_string(),
        active_room_id: room.id.clone(),
        rooms: vec![room],
        auto_connect: false,
        minimize_to_tray: false,
    }
}

/// 轮询等待条件满足（带超时，避免偶发调度延迟导致误判）
async fn wait_until<F, Fut>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// 生成合法 PNG 字节样本（含标准 PNG 魔数、IHDR、自定义数据块与 IEND，方便校验字节级无损传输）
fn sample_png_bytes() -> Vec<u8> {
    // 标准 1x1 红色 PNG 图像（67 字节）+ 额外测试注释字节验证无损
    let mut png = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR length & type
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
        0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE, // bit depth, color, crc
        0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, // IDAT
        0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD,
        0x8D, 0xB0, // IDAT data + crc
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82, // IEND
    ];
    // 追加一段可验证二进制特征（模拟大尺寸图片数据块，检验无损）
    for i in 0..4096usize {
        png.push((i % 251) as u8);
    }
    png
}

#[tokio::test]
async fn e2e_chat_presence_text_image_wrong_key_and_late_joiner() {
    let token = "e2e-pqc-token-2026";
    let srv = start_server(ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        web_bind_addr: None,
        token: token.to_string(),
    })
    .await
    .expect("启动真实 aerochat-server 失败");
    let server_addr = srv.quic_addr.to_string();

    let shared_room = ChatRoomConfig {
        id: "room-main".to_string(),
        name: "极密图文频道".to_string(),
        room_code: "secret-channel-01".to_string(),
        secret: "super-strong-e2ee-key-999".to_string(),
    };

    // 1. 启动 PC 与 Phone 两个合法客户端并连入服务端
    let pc_path = temp_cfg_path("pc");
    let phone_path = temp_cfg_path("phone");
    let pc: Arc<AeroChatEngine> = AeroChatEngine::from_config(
        make_client_config("pc-001", "Workstation-PC", &server_addr, token, shared_room.clone()),
        pc_path.clone(),
        false,
    );
    let phone: Arc<AeroChatEngine> = AeroChatEngine::from_config(
        make_client_config("phone-002", "Android-Phone", &server_addr, token, shared_room.clone()),
        phone_path.clone(),
        false,
    );

    pc.connect().await.expect("PC 发起连接失败");
    phone.connect().await.expect("Phone 发起连接失败");

    // 场景 1：验证双方连接成功且在线成员列表 PresenceList 互见
    let presence_ok = wait_until(Duration::from_secs(8), || {
        let pc = pc.clone();
        let phone = phone.clone();
        async move {
            let s1 = pc.snapshot().await;
            let s2 = phone.snapshot().await;
            s1.connection_state == ConnectionState::Connected
                && s2.connection_state == ConnectionState::Connected
                && s1.online_peers.iter().any(|p| p.client_id == "phone-002")
                && s2.online_peers.iter().any(|p| p.client_id == "pc-001")
        }
    })
    .await;
    if !presence_ok {
        let s1 = pc.snapshot().await;
        let s2 = phone.snapshot().await;
        panic!(
            "PC 与 Phone 未能在 PresenceList 中互见\nPC state={:?} status={} peers={:?} logs={:?}\nPhone state={:?} status={} peers={:?} logs={:?}",
            s1.connection_state, s1.status_message, s1.online_peers, s1.logs,
            s2.connection_state, s2.status_message, s2.online_peers, s2.logs
        );
    }

    // 额外启动一个同房间暗号但密钥错误的客户端（用于场景 4 验证）
    let wrong_room = ChatRoomConfig {
        id: "room-wrong".to_string(),
        name: "错误密钥设备".to_string(),
        room_code: shared_room.room_code.clone(),
        secret: "completely-wrong-key".to_string(),
    };
    let intruder_path = temp_cfg_path("wrong");
    let wrong_client = AeroChatEngine::from_config(
        make_client_config("wrong-003", "WrongKey-Device", &server_addr, token, wrong_room),
        intruder_path.clone(),
        false,
    );
    wrong_client.connect().await.expect("错密钥客户端连接失败");
    assert!(
        wait_until(Duration::from_secs(8), || {
            let c = wrong_client.clone();
            async move { c.snapshot().await.connection_state == ConnectionState::Connected }
        })
        .await,
        "错密钥客户端未能连上服务端"
    );

    // 场景 2：端到端加密文字互通（PC -> Phone & Phone -> PC）
    let sent_text = pc
        .send_text("room-main", "你好 Phone，这是抗量子端到端加密消息！".to_string())
        .await
        .expect("PC 发送加密文字失败");
    assert!(sent_text.is_mine);
    assert_eq!(sent_text.msg_kind, "text");

    assert!(
        wait_until(Duration::from_secs(5), || {
            let phone = phone.clone();
            async move {
                phone.snapshot().await.messages.iter().any(|m| {
                    m.msg_kind == "text"
                        && m.text == "你好 Phone，这是抗量子端到端加密消息！"
                        && !m.is_mine
                        && m.sender_name == "Workstation-PC"
                })
            }
        })
        .await,
        "Phone 未能解密收到 PC 发送的加密文字"
    );

    let reply_text = phone
        .send_text("room-main", "收到 PC，手机端回传确认！".to_string())
        .await
        .expect("Phone 回复加密文字失败");
    assert_eq!(reply_text.msg_kind, "text");

    assert!(
        wait_until(Duration::from_secs(5), || {
            let pc = pc.clone();
            async move {
                pc.snapshot().await.messages.iter().any(|m| {
                    m.msg_kind == "text"
                        && m.text == "收到 PC，手机端回传确认！"
                        && !m.is_mine
                        && m.sender_name == "Android-Phone"
                })
            }
        })
        .await,
        "PC 未能解密收到 Phone 回复的加密文字"
    );

    // 场景 3：端到端加密图片（含 PNG 字节、文件名、配文）完整无损互通
    let raw_png = sample_png_bytes();
    let raw_png_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_png);
    let expected_data_url = format!("data:image/png;base64,{}", raw_png_b64);

    let sent_img = pc
        .send_image(
            "room-main",
            "高清架构截图配文".to_string(),
            "architecture.png".to_string(),
            "image/png".to_string(),
            raw_png_b64.clone(),
        )
        .await
        .expect("PC 发送端到端加密 PNG 图片失败");
    assert_eq!(sent_img.msg_kind, "image");
    assert_eq!(sent_img.image_size, Some(raw_png.len()));

    assert!(
        wait_until(Duration::from_secs(8), || {
            let phone = phone.clone();
            let expected_url = expected_data_url.clone();
            let expected_len = raw_png.len();
            async move {
                phone.snapshot().await.messages.iter().any(|m| {
                    m.msg_kind == "image"
                        && !m.is_mine
                        && m.text == "高清架构截图配文"
                        && m.image_name.as_deref() == Some("architecture.png")
                        && m.image_size == Some(expected_len)
                        && m.image_data_url.as_deref() == Some(expected_url.as_str())
                })
            }
        })
        .await,
        "Phone 未能完整无损解密 PC 发送的 PNG 图片"
    );

    // 二次校验：对 Phone 解出的 data URL 做 Base64 还原，逐字节比对原始 PNG
    let phone_img = phone
        .snapshot()
        .await
        .messages
        .into_iter()
        .find(|m| m.msg_kind == "image")
        .expect("Phone 应存在已解密图片消息");
    let decoded_b64 = phone_img
        .image_data_url
        .as_deref()
        .unwrap()
        .strip_prefix("data:image/png;base64,")
        .expect("应带有 data:image/png;base64, 前缀");
    let decoded_png = base64::engine::general_purpose::STANDARD
        .decode(decoded_b64)
        .expect("还原 PNG Base64 失败");
    assert_eq!(decoded_png, raw_png, "端到端传输后的 PNG 字节必须与原始字节逐字节一致");

    // 场景 4：错密钥客户端无法解密文字或图片（消息列表为空）
    tokio::time::sleep(Duration::from_millis(400)).await;
    let wrong_snap = wrong_client.snapshot().await;
    assert!(
        wrong_snap.messages.is_empty(),
        "错密钥客户端不应解密出任何消息，实际解出 {} 条",
        wrong_snap.messages.len()
    );

    // 顺带验证：错密钥客户端修正房间密钥后，upsert_room 会自动重解本地缓存密文
    let mut fixed_room = shared_room.clone();
    fixed_room.id = "room-wrong".to_string();
    wrong_client
        .upsert_room(fixed_room, true)
        .await
        .expect("修正房间密钥失败");
    assert!(
        wrong_client
            .snapshot()
            .await
            .messages
            .iter()
            .any(|m| m.msg_kind == "image" && m.image_name.as_deref() == Some("architecture.png")),
        "修正密钥后应自动重解本地已缓存的加密图片"
    );

    // 场景 5：后上线第 3 个客户端（Tablet）自动从服务端补收 backlog 密文并完整解密图片
    let tablet_path = temp_cfg_path("tablet");
    let tablet = AeroChatEngine::from_config(
        make_client_config("tablet-004", "iPad-Tablet", &server_addr, token, shared_room.clone()),
        tablet_path.clone(),
        false,
    );
    tablet.connect().await.expect("后上线第 3 客户端连接失败");

    assert!(
        wait_until(Duration::from_secs(8), || {
            let tablet = tablet.clone();
            let expected_url = expected_data_url.clone();
            let expected_len = raw_png.len();
            async move {
                let snap = tablet.snapshot().await;
                let has_text = snap
                    .messages
                    .iter()
                    .any(|m| m.msg_kind == "text" && m.text == "你好 Phone，这是抗量子端到端加密消息！");
                let has_image = snap.messages.iter().any(|m| {
                    m.msg_kind == "image"
                        && m.text == "高清架构截图配文"
                        && m.image_name.as_deref() == Some("architecture.png")
                        && m.image_size == Some(expected_len)
                        && m.image_data_url.as_deref() == Some(expected_url.as_str())
                });
                snap.connection_state == ConnectionState::Connected && has_text && has_image
            }
        })
        .await,
        "后上线的第 3 个客户端未能自动补收并解密历史加密文字与 PNG 图片"
    );

    // 验证房间防呆：禁止不同房间使用相同 room_code
    let dup_room = ChatRoomConfig {
        id: "room-dup".to_string(),
        name: "重复暗号房间".to_string(),
        room_code: shared_room.room_code.clone(),
        secret: "another-secret".to_string(),
    };
    assert!(
        pc.upsert_room(dup_room, false).await.is_err(),
        "不同房间使用相同 room_code 应被防呆拒绝"
    );

    // 清理连接与临时文件
    pc.disconnect().await;
    phone.disconnect().await;
    wrong_client.disconnect().await;
    tablet.disconnect().await;
    srv.shutdown();

    for p in [pc_path, phone_path, intruder_path, tablet_path] {
        if let Some(dir) = p.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[tokio::test]
async fn e2e_short_invite_ticket_5min_ttl_and_guest_isolation() {
    let master_token = "master-owner-secret-token";
    let srv = start_server(ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        web_bind_addr: None,
        token: master_token.to_string(),
    })
    .await
    .unwrap();

    let server_addr = srv.quic_addr.to_string();
    let room = ChatRoomConfig {
        id: "r1".to_string(),
        name: "限时测试房".to_string(),
        room_code: "short-tk-room".to_string(),
        secret: "room-e2ee-key".to_string(),
    };

    // 1. 房主用主令牌连接并签发 5 分钟（300 秒）短邀请票据
    let owner_path = temp_cfg_path("owner");
    let owner = AeroChatEngine::from_config(
        make_client_config("owner-1", "Owner-PC", &server_addr, master_token, room.clone()),
        owner_path.clone(),
        false,
    );
    owner.connect().await.unwrap();
    assert!(
        wait_until(Duration::from_secs(6), || {
            let o = owner.clone();
            async move { o.snapshot().await.connection_state == ConnectionState::Connected }
        })
        .await,
        "房主应成功连接"
    );

    let (short_ticket, expires_at_ms) = owner.create_invite_ticket(300).await.unwrap();
    assert!(
        short_ticket.starts_with("tk_") && short_ticket.len() == 11,
        "应为 11 位短票据，实际: {}",
        short_ticket
    );
    assert!(expires_at_ms > chrono::Utc::now().timestamp_millis() + 200_000);

    // 2. 访客仅凭 11 位短票据（绝不含主令牌）即可认证进房并解密消息
    let guest_path = temp_cfg_path("guest");
    let guest = AeroChatEngine::from_config(
        make_client_config("guest-1", "Guest-Web", &server_addr, &short_ticket, room.clone()),
        guest_path.clone(),
        false,
    );
    guest.connect().await.unwrap();
    assert!(
        wait_until(Duration::from_secs(6), || {
            let g = guest.clone();
            async move { g.snapshot().await.connection_state == ConnectionState::Connected }
        })
        .await,
        "持 5 分钟短票据的访客应能正常进房"
    );

    owner.send_text("r1", "欢迎 5 分钟限时访客".to_string()).await.unwrap();
    assert!(
        wait_until(Duration::from_secs(6), || {
            let g = guest.clone();
            async move { g.snapshot().await.messages.iter().any(|m| m.text == "欢迎 5 分钟限时访客") }
        })
        .await,
        "访客应收到端到端加密消息"
    );

    // 3. 访客尝试二级签发新票据必须被服务端拒绝
    assert!(
        guest.create_invite_ticket(300).await.is_err(),
        "持临时票据的访客绝不能再签发新的邀请票据"
    );

    owner.disconnect().await;
    guest.disconnect().await;
    srv.shutdown();
    for p in [owner_path, guest_path] {
        if let Some(dir) = p.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[tokio::test]
async fn e2e_audio_message_roundtrip_and_validation() {
    let token = "e2e-audio-token-2026";
    let srv = start_server(ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        web_bind_addr: None,
        token: token.to_string(),
    })
    .await
    .expect("启动音频测试服务端失败");
    let server_addr = srv.quic_addr.to_string();
    let room = ChatRoomConfig {
        id: "room-voice".to_string(),
        name: "语音测试房".to_string(),
        room_code: "secret-voice-room".to_string(),
        secret: "voice-e2ee-key-2026".to_string(),
    };

    let a_path = temp_cfg_path("voice_a");
    let b_path = temp_cfg_path("voice_b");
    let a: Arc<AeroChatEngine> = AeroChatEngine::from_config(
        make_client_config("voice-a", "Desktop-PC", &server_addr, token, room.clone()),
        a_path.clone(),
        false,
    );
    let b: Arc<AeroChatEngine> = AeroChatEngine::from_config(
        make_client_config("voice-b", "Android-Phone", &server_addr, token, room.clone()),
        b_path.clone(),
        false,
    );
    a.connect().await.expect("语音发送端连接失败");
    b.connect().await.expect("语音接收端连接失败");
    assert!(
        wait_until(Duration::from_secs(8), || {
            let a = a.clone();
            let b = b.clone();
            async move {
                let sa = a.snapshot().await;
                let sb = b.snapshot().await;
                sa.connection_state == ConnectionState::Connected
                    && sb.connection_state == ConnectionState::Connected
                    && sa.online_peers.iter().any(|p| p.client_id == "voice-b")
                    && sb.online_peers.iter().any(|p| p.client_id == "voice-a")
            }
        })
        .await,
        "语音测试两端未能连接并互见"
    );

    // 构造 64 KiB 二进制样本模拟录音字节（不依赖真实音频解码，只验证端到端字节无损）
    let raw_audio: Vec<u8> = (0..65_536usize)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8)
        .collect();
    let audio_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_audio);
    let expected_url = format!("data:audio/webm;base64,{}", audio_b64);

    let sent = a
        .send_audio(
            "room-voice",
            "语音_测试.webm".to_string(),
            "audio/webm;codecs=opus".to_string(),
            audio_b64.clone(),
            12_345,
        )
        .await
        .expect("发送加密语音失败");
    assert_eq!(sent.msg_kind, "audio");
    assert_eq!(sent.audio_size, Some(raw_audio.len()));
    assert_eq!(sent.audio_duration_ms, Some(12_345));
    assert_eq!(sent.audio_name.as_deref(), Some("语音_测试.webm"));
    assert_eq!(sent.audio_data_url.as_deref(), Some(expected_url.as_str()));
    assert_eq!(sent.image_data_url, None);

    assert!(
        wait_until(Duration::from_secs(8), || {
            let b = b.clone();
            let expected = expected_url.clone();
            let expected_len = raw_audio.len();
            async move {
                b.snapshot().await.messages.iter().any(|m| {
                    m.msg_kind == "audio"
                        && !m.is_mine
                        && m.audio_name.as_deref() == Some("语音_测试.webm")
                        && m.audio_size == Some(expected_len)
                        && m.audio_duration_ms == Some(12_345)
                        && m.audio_data_url.as_deref() == Some(expected.as_str())
                })
            }
        })
        .await,
        "接收端未能完整无损解密语音消息（MIME 应归一化为 audio/webm）"
    );

    // 发送端自己的会话也必须生成可播放的语音视图
    let own_audio = a
        .snapshot()
        .await
        .messages
        .into_iter()
        .find(|m| m.msg_kind == "audio")
        .expect("发送端快照应包含语音消息");
    assert!(own_audio.is_mine);
    assert_eq!(own_audio.audio_duration_ms, Some(12_345));

    // 非法输入校验：不支持的 MIME、零时长、超时长、空数据都应被拒绝
    assert!(
        a.send_audio(
            "room-voice",
            "bad.exe".into(),
            "application/octet-stream".into(),
            audio_b64.clone(),
            1000
        )
        .await
        .is_err(),
        "非音频 MIME 应被拒绝"
    );
    assert!(
        a.send_audio("room-voice", "v.webm".into(), "audio/webm".into(), audio_b64.clone(), 0)
            .await
            .is_err(),
        "零时长语音应被拒绝"
    );
    assert!(
        a.send_audio(
            "room-voice",
            "v.webm".into(),
            "audio/webm".into(),
            audio_b64.clone(),
            aerochat_proto::types::MAX_AUDIO_DURATION_MS + 1
        )
        .await
        .is_err(),
        "超过最大时长的语音应被拒绝"
    );
    assert!(
        a.send_audio("room-voice", "v.webm".into(), "audio/webm".into(), String::new(), 1000)
            .await
            .is_err(),
        "空语音数据应被拒绝"
    );

    a.disconnect().await;
    b.disconnect().await;
    srv.shutdown();
    for p in [a_path, b_path] {
        if let Some(dir) = p.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[tokio::test]
async fn e2e_call_payload_relay_roundtrip_not_in_backlog() {
    let token = "e2e-call-token-2026";
    let srv = start_server(ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        web_bind_addr: None,
        token: token.to_string(),
    })
    .await
    .expect("启动通话测试服务端失败");
    let server_addr = srv.quic_addr.to_string();
    let room = ChatRoomConfig {
        id: "room-call".to_string(),
        name: "语音通话测试".to_string(),
        room_code: "call-room-secret".to_string(),
        secret: "call-e2ee-key-2026".to_string(),
    };

    let a_path = temp_cfg_path("call_a");
    let b_path = temp_cfg_path("call_b");
    let a: Arc<AeroChatEngine> = AeroChatEngine::from_config(
        make_client_config("call-a", "Call-PC", &server_addr, token, room.clone()),
        a_path.clone(),
        false,
    );
    let b: Arc<AeroChatEngine> = AeroChatEngine::from_config(
        make_client_config("call-b", "Call-Phone", &server_addr, token, room.clone()),
        b_path.clone(),
        false,
    );
    a.connect().await.expect("通话发送端连接失败");
    b.connect().await.expect("通话接收端连接失败");
    assert!(
        wait_until(Duration::from_secs(8), || {
            let a = a.clone();
            let b = b.clone();
            async move {
                a.snapshot().await.connection_state == ConnectionState::Connected
                    && b.snapshot().await.connection_state == ConnectionState::Connected
                    && a.snapshot().await.online_peers.iter().any(|p| p.client_id == "call-b")
                    && b.snapshot().await.online_peers.iter().any(|p| p.client_id == "call-a")
            }
        })
        .await,
        "通话测试两端未能连接并互见"
    );
    let _ = a.poll_call_payloads().await;
    let _ = b.poll_call_payloads().await;

    // 1. 发送加密通话邀请：接收端应解密得到原始 JSON，发送端不应收到自己的 CallOp
    let invite = serde_json::json!({
        "kind": "call_invite",
        "call_id": "call-1",
        "from": "call-a",
        "from_name": "Call-PC",
        "to": "call-b",
        "ts": 1_234_567_890i64
    });
    a.send_call_payload("room-call", invite.clone())
        .await
        .expect("发送通话邀请失败");
    let got_invite = wait_until(Duration::from_secs(6), || {
        let b = b.clone();
        async move {
            b.poll_call_payloads().await.iter().any(|item| {
                item.room_id == "room-call"
                    && item.payload.get("kind").and_then(|v| v.as_str()) == Some("call_invite")
                    && item.payload.get("call_id").and_then(|v| v.as_str()) == Some("call-1")
                    && item.payload.get("from_name").and_then(|v| v.as_str()) == Some("Call-PC")
            })
        }
    })
    .await;
    assert!(got_invite, "接收端未能收到并解密通话邀请");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        a.poll_call_payloads().await.is_empty(),
        "发送端不应收到服务端回显的自己的通话数据包"
    );

    // 2. 连续音频帧（模拟 16 kHz PCM 小包）应逐包实时转发并可解密
    let pcm_b64 = base64::engine::general_purpose::STANDARD.encode([0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let frame = serde_json::json!({
        "kind": "call_audio",
        "call_id": "call-1",
        "from": "call-a",
        "to": "call-b",
        "seq": 1,
        "rate": 16000,
        "pcm_b64": pcm_b64
    });
    a.send_call_payload("room-call", frame.clone())
        .await
        .expect("发送通话音频帧失败");
    let got_audio = wait_until(Duration::from_secs(6), || {
        let b = b.clone();
        let expected_pcm = pcm_b64.clone();
        async move {
            b.poll_call_payloads().await.iter().any(|item| {
                item.payload.get("kind").and_then(|v| v.as_str()) == Some("call_audio")
                    && item.payload.get("seq").and_then(|v| v.as_u64()) == Some(1)
                    && item.payload.get("rate").and_then(|v| v.as_u64()) == Some(16000)
                    && item.payload.get("pcm_b64").and_then(|v| v.as_str()) == Some(expected_pcm.as_str())
            })
        }
    })
    .await;
    assert!(got_audio, "接收端未能收到并解密通话音频帧");

    // 3. 后上线的客户端不应从服务端获得任何历史通话数据，也不应看到通话伪造的聊天消息
    let c_path = temp_cfg_path("call_c");
    let c: Arc<AeroChatEngine> = AeroChatEngine::from_config(
        make_client_config("call-c", "Call-Late", &server_addr, token, room.clone()),
        c_path.clone(),
        false,
    );
    c.connect().await.expect("后上线客户端连接失败");
    assert!(
        wait_until(Duration::from_secs(8), || {
            let c = c.clone();
            async move { c.snapshot().await.connection_state == ConnectionState::Connected }
        })
        .await,
        "后上线客户端未能连接"
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    let c_snapshot = c.snapshot().await;
    assert!(
        c_snapshot.messages.is_empty(),
        "通话数据不能作为聊天消息进入内存回溯缓存"
    );
    assert!(
        c.poll_call_payloads().await.is_empty(),
        "后上线客户端不应收到历史通话数据包"
    );

    // 4. 非 JSON 对象 / 超限载荷必须被引擎拒绝
    assert!(
        a.send_call_payload("room-call", serde_json::json!("not-an-object"))
            .await
            .is_err(),
        "非对象通话载荷应被拒绝"
    );
    let oversized = serde_json::json!({ "kind": "call_audio", "pcm": "x".repeat(70_000) });
    assert!(
        a.send_call_payload("room-call", oversized).await.is_err(),
        "超过 64 KiB 的通话数据包应被拒绝"
    );

    a.disconnect().await;
    b.disconnect().await;
    c.disconnect().await;
    srv.shutdown();
    for p in [a_path, b_path, c_path] {
        if let Some(dir) = p.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
