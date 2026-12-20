//! AeroChat 协议数据结构与领域模型（支持多房间、在线成员感知、端到端加密文字、图片与语音传输）

use serde::{Deserialize, Serialize};

/// 协议版本号
pub const PROTOCOL_VERSION: u16 = 1;

/// 最大单帧尺寸（16 MiB，支持端到端加密高清图片单帧原子传输）
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// 原始图片最大允许字节数（6 MiB，经 Base64 与 AEAD 封装后约 8.2 MiB，远低于帧上限）
pub const MAX_IMAGE_RAW_BYTES: usize = 6 * 1024 * 1024;
/// 原始语音最大允许字节数（6 MiB，经 Base64 与 AEAD 封装后仍低于 16 MiB 帧上限）
pub const MAX_AUDIO_RAW_BYTES: usize = 6 * 1024 * 1024;
/// 单条语音消息最大时长（5 分钟；客户端录音界面默认 60 秒自动停止）
pub const MAX_AUDIO_DURATION_MS: u64 = 5 * 60 * 1000;

/// 聊天房间配置（保存在客户端本地；服务端仅看到 room_hash，不掌握明文房间名与密钥）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ChatRoomConfig {
    pub id: String,
    /// 房间显示名称（例如：我的随身传图 / 家人加密群）
    pub name: String,
    /// 房间暗号（多设备填相同暗号进入同一频道）
    pub room_code: String,
    /// 端到端共享密钥（用于 XChaCha20-Poly1305 加密每一条文字与图片，绝不发给服务端）
    pub secret: String,
}

impl Default for ChatRoomConfig {
    fn default() -> Self {
        Self {
            id: "room-default".to_string(),
            name: "随身加密传图".to_string(),
            room_code: "my-private-chat".to_string(),
            secret: "aerochat-pqc-e2ee".to_string(),
        }
    }
}

/// 在线设备成员信息
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnlinePeer {
    pub client_id: String,
    pub device_name: String,
    pub transport: String,
    pub connected_at_ms: i64,
}

/// 端到端加密前的聊天明文载荷（序列化后整体由 XChaCha20-Poly1305 加密，服务端完全不可见）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ChatPayload {
    Text {
        text: String,
    },
    Image {
        /// 可选配文说明
        caption: String,
        /// 原始图片文件名
        file_name: String,
        /// MIME 类型（image/png, image/jpeg, image/webp, image/gif）
        mime_type: String,
        /// 原始图片字节 Base64
        image_b64: String,
        /// 原始图片字节大小
        size_bytes: usize,
    },
    /// 端到端加密语音消息：录音编码后的完整音频字节 Base64 与时长
    Audio {
        /// 原始录音文件名
        file_name: String,
        /// 音频 MIME（audio/webm、audio/ogg、audio/mp4、audio/mpeg、audio/wav、audio/aac）
        mime_type: String,
        /// 音频原始字节 Base64
        audio_b64: String,
        /// 音频原始字节大小
        size_bytes: usize,
        /// 录音时长（毫秒），用于在接收端直接显示而无需等待音频元数据加载
        duration_ms: u64,
    },
}

/// 客户端本地已解密的聊天消息视图（推送给桌面端与安卓端渲染）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessageView {
    pub msg_id: String,
    pub room_id: String,
    pub room_code: String,
    pub sender_id: String,
    pub sender_name: String,
    pub is_mine: bool,
    /// "text" 或 "image"
    pub msg_kind: String,
    /// 文字消息内容或图片配文
    pub text: String,
    /// 图片 data URL（如 data:image/jpeg;base64,...）
    pub image_data_url: Option<String>,
    /// 图片文件名
    pub image_name: Option<String>,
    /// 图片原始字节数
    pub image_size: Option<usize>,
    /// 语音 data URL（如 data:audio/webm;base64,...）
    pub audio_data_url: Option<String>,
    /// 语音文件名
    pub audio_name: Option<String>,
    /// 语音原始字节数
    pub audio_size: Option<usize>,
    /// 语音时长（毫秒）
    pub audio_duration_ms: Option<u64>,
    pub timestamp_ms: i64,
}

/// 密文信封（网络线上实际传输格式：服务端仅见 room_hash 与随机密文）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub msg_id: String,
    pub room_hash: String,
    pub sender_id: String,
    pub sender_name: String,
    pub timestamp_ms: i64,
    pub ciphertext_b64: String,
}

/// 控制面消息（运行在主控双向流上）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    /// 客户端首帧（触发 QUIC 双向流真正建流）
    Hello { version: u16 },
    /// 服务端下发防重放挑战
    AuthChallenge {
        version: u16,
        nonce: String,
        server_time: i64,
    },
    /// 客户端返回 HMAC-SHA256 认证响应
    AuthResponse {
        version: u16,
        client_id: String,
        device_name: String,
        timestamp: i64,
        mac_hex: String,
    },
    /// 服务端认证结果
    AuthResult {
        ok: bool,
        message: String,
        assigned_client_id: String,
    },
    /// 心跳探针
    Ping { seq: u64, client_ms: i64 },
    /// 心跳回应
    Pong {
        seq: u64,
        client_ms: i64,
        server_ms: i64,
    },
    /// 广播当前在线设备列表
    PresenceList { peers: Vec<OnlinePeer> },
    /// 客户端订阅自己的匿名房间哈希列表（方便服务端精准路由与回放）
    SubscribeRooms { room_hashes: Vec<String> },
    /// 实时语音通话不落盘数据包：内容（信令或 PCM 音频帧）已用房间密钥端到端加密为 payload_b64。
    /// 服务端只按 room_hash 盲转发给其他在线客户端，不缓存、不落盘、也不能解密。
    CallOp {
        room_hash: String,
        payload_b64: String,
    },
    /// 端到端加密消息信封（文字或高清图片均封装于此，服务端不可区分）
    Envelope { envelope: EncryptedEnvelope },
    /// 服务端已收到并广播确认回执
    EnvelopeAck { msg_id: String },
    /// 房主请求签发一个短期有效的短邀请票据（默认 300 秒 = 5 分钟，不含主令牌）
    CreateInviteTicket {
        request_id: String,
        ttl_secs: u64,
    },
    /// 服务端返回签发的短期短票据（或拒绝原因）
    InviteTicketResult {
        request_id: String,
        ok: bool,
        ticket: String,
        expires_at_ms: i64,
        message: String,
    },
}

/// 结构化运行日志
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp_ms: i64,
    pub level: String,
    pub target: String,
    pub message: String,
}
