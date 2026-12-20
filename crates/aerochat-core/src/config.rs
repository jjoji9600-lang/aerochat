//! AeroChat 客户端配置模型、便携模式优先解析与原子持久化

use aerochat_proto::types::ChatRoomConfig;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 配置文件名（便携模式位于可执行文件同级目录）
pub const CONFIG_FILE_NAME: &str = "aerochat.json";
/// 标准系统配置目录名（%APPDATA%\AeroChat\aerochat.json）
pub const APP_DIR_NAME: &str = "AeroChat";
/// 默认中继服务端占位地址（请替换为自己的服务器）
pub const DEFAULT_SERVER_ADDR: &str = "chat.example.com:7553";
/// 默认认证令牌占位符
pub const DEFAULT_SERVER_TOKEN: &str = "aerochat-change-me";

/// AeroChat 客户端持久化配置
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ChatAppConfig {
    /// 客户端全局唯一标识（UUID v4）
    pub client_id: String,
    /// 本机设备展示名称（用于在线成员列表与消息气泡抬头）
    pub device_name: String,
    /// 中继服务端地址（支持 IP:Port 或 域名:Port，默认占位值 chat.example.com:7553）
    pub server_addr: String,
    /// 中继服务端认证令牌（仅本地保存并参与 HMAC-SHA256 / TCP-Mux 密钥派生）
    pub server_token: String,
    /// 当前选中的加密聊天室 ID
    pub active_room_id: String,
    /// 本地保存的加密房间列表（含房间暗号与端到端密钥，绝不上传服务端）
    pub rooms: Vec<ChatRoomConfig>,
    /// 启动后是否自动连接服务端
    pub auto_connect: bool,
    /// 桌面端关闭窗口时是否最小化到系统托盘
    pub minimize_to_tray: bool,
}

impl Default for ChatAppConfig {
    fn default() -> Self {
        let device_name = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "AeroChat-PC".to_string());
        let default_room = ChatRoomConfig::default();
        Self {
            client_id: uuid::Uuid::new_v4().to_string(),
            device_name,
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            server_token: DEFAULT_SERVER_TOKEN.to_string(),
            active_room_id: default_room.id.clone(),
            rooms: vec![default_room],
            auto_connect: true,
            minimize_to_tray: true,
        }
    }
}

impl ChatAppConfig {
    /// 获取当前激活的加密房间配置
    pub fn active_room(&self) -> Option<&ChatRoomConfig> {
        self.rooms
            .iter()
            .find(|r| r.id == self.active_room_id)
            .or_else(|| self.rooms.first())
    }

    /// 兜底修正配置完整性：确保 client_id 非空、至少有 1 个房间、active_room_id 有效
    pub fn ensure_valid(&mut self) {
        if self.client_id.trim().is_empty() {
            self.client_id = uuid::Uuid::new_v4().to_string();
        }
        if self.device_name.trim().is_empty() {
            self.device_name = "AeroChat-Device".to_string();
        }
        if self.server_addr.trim().is_empty() {
            self.server_addr = DEFAULT_SERVER_ADDR.to_string();
        }
        if self.rooms.is_empty() {
            self.rooms.push(ChatRoomConfig::default());
        }
        if !self.rooms.iter().any(|r| r.id == self.active_room_id) {
            self.active_room_id = self.rooms[0].id.clone();
        }
    }
}

/// 便携模式路径解析：若 exe 同级目录存在 `aerochat.json` 则进入便携模式，否则回落至 `%APPDATA%\AeroChat\aerochat.json`
pub fn resolve_config_path() -> (PathBuf, bool) {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let portable = dir.join(CONFIG_FILE_NAME);
            if portable.exists() {
                return (portable, true);
            }
        }
    }
    (standard_config_path(), false)
}

/// 获取便携模式配置文件路径（可执行文件同级目录）
pub fn portable_config_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("获取当前可执行文件路径失败")?;
    let dir = exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("无法确定程序所在目录"))?;
    Ok(dir.join(CONFIG_FILE_NAME))
}

/// 获取标准系统配置目录路径（%APPDATA%\AeroChat\aerochat.json）
pub fn standard_config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(APP_DIR_NAME)
        .join(CONFIG_FILE_NAME)
}

/// 从指定磁盘路径加载配置（文件不存在时返回默认配置）
pub fn load_config_from(path: &Path) -> Result<ChatAppConfig> {
    if !path.exists() {
        return Ok(ChatAppConfig::default());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("读取配置文件失败: {}", path.display()))?;
    let mut cfg = serde_json::from_str::<ChatAppConfig>(&raw)
        .with_context(|| format!("解析 JSON 配置失败: {}", path.display()))?;
    cfg.ensure_valid();
    Ok(cfg)
}

/// 将配置原子保存到磁盘（先写临时文件再替换，避免异常断电损坏配置）
pub fn save_config_to(path: &Path, cfg: &ChatAppConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建配置目录失败: {}", parent.display()))?;
        }
    }
    let json = serde_json::to_string_pretty(cfg).context("序列化配置失败")?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json.as_bytes())
        .with_context(|| format!("写入临时配置文件失败: {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("替换正式配置文件失败: {}", path.display()))?;
    Ok(())
}

/// 一键切换便携模式：在可执行文件同级目录与 `%APPDATA%\AeroChat` 之间迁移配置
pub fn set_portable_mode(enable: bool, current_cfg: &ChatAppConfig) -> Result<(PathBuf, bool)> {
    let portable = portable_config_path()?;
    let standard = standard_config_path();
    if enable {
        save_config_to(&portable, current_cfg)?;
        Ok((portable, true))
    } else {
        save_config_to(&standard, current_cfg)?;
        if portable.exists() {
            let _ = std::fs::remove_file(&portable);
        }
        Ok((standard, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("aerochat_cfg_{}", uuid::Uuid::new_v4()));
        let path = dir.join(CONFIG_FILE_NAME);
        let cfg = ChatAppConfig::default();
        assert_eq!(cfg.server_addr, "chat.example.com:7553");
        save_config_to(&path, &cfg).unwrap();
        let loaded = load_config_from(&path).unwrap();
        assert_eq!(loaded.client_id, cfg.client_id);
        assert_eq!(loaded.server_addr, cfg.server_addr);
        assert_eq!(loaded.rooms.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
