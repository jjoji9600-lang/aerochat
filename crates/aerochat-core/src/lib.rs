//! AeroChat 客户端核心库（桌面端与安卓端共享：配置持久化、双栈抗量子传输引擎与多房间端到端加密）

pub mod config;
pub mod engine;

pub use config::{
    load_config_from, portable_config_path, resolve_config_path, save_config_to,
    set_portable_mode, standard_config_path, ChatAppConfig, APP_DIR_NAME, CONFIG_FILE_NAME,
};
pub use engine::{AeroChatEngine, ChatSnapshot, ConnectionState, LocalServerStatus};
