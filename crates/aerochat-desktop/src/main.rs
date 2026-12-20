//! AeroChat Windows 原生轻量化桌面端入口（Tauri 2 + 系统托盘保活 + 抗量子端到端加密聊天与传图）

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use aerochat_core::engine::{AeroChatEngine, ChatSnapshot};
use aerochat_proto::types::ChatRoomConfig;
use base64::Engine as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::image::Image;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

/// 全局托管状态：共享唯一的 AeroChat 核心引擎、托盘隐藏策略缓存与退出标志
struct AppState {
    engine: Arc<AeroChatEngine>,
    minimize_to_tray: Arc<AtomicBool>,
    quitting: Arc<AtomicBool>,
}

/// 将 anyhow 错误统一转为前端可读的中文字符串
fn err_to_string(err: impl std::fmt::Display) -> String {
    err.to_string()
}

/// 恢复并置顶主窗口（托盘左键点击或右键“显示主窗口”时调用）
fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// 退出前优雅断开网络连接并停止内置本机测试服（复用 Tauri 内置异步运行时，绝不新建第二套 Tokio Runtime）
fn graceful_shutdown(state: &AppState) {
    state.quitting.store(true, Ordering::SeqCst);
    let engine = state.engine.clone();
    tauri::async_runtime::block_on(async move {
        engine.disconnect().await;
        engine.stop_local_test_server().await;
    });
}

// ============================================================================
// Tauri 前后端 IPC 命令（全部映射为异步调用，直接复用 Tauri 内置 Tokio 运行时）
// ============================================================================

/// 获取当前客户端全量状态快照
#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> Result<ChatSnapshot, String> {
    Ok(state.engine.snapshot().await)
}

/// 连接加密中继服务器
#[tauri::command]
async fn connect_server(state: State<'_, AppState>) -> Result<ChatSnapshot, String> {
    state.engine.connect().await.map_err(err_to_string)?;
    Ok(state.engine.snapshot().await)
}

/// 断开当前服务器连接
#[tauri::command]
async fn disconnect_server(state: State<'_, AppState>) -> Result<ChatSnapshot, String> {
    state.engine.disconnect().await;
    Ok(state.engine.snapshot().await)
}

/// 更新设备名称、服务器地址、认证 Token 以及启动/托盘行为设置
#[tauri::command]
async fn update_server(
    state: State<'_, AppState>,
    device_name: String,
    server_addr: String,
    server_token: String,
    auto_connect: bool,
    minimize_to_tray: bool,
) -> Result<ChatSnapshot, String> {
    state
        .engine
        .update_server(
            device_name,
            server_addr,
            server_token,
            auto_connect,
            minimize_to_tray,
        )
        .await
        .map_err(err_to_string)?;
    state
        .minimize_to_tray
        .store(minimize_to_tray, Ordering::SeqCst);
    Ok(state.engine.snapshot().await)
}

/// 新增或更新加密聊天室配置
#[tauri::command]
async fn upsert_room(
    state: State<'_, AppState>,
    room: ChatRoomConfig,
    set_active: bool,
) -> Result<ChatSnapshot, String> {
    state
        .engine
        .upsert_room(room, set_active)
        .await
        .map_err(err_to_string)?;
    Ok(state.engine.snapshot().await)
}

/// 删除指定加密聊天室
#[tauri::command]
async fn remove_room(
    state: State<'_, AppState>,
    room_id: String,
) -> Result<ChatSnapshot, String> {
    state
        .engine
        .remove_room(&room_id)
        .await
        .map_err(err_to_string)?;
    Ok(state.engine.snapshot().await)
}

/// 切换当前活跃加密聊天室
#[tauri::command]
async fn select_room(
    state: State<'_, AppState>,
    room_id: String,
) -> Result<ChatSnapshot, String> {
    state
        .engine
        .select_room(&room_id)
        .await
        .map_err(err_to_string)?;
    Ok(state.engine.snapshot().await)
}

/// 发送端到端加密文字消息
#[tauri::command]
async fn send_text(
    state: State<'_, AppState>,
    room_id: String,
    text: String,
) -> Result<ChatSnapshot, String> {
    state
        .engine
        .send_text(&room_id, text)
        .await
        .map_err(err_to_string)?;
    Ok(state.engine.snapshot().await)
}

/// 发送端到端加密图片消息（支持配文）
#[tauri::command]
async fn send_image(
    state: State<'_, AppState>,
    room_id: String,
    caption: String,
    file_name: String,
    mime_type: String,
    image_b64: String,
) -> Result<ChatSnapshot, String> {
    state
        .engine
        .send_image(&room_id, caption, file_name, mime_type, image_b64)
        .await
        .map_err(err_to_string)?;
    Ok(state.engine.snapshot().await)
}

/// 发送端到端加密语音消息（录音字节 Base64 与毫秒时长）
#[tauri::command]
async fn send_audio(
    state: State<'_, AppState>,
    room_id: String,
    file_name: String,
    mime_type: String,
    audio_b64: String,
    duration_ms: u64,
) -> Result<ChatSnapshot, String> {
    state
        .engine
        .send_audio(&room_id, file_name, mime_type, audio_b64, duration_ms)
        .await
        .map_err(err_to_string)?;
    Ok(state.engine.snapshot().await)
}

/// 发送一条实时语音通话数据包（信令或 PCM 音频帧）；核心引擎内部用房间密钥做端到端加密
#[tauri::command]
async fn send_call_payload(
    state: State<'_, AppState>,
    room_id: String,
    payload: serde_json::Value,
) -> Result<(), String> {
    state
        .engine
        .send_call_payload(&room_id, payload)
        .await
        .map_err(err_to_string)
}

/// 取出核心引擎已解密的实时通话数据包（桌面前端短间隔轮询）
#[tauri::command]
async fn poll_call_payloads(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let items = state.engine.poll_call_payloads().await;
    serde_json::to_value(items).map_err(err_to_string)
}

/// 清空指定房间的本地消息记录
#[tauri::command]
async fn clear_room_messages(
    state: State<'_, AppState>,
    room_id: String,
) -> Result<ChatSnapshot, String> {
    state.engine.clear_room_messages(&room_id).await;
    Ok(state.engine.snapshot().await)
}

/// 一键启动内置本机测试服务端并自动连接
#[tauri::command]
async fn start_local_test_server(state: State<'_, AppState>) -> Result<ChatSnapshot, String> {
    state
        .engine
        .start_local_test_server()
        .await
        .map_err(err_to_string)?;
    Ok(state.engine.snapshot().await)
}

/// 停止内置本机测试服务端
#[tauri::command]
async fn stop_local_test_server(state: State<'_, AppState>) -> Result<ChatSnapshot, String> {
    state.engine.stop_local_test_server().await;
    Ok(state.engine.snapshot().await)
}

#[derive(serde::Serialize)]
struct InviteTicketResp {
    ticket: String,
    expires_at_ms: i64,
}

/// 向服务端申请签发 5 分钟限时短邀请票据（不含永久主令牌）
#[tauri::command]
async fn create_invite_ticket(
    state: State<'_, AppState>,
    ttl_secs: Option<u64>,
) -> Result<InviteTicketResp, String> {
    let (ticket, expires_at_ms) = state
        .engine
        .create_invite_ticket(ttl_secs.unwrap_or(300))
        .await
        .map_err(err_to_string)?;
    Ok(InviteTicketResp {
        ticket,
        expires_at_ms,
    })
}

/// 一键切换绿色便携模式（程序同级目录 <-> %APPDATA%\AeroChat）
#[tauri::command]
async fn toggle_portable_mode(
    state: State<'_, AppState>,
    enable: bool,
) -> Result<ChatSnapshot, String> {
    state
        .engine
        .toggle_portable_mode(enable)
        .await
        .map_err(err_to_string)?;
    Ok(state.engine.snapshot().await)
}

/// 解码聊天图片 Data URL / Base64 并安全保存至用户下载目录 `Downloads\AeroChat\`，返回最终保存路径
#[tauri::command]
async fn save_chat_image(file_name: String, data_url: String) -> Result<String, String> {
    tokio::task::spawn_blocking(move || save_chat_image_sync(&file_name, &data_url))
        .await
        .map_err(|e| format!("保存图片后台任务异常: {}", e))?
}

/// 同步执行图片解码、文件名消毒与防覆盖落盘
fn save_chat_image_sync(file_name: &str, data_url: &str) -> Result<String, String> {
    let trimmed = data_url.trim();
    if trimmed.is_empty() {
        return Err("图片数据为空，无法保存".to_string());
    }

    // 解析可选的 data:image/xxx;base64, 前缀，提取 MIME 与纯 Base64 内容
    let (inferred_ext, b64_payload) = if let Some(rest) = trimmed.strip_prefix("data:") {
        let Some((meta, payload)) = rest.split_once(',') else {
            return Err("无效的图片 Data URL 格式".to_string());
        };
        let mime = meta.split(';').next().unwrap_or("").trim().to_lowercase();
        let ext = match mime.as_str() {
            "image/jpeg" | "image/jpg" => "jpg",
            "image/webp" => "webp",
            "image/gif" => "gif",
            "image/bmp" => "bmp",
            _ => "png",
        };
        (ext, payload.trim())
    } else {
        ("png", trimmed)
    };

    // 去除可能存在的换行符或空白后解码 Base64
    let compact_b64: String = b64_payload
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let raw_bytes = base64::engine::general_purpose::STANDARD
        .decode(&compact_b64)
        .map_err(|e| format!("解码图片 Base64 数据失败: {}", e))?;
    if raw_bytes.is_empty() {
        return Err("解码后的图片字节为空".to_string());
    }

    // 定位系统下载目录 Downloads\AeroChat\
    let downloads_root = dirs::download_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
        .unwrap_or_else(|| PathBuf::from("."));
    let target_dir = downloads_root.join("AeroChat");
    std::fs::create_dir_all(&target_dir)
        .map_err(|e| format!("创建下载目录 {} 失败: {}", target_dir.display(), e))?;

    // 严格消毒文件名，阻断路径穿越与 Windows 非法字符
    let safe_name = sanitize_file_name(file_name, inferred_ext);
    let target_path = resolve_unique_path(&target_dir, &safe_name);

    std::fs::write(&target_path, &raw_bytes)
        .map_err(|e| format!("写入图片文件 {} 失败: {}", target_path.display(), e))?;

    Ok(target_path.display().to_string())
}

/// 清理不可信远程文件名中的非法字符与目录遍历片段，必要时自动补全扩展名
fn sanitize_file_name(raw: &str, fallback_ext: &str) -> String {
    // 仅取最后一段文件名，剥离任何目录分隔符
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();

    let mut cleaned: String = base
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            other => other,
        })
        .collect();

    cleaned = cleaned.trim_matches(['.', ' ']).to_string();
    if cleaned.is_empty() {
        cleaned = format!("aerochat-image.{}", fallback_ext);
    } else if Path::new(&cleaned).extension().is_none() {
        cleaned.push('.');
        cleaned.push_str(fallback_ext);
    }
    cleaned
}

/// 若目标文件已存在，自动追加 (1)、(2)... 后缀防止覆盖用户已保存的旧图
fn resolve_unique_path(dir: &Path, file_name: &str) -> PathBuf {
    let candidate = dir.join(file_name);
    if !candidate.exists() {
        return candidate;
    }

    let path = Path::new(file_name);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("aerochat-image");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("png");

    for idx in 1..=9999 {
        let next = dir.join(format!("{} ({}).{}", stem, idx, ext));
        if !next.exists() {
            return next;
        }
    }
    dir.join(format!("{}-{}.{}", stem, std::process::id(), ext))
}

// ============================================================================
// 系统托盘构建与程序主入口
// ============================================================================

/// 构建系统托盘图标与右键菜单（显示主窗口 / 连接 / 断开 / 退出）
fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItemBuilder::with_id("show", "显示主窗口").build(app)?;
    let connect_item = MenuItemBuilder::with_id("connect", "连接").build(app)?;
    let disconnect_item = MenuItemBuilder::with_id("disconnect", "断开").build(app)?;
    let quit_item = MenuItemBuilder::with_id("quit", "退出").build(app)?;

    let menu = MenuBuilder::new(app)
        .items(&[&show_item, &connect_item, &disconnect_item])
        .separator()
        .item(&quit_item)
        .build()?;

    let tray_icon = match Image::from_bytes(include_bytes!("../icons/32x32.png")) {
        Ok(img) => img,
        Err(_) => app
            .default_window_icon()
            .ok_or_else(|| tauri::Error::AssetNotFound("tray icon".into()))?
            .to_owned(),
    };

    TrayIconBuilder::with_id("aerochat-tray")
        .icon(tray_icon)
        .tooltip("AeroChat — 抗量子端到端加密聊天")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "connect" => {
                let engine = app.state::<AppState>().engine.clone();
                tauri::async_runtime::spawn(async move {
                    if let Err(e) = engine.connect().await {
                        warn!("托盘触发连接失败: {}", e);
                    }
                });
            }
            "disconnect" => {
                let engine = app.state::<AppState>().engine.clone();
                tauri::async_runtime::spawn(async move {
                    engine.disconnect().await;
                });
            }
            "quit" => {
                let state = app.state::<AppState>();
                graceful_shutdown(&state);
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

/// 初始化结构化日志输出（可通过 RUST_LOG 环境变量覆盖）
fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,aerochat_desktop=info,aerochat_core=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

fn main() {
    init_tracing();

    let engine = match AeroChatEngine::new() {
        Ok(e) => e,
        Err(err) => {
            error!("初始化 AeroChat 核心引擎失败: {:#}", err);
            return;
        }
    };

    // 复用 Tauri 内置异步运行时读取初始配置，禁止额外创建第二个 tokio runtime
    let init_snap = tauri::async_runtime::block_on(engine.snapshot());
    let initial_auto_connect = init_snap.config.auto_connect;
    let initial_minimize_to_tray = init_snap.config.minimize_to_tray;

    let app_state = AppState {
        engine: engine.clone(),
        minimize_to_tray: Arc::new(AtomicBool::new(initial_minimize_to_tray)),
        quitting: Arc::new(AtomicBool::new(false)),
    };

    let startup_engine = engine.clone();

    tauri::Builder::default()
        .manage(app_state)
        // 语音消息需要麦克风：仅对本应用页面放行 Microphone 权限请求，其他权限保持默认策略
        .on_permission_request(|_webview, kind| match kind {
            tauri::webview::PermissionKind::Microphone => tauri::webview::PermissionResponse::Allow,
            _ => tauri::webview::PermissionResponse::Default,
        })
        .setup(move |app| {
            setup_tray(app)?;

            // 若配置了启动自动连接，在 Tauri 内置异步运行时中发起非阻塞连接
            if initial_auto_connect {
                let eng = startup_engine.clone();
                tauri::async_runtime::spawn(async move {
                    if let Err(e) = eng.connect().await {
                        warn!("启动自动连接中继服务器失败: {}", e);
                    }
                });
            }

            info!("AeroChat 桌面端启动完成");
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let state = app.state::<AppState>();
                // 若正在主动退出则直接放行；否则按 minimize_to_tray 策略隐藏至托盘保活
                if state.quitting.load(Ordering::SeqCst) {
                    return;
                }
                if state.minimize_to_tray.load(Ordering::SeqCst) {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    graceful_shutdown(&state);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            connect_server,
            disconnect_server,
            update_server,
            upsert_room,
            remove_room,
            select_room,
            send_text,
            send_image,
            send_audio,
            send_call_payload,
            poll_call_payloads,
            clear_room_messages,
            start_local_test_server,
            stop_local_test_server,
            create_invite_ticket,
            toggle_portable_mode,
            save_chat_image,
        ])
        .run(tauri::generate_context!())
        .expect("运行 AeroChat Tauri 桌面应用失败");
}
