//! AeroChat Android 原生 Rust 核心动态库（无 VPN 冲突设计 + 127.0.0.1 本地令牌保护控制 API + 零依赖标准 JNI 桥接）

use aerochat_core::config::{load_config_from, ChatAppConfig};
use aerochat_core::engine::AeroChatEngine;
use aerochat_proto::crypto::random_hex;
use aerochat_proto::types::ChatRoomConfig;
use serde::Deserialize;
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 内置离线深色移动端加密聊天界面（单文件自包含 HTML/CSS/JS）
const MOBILE_UI_HTML: &str = include_str!("mobile_ui.html");

/// 本地 HTTP POST 请求体最大长度上限（14 MiB，完整支持高清 Base64 图片上传）
const MAX_HTTP_BODY_LEN: usize = 14 * 1024 * 1024;

struct RunningBackend {
    _rt: tokio::runtime::Runtime,
    engine: Arc<AeroChatEngine>,
    port: u16,
    api_token: String,
}

static BACKEND: OnceLock<Mutex<Option<RunningBackend>>> = OnceLock::new();

fn backend_slot() -> &'static Mutex<Option<RunningBackend>> {
    BACKEND.get_or_init(|| Mutex::new(None))
}

/// 启动或复用单例 AeroChat 安卓核心引擎，并开启仅监听 127.0.0.1:0 的随机令牌保护 HTTP 控制服务
pub fn start_android_backend(config_dir: &str) -> anyhow::Result<(u16, String)> {
    let mut guard = backend_slot().lock().unwrap();
    if let Some(existing) = guard.as_ref() {
        return Ok((existing.port, existing.api_token.clone()));
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let cfg_path = PathBuf::from(config_dir).join("aerochat.json");
    let mut cfg = if cfg_path.exists() {
        load_config_from(&cfg_path).unwrap_or_else(|_| default_android_config())
    } else {
        default_android_config()
    };
    if cfg.rooms.is_empty() {
        let default_room = ChatRoomConfig::default();
        cfg.active_room_id = default_room.id.clone();
        cfg.rooms.push(default_room);
    }

    let api_token = random_hex(16);
    let engine = rt.block_on(async {
        let eng = AeroChatEngine::from_config(cfg, cfg_path, false);
        eng.push_log(
            "INFO",
            "android",
            "AeroChat 安卓无 VPN 加密引擎已启动（与 Clash 100% 共存）",
        )
        .await;
        eng
    });

    let listener = rt.block_on(async { TcpListener::bind("127.0.0.1:0").await })?;
    let port = listener.local_addr()?.port();

    let eng_srv = engine.clone();
    let tok_srv = api_token.clone();
    rt.spawn(async move {
        run_local_control_server(listener, eng_srv, tok_srv).await;
    });

    *guard = Some(RunningBackend {
        _rt: rt,
        engine,
        port,
        api_token: api_token.clone(),
    });
    Ok((port, api_token))
}

/// 优雅断开连接并停止安卓核心引擎
pub fn stop_android_backend() {
    let mut guard = backend_slot().lock().unwrap();
    if let Some(running) = guard.take() {
        let eng = running.engine.clone();
        running._rt.block_on(async move {
            eng.disconnect().await;
        });
        drop(running);
    }
}

/// 首次启动默认配置：绝不硬编码任何服务端密钥，默认包含 1 个加密房间
fn default_android_config() -> ChatAppConfig {
    let default_room = ChatRoomConfig::default();
    ChatAppConfig {
        client_id: format!("android-{}", random_hex(6)),
        device_name: "AeroChat-Android".to_string(),
        server_addr: "chat.example.com:7553".to_string(),
        server_token: String::new(),
        active_room_id: default_room.id.clone(),
        rooms: vec![default_room],
        auto_connect: false,
        minimize_to_tray: false,
    }
}

/// 仅监听 127.0.0.1 的本地控制 API 服务（供 App 内 WebView 调用，强制校验随机启动令牌 X-AC-Token）
async fn run_local_control_server(
    listener: TcpListener,
    engine: Arc<AeroChatEngine>,
    api_token: String,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let eng = engine.clone();
        let tok = api_token.clone();
        tokio::spawn(async move {
            let _ = handle_local_http(stream, eng, &tok).await;
        });
    }
}

/// 解析本地 HTTP/1.1 请求并分发至 AeroChatEngine
async fn handle_local_http(
    mut stream: TcpStream,
    engine: Arc<AeroChatEngine>,
    api_token: &str,
) -> anyhow::Result<()> {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 16 * 1024];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            write_http(&mut stream, 400, "application/json; charset=utf-8", r#"{"error":"请求头过大"}"#).await?;
            return Ok(());
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head_str.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let full_path = parts.next().unwrap_or("/");
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));

    let mut content_len = 0usize;
    let mut hdr_token = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("x-ac-token") {
                hdr_token = v.trim().to_string();
            }
        }
    }

    if content_len > MAX_HTTP_BODY_LEN {
        write_http(
            &mut stream,
            413,
            "application/json; charset=utf-8",
            r#"{"error":"请求体超过 14 MiB 上限，请压缩图片后重试"}"#,
        )
        .await?;
        return Ok(());
    }

    let mut body = Vec::with_capacity(content_len.min(MAX_HTTP_BODY_LEN));
    body.extend_from_slice(&buf[head_end..]);
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        let remaining = content_len.saturating_sub(body.len());
        let take = n.min(remaining);
        body.extend_from_slice(&tmp[..take]);
    }
    body.truncate(content_len);

    // 根路径渲染内置离线移动聊天界面（必须在 URL Query 携带启动令牌 ?t=<token>）
    if method == "GET" && path == "/" {
        let q_ok = query
            .split('&')
            .any(|kv| kv.strip_prefix("t=") == Some(api_token));
        if !q_ok {
            write_http(&mut stream, 403, "text/plain; charset=utf-8", "Forbidden").await?;
            return Ok(());
        }
        write_http(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            MOBILE_UI_HTML,
        )
        .await?;
        return Ok(());
    }

    // 所有 /api/* 接口强制校验 X-AC-Token，防止本机其他 App 越权调用
    if hdr_token != api_token {
        write_http(
            &mut stream,
            401,
            "application/json; charset=utf-8",
            r#"{"error":"未授权访问"}"#,
        )
        .await?;
        return Ok(());
    }

    let result: anyhow::Result<serde_json::Value> = match (method, path) {
        ("GET", "/api/snapshot") => Ok(serde_json::to_value(engine.snapshot().await)?),
        ("POST", "/api/connect") => {
            engine.connect().await?;
            Ok(serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/disconnect") => {
            engine.disconnect().await;
            Ok(serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/server/update") => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                device_name: String,
                server_addr: String,
                #[serde(default)]
                server_token: String,
                #[serde(default)]
                auto_connect: Option<bool>,
            }
            let r: Req = serde_json::from_slice(&body)?;
            engine
                .update_server(
                    r.device_name,
                    r.server_addr,
                    r.server_token,
                    r.auto_connect.unwrap_or(false),
                    false,
                )
                .await?;
            Ok(serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/room/upsert") => {
            let room: ChatRoomConfig = serde_json::from_slice(&body)?;
            let saved = engine.upsert_room(room, true).await?;
            Ok(serde_json::to_value(saved)?)
        }
        ("POST", "/api/room/remove") => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(alias = "id")]
                room_id: String,
            }
            let r: Req = serde_json::from_slice(&body)?;
            engine.remove_room(&r.room_id).await?;
            Ok(serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/room/select") => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(alias = "id")]
                room_id: String,
            }
            let r: Req = serde_json::from_slice(&body)?;
            engine.select_room(&r.room_id).await?;
            Ok(serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/chat/send_text") => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                room_id: String,
                text: String,
            }
            let r: Req = serde_json::from_slice(&body)?;
            let room_id = resolve_room_id(&engine, r.room_id).await;
            let view = engine.send_text(&room_id, r.text).await?;
            Ok(serde_json::to_value(view)?)
        }
        ("POST", "/api/chat/send_image") => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                room_id: String,
                #[serde(default)]
                caption: String,
                #[serde(default)]
                file_name: String,
                #[serde(default)]
                mime_type: String,
                image_b64: String,
            }
            let r: Req = serde_json::from_slice(&body)?;
            let room_id = resolve_room_id(&engine, r.room_id).await;
            let view = engine
                .send_image(&room_id, r.caption, r.file_name, r.mime_type, r.image_b64)
                .await?;
            Ok(serde_json::to_value(view)?)
        }
        ("POST", "/api/chat/send_audio") => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                room_id: String,
                #[serde(default)]
                file_name: String,
                #[serde(default)]
                mime_type: String,
                audio_b64: String,
                #[serde(default)]
                duration_ms: u64,
            }
            let r: Req = serde_json::from_slice(&body)?;
            let room_id = resolve_room_id(&engine, r.room_id).await;
            let view = engine
                .send_audio(&room_id, r.file_name, r.mime_type, r.audio_b64, r.duration_ms)
                .await?;
            Ok(serde_json::to_value(view)?)
        }
        ("GET", "/api/call/poll") => {
            // 返回自上次轮询后又已被核心引擎解密的实时通话数据包（信令或音频帧）
            Ok(serde_json::to_value(engine.poll_call_payloads().await)?)
        }
        ("POST", "/api/call/send") => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                room_id: String,
                payload: serde_json::Value,
            }
            let r: Req = serde_json::from_slice(&body)?;
            let room_id = resolve_room_id(&engine, r.room_id).await;
            engine.send_call_payload(&room_id, r.payload).await?;
            Ok(serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/chat/clear") => {
            #[derive(Deserialize, Default)]
            struct Req {
                #[serde(default, alias = "id")]
                room_id: String,
            }
            let r: Req = if body.is_empty() {
                Req::default()
            } else {
                serde_json::from_slice(&body).unwrap_or_default()
            };
            let room_id = resolve_room_id(&engine, r.room_id).await;
            engine.clear_room_messages(&room_id).await;
            Ok(serde_json::json!({ "ok": true }))
        }
        _ => Err(anyhow::anyhow!("未知 API 路径: {} {}", method, path)),
    };

    match result {
        Ok(val) => {
            let json = val.to_string();
            write_http(&mut stream, 200, "application/json; charset=utf-8", &json).await?;
        }
        Err(e) => {
            let err_json = serde_json::json!({ "error": format!("{:#}", e) }).to_string();
            write_http(&mut stream, 400, "application/json; charset=utf-8", &err_json).await?;
        }
    }
    Ok(())
}

/// 若前端未显式指定 room_id，自动回落为当前激活的房间 ID
async fn resolve_room_id(engine: &Arc<AeroChatEngine>, room_id: String) -> String {
    let trimmed = room_id.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    engine.snapshot().await.config.active_room_id
}

/// 写出 HTTP/1.1 响应头与正文（分片写出避免大体积快照或图片响应二次拷贝）
async fn write_http(
    stream: &mut TcpStream,
    code: u16,
    ctype: &str,
    body: &str,
) -> anyhow::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        code,
        reason,
        ctype,
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

// ======================= 零依赖标准 JNI C-ABI 桥接 =======================
// 遵循标准 JNIEnv 函数表固定索引：NewStringUTF=167, GetStringUTFChars=169, ReleaseStringUTFChars=170

type JniEnv = *const *const *const c_void;
type JObject = *mut c_void;
type JString = *mut c_void;

type FnNewStringUtf = unsafe extern "C" fn(JniEnv, *const c_char) -> JString;
type FnGetStringUtfChars = unsafe extern "C" fn(JniEnv, JString, *mut u8) -> *const c_char;
type FnReleaseStringUtfChars = unsafe extern "C" fn(JniEnv, JString, *const c_char);

unsafe fn jstring_to_rust(env: JniEnv, jstr: JString) -> String {
    if env.is_null() || jstr.is_null() {
        return String::new();
    }
    let vtable = *env;
    let get_fn: FnGetStringUtfChars = std::mem::transmute(*vtable.add(169));
    let rel_fn: FnReleaseStringUtfChars = std::mem::transmute(*vtable.add(170));
    let ptr = get_fn(env, jstr, std::ptr::null_mut());
    if ptr.is_null() {
        return String::new();
    }
    let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
    rel_fn(env, jstr, ptr);
    s
}

unsafe fn rust_to_jstring(env: JniEnv, s: &str) -> JString {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let vtable = *env;
    let new_fn: FnNewStringUtf = std::mem::transmute(*vtable.add(167));
    let cstr = CString::new(s).unwrap_or_else(|_| CString::new("").unwrap());
    new_fn(env, cstr.as_ptr())
}

/// JNI 入口：启动安卓后台加密聊天引擎，成功返回 "port:token"，失败返回 "ERR:<原因>"
#[no_mangle]
pub unsafe extern "C" fn Java_dev_aerochat_android_AeroChatService_nativeStart(
    env: JniEnv,
    _cls: JObject,
    config_dir: JString,
) -> JString {
    let dir = jstring_to_rust(env, config_dir);
    let out = match start_android_backend(&dir) {
        Ok((port, token)) => format!("{}:{}", port, token),
        Err(e) => format!("ERR:{:#}", e),
    };
    rust_to_jstring(env, &out)
}

/// JNI 入口：优雅停止安卓后台加密聊天引擎
#[no_mangle]
pub unsafe extern "C" fn Java_dev_aerochat_android_AeroChatService_nativeStop(
    _env: JniEnv,
    _cls: JObject,
) {
    stop_android_backend();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_local_api_enforces_token_and_serves_snapshot() {
        let dir = std::env::temp_dir().join(format!("ac_android_{}", random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let (port, token) = start_android_backend(dir.to_str().unwrap()).unwrap();

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            // 1. 无令牌访问 /api/snapshot 必须返回 401
            let mut s1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s1.write_all(
                b"GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut r1 = String::new();
            s1.read_to_string(&mut r1).await.unwrap();
            assert!(r1.starts_with("HTTP/1.1 401"), "无令牌应被拒绝: {}", r1);

            // 2. 携带正确 X-AC-Token 返回 200 并包含默认设备名 AeroChat-Android
            let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let req = format!(
                "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1\r\nX-AC-Token: {}\r\nConnection: close\r\n\r\n",
                token
            );
            s2.write_all(req.as_bytes()).await.unwrap();
            let mut r2 = String::new();
            s2.read_to_string(&mut r2).await.unwrap();
            assert!(r2.starts_with("HTTP/1.1 200"), "合法令牌应返回 200: {}", r2);
            assert!(
                r2.contains("AeroChat-Android"),
                "快照应包含默认设备名 AeroChat-Android: {}",
                r2
            );
        });

        stop_android_backend();
        let _ = std::fs::remove_dir_all(dir);
    }
}
