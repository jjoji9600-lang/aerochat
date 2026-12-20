//! AeroChat 零依赖 Web 端到端加密聊天室模块
//!
//! - `ws`：纯 Rust RFC 6455 WebSocket + 单页离线 HTML 服务
//! - `WEB_CHAT_HTML`：100% 自包含离线单页聊天室（纯 JS 实现 SHA-256 / HMAC / HKDF / XChaCha20-Poly1305，不依赖 `crypto.subtle`）

pub mod ws;

/// 自包含单页离线加密聊天室 HTML 源码
pub const WEB_CHAT_HTML: &str = include_str!("web_chat.html");

#[cfg(test)]
mod tests {
    use super::*;
    use aerochat_proto::crypto::{
        compute_auth_mac, open_bytes, open_payload, room_hash, seal_bytes, seal_payload,
        E2eeKeyMaterial,
    };
    use aerochat_proto::types::ChatPayload;
    use base64::Engine;
    use serde::{Deserialize, Serialize};
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// 从内嵌 `web_chat.html` 中提取纯 JS 加密模块源码
    fn extract_js_crypto_module() -> &'static str {
        const START_MARKER: &str = "// === AEROCHAT_CRYPTO_START ===";
        const END_MARKER: &str = "// === AEROCHAT_CRYPTO_END ===";
        let start = WEB_CHAT_HTML
            .find(START_MARKER)
            .expect("web_chat.html 缺少 AEROCHAT_CRYPTO_START 标记")
            + START_MARKER.len();
        let end = WEB_CHAT_HTML
            .find(END_MARKER)
            .expect("web_chat.html 缺少 AEROCHAT_CRYPTO_END 标记");
        assert!(start < end, "加密模块标记顺序非法");
        &WEB_CHAT_HTML[start..end]
    }

    #[derive(Serialize)]
    struct NodeTestInput {
        room_code: String,
        secret: String,
        token: String,
        nonce: String,
        client_id: String,
        timestamp: i64,
        expected_room_hash: String,
        expected_auth_mac: String,
        rust_text_ct: String,
        rust_text_plain: String,
        rust_image_ct: String,
        rust_image_caption: String,
        rust_image_name: String,
        rust_image_mime: String,
        rust_image_b64: String,
        rust_image_size: usize,
        js_text_plain: String,
        js_image_caption: String,
        js_image_name: String,
        js_image_mime: String,
        js_image_b64: String,
        js_image_size: usize,
        rust_audio_ct: String,
        rust_audio_name: String,
        rust_audio_mime: String,
        rust_audio_b64: String,
        rust_audio_size: usize,
        rust_audio_duration_ms: u64,
        js_audio_name: String,
        js_audio_mime: String,
        js_audio_b64: String,
        js_audio_size: usize,
        js_audio_duration_ms: u64,
        rust_call_ct: String,
        js_call_id: String,
    }

    #[derive(Deserialize)]
    struct NodeTestOutput {
        room_hash: String,
        auth_mac: String,
        js_text_ct: String,
        js_image_ct: String,
        js_audio_ct: String,
        js_call_ct: String,
        tamper_rejected: bool,
        wrong_key_rejected: bool,
        wrong_room_rejected: bool,
    }

    /// 确认单页 HTML 不包含任何 `crypto.subtle` 调用（确保纯 HTTP 环境下 100% 正常工作）
    #[test]
    fn html_does_not_depend_on_crypto_subtle() {
        assert!(
            !WEB_CHAT_HTML.contains("crypto.subtle"),
            "web_chat.html 不得依赖 crypto.subtle（HTTP 环境下不可用）"
        );
        assert!(WEB_CHAT_HTML.contains("AeroCrypto"));
    }

    /// 跨语言端到端加密互操作实测：Rust aerochat-proto <-> web_chat.html 纯 JS（经本地 node 执行）
    #[test]
    fn cross_language_crypto_interop_with_node() {
        let room_code = "  秘密房间-room-42  ";
        let secret = "  my-超级秘密-key-2026!  ";
        let token = "srv-token-中文#9527";
        let nonce = "a1b2c3d4e5f6070899aabbccddeeff00";
        let client_id = "web-interop-001";
        let timestamp = 1_750_123_456i64;

        let expected_room_hash = room_hash(room_code);
        let expected_auth_mac = compute_auth_mac(token, nonce, client_id, timestamp);

        // 1. Rust 侧加密一条中文文字载荷
        let rust_text_plain = "你好 AeroChat！🦀 Rust 与纯 JS 100% 端到端加密互通 🚀🔒\n第二行 <>&\"'";
        let rust_text_ct = seal_payload(
            room_code,
            secret,
            &ChatPayload::Text {
                text: rust_text_plain.to_string(),
            },
        )
        .expect("Rust 加密文字载荷失败");

        // 2. Rust 侧加密一条 49,157 字节（非 16/64 对齐边界）图片载荷
        let rust_img_raw: Vec<u8> = (0..49_157usize)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        let rust_image_b64 = base64::engine::general_purpose::STANDARD.encode(&rust_img_raw);
        let rust_image_caption = "来自 Windows/Android Rust 客户端的加密截图 📷";
        let rust_image_name = "截图_2026_测试.jpg";
        let rust_image_mime = "image/jpeg";
        let rust_image_ct = seal_payload(
            room_code,
            secret,
            &ChatPayload::Image {
                caption: rust_image_caption.to_string(),
                file_name: rust_image_name.to_string(),
                mime_type: rust_image_mime.to_string(),
                image_b64: rust_image_b64.clone(),
                size_bytes: rust_img_raw.len(),
            },
        )
        .expect("Rust 加密图片载荷失败");

        // 2.5 Rust 侧加密一条语音载荷（8,193 字节），验证文件名词、MIME 与时长字段
        let rust_audio_raw: Vec<u8> = (0..8_193usize)
            .map(|i| ((i.wrapping_mul(53).wrapping_add(11)) & 0xFF) as u8)
            .collect();
        let rust_audio_b64 = base64::engine::general_purpose::STANDARD.encode(&rust_audio_raw);
        let rust_audio_name = "语音备忘_opus.webm";
        let rust_audio_mime = "audio/webm";
        let rust_audio_ct = seal_payload(
            room_code,
            secret,
            &ChatPayload::Audio {
                file_name: rust_audio_name.to_string(),
                mime_type: rust_audio_mime.to_string(),
                audio_b64: rust_audio_b64.clone(),
                size_bytes: rust_audio_raw.len(),
                duration_ms: 2_345,
            },
        )
        .expect("Rust 加密语音载荷失败");

        // 3. 准备交由 JS 加密、再由 Rust 解密的测试数据（含 65,539 字节大图载荷）
        let js_text_plain = "来自浏览器纯 JS 加密的中文消息 🎉 完全不依赖 HTTPS crypto.subtle！";
        let js_img_raw: Vec<u8> = (0..65_539usize)
            .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8)
            .collect();
        let js_image_b64 = base64::engine::general_purpose::STANDARD.encode(&js_img_raw);
        let js_image_caption = "Web 浏览器 Canvas 压缩后的加密照片 🌃";
        let js_image_name = "web_photo_测试.jpg";
        let js_image_mime = "image/jpeg";

        // 3.5 交由 JS 加密、Rust 解密的语音载荷（4,097 字节）
        let js_audio_raw: Vec<u8> = (0..4_097usize)
            .map(|i| ((i.wrapping_mul(89).wrapping_add(3)) & 0xFF) as u8)
            .collect();
        let js_audio_b64 = base64::engine::general_purpose::STANDARD.encode(&js_audio_raw);
        let js_audio_name = "浏览器录音_opus.webm";
        let js_audio_mime = "audio/webm";

        // 3.6 Rust 侧加密一份实时通话信令（非 ChatPayload，直接对 JSON 字节做同一 XChaCha20-Poly1305）
        let rust_call_plain = serde_json::json!({
            "kind": "call_invite",
            "call_id": "call-rust-001",
            "from": "rust-peer",
            "from_name": "Rust 端",
            "to": "js-peer",
            "ts": 1_234_567_890i64
        });
        let rust_call_key = E2eeKeyMaterial::derive(
            secret.trim(),
            &format!("room:{}", room_code.trim()),
        );
        let rust_call_ct = base64::engine::general_purpose::STANDARD.encode(
            seal_bytes(&rust_call_key, &serde_json::to_vec(&rust_call_plain).unwrap()).unwrap(),
        );

        let input = NodeTestInput {
            room_code: room_code.to_string(),
            secret: secret.to_string(),
            token: token.to_string(),
            nonce: nonce.to_string(),
            client_id: client_id.to_string(),
            timestamp,
            expected_room_hash: expected_room_hash.clone(),
            expected_auth_mac: expected_auth_mac.clone(),
            rust_text_ct,
            rust_text_plain: rust_text_plain.to_string(),
            rust_image_ct,
            rust_image_caption: rust_image_caption.to_string(),
            rust_image_name: rust_image_name.to_string(),
            rust_image_mime: rust_image_mime.to_string(),
            rust_image_b64: rust_image_b64.clone(),
            rust_image_size: rust_img_raw.len(),
            js_text_plain: js_text_plain.to_string(),
            js_image_caption: js_image_caption.to_string(),
            js_image_name: js_image_name.to_string(),
            js_image_mime: js_image_mime.to_string(),
            js_image_b64: js_image_b64.clone(),
            js_image_size: js_img_raw.len(),
            rust_audio_ct,
            rust_audio_name: rust_audio_name.to_string(),
            rust_audio_mime: rust_audio_mime.to_string(),
            rust_audio_b64: rust_audio_b64.clone(),
            rust_audio_size: rust_audio_raw.len(),
            rust_audio_duration_ms: 2_345,
            js_audio_name: js_audio_name.to_string(),
            js_audio_mime: js_audio_mime.to_string(),
            js_audio_b64: js_audio_b64.clone(),
            js_audio_size: js_audio_raw.len(),
            js_audio_duration_ms: 3_456,
            rust_call_ct,
            js_call_id: "call-js-002".to_string(),
        };

        // 4. 拼装直接运行 web_chat.html 内嵌 JS 加密代码的 Node 验证脚本
        let crypto_js = extract_js_crypto_module();
        let runner_js = format!(
            r#"
{crypto_js}

const assert = require('assert');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));

// 验证 1：roomHash 与 computeAuthMac 100% 比特一致
const gotRoomHash = AeroCrypto.roomHash(input.room_code);
assert.strictEqual(gotRoomHash, input.expected_room_hash, 'roomHash 不一致');

const gotAuthMac = AeroCrypto.computeAuthMac(input.token, input.nonce, input.client_id, input.timestamp);
assert.strictEqual(gotAuthMac, input.expected_auth_mac, 'computeAuthMac 不一致');

// 验证 2：JS 正确解密 Rust 加密的中文文字载荷
const openedText = AeroCrypto.openPayload(input.room_code, input.secret, input.rust_text_ct);
assert.strictEqual(openedText.kind, 'text');
assert.strictEqual(openedText.text, input.rust_text_plain);

// 验证 3：JS 正确解密 Rust 加密的图片载荷
const openedImg = AeroCrypto.openPayload(input.room_code, input.secret, input.rust_image_ct);
assert.strictEqual(openedImg.kind, 'image');
assert.strictEqual(openedImg.caption, input.rust_image_caption);
assert.strictEqual(openedImg.file_name, input.rust_image_name);
assert.strictEqual(openedImg.mime_type, input.rust_image_mime);
assert.strictEqual(openedImg.image_b64, input.rust_image_b64);
assert.strictEqual(openedImg.size_bytes, input.rust_image_size);

// 验证 3.5：JS 正确解密 Rust 加密的语音载荷
const openedAudio = AeroCrypto.openPayload(input.room_code, input.secret, input.rust_audio_ct);
assert.strictEqual(openedAudio.kind, 'audio');
assert.strictEqual(openedAudio.file_name, input.rust_audio_name);
assert.strictEqual(openedAudio.mime_type, input.rust_audio_mime);
assert.strictEqual(openedAudio.audio_b64, input.rust_audio_b64);
assert.strictEqual(openedAudio.size_bytes, input.rust_audio_size);
assert.strictEqual(openedAudio.duration_ms, input.rust_audio_duration_ms);

// 验证 3.6：JS 正确解密 Rust 加密的实时通话信令
const openedCall = AeroCrypto.openPayload(input.room_code, input.secret, input.rust_call_ct);
assert.strictEqual(openedCall.kind, 'call_invite');
assert.strictEqual(openedCall.call_id, 'call-rust-001');
assert.strictEqual(openedCall.from_name, 'Rust 端');
assert.strictEqual(openedCall.to, 'js-peer');

// 验证 4：篡改密文 / 错误密钥 / 错误房间必须认证拒绝
let tamperRejected = false;
try {{
  const raw = AeroCrypto.base64ToBytes(input.rust_text_ct);
  raw[raw.length - 1] ^= 0x01;
  AeroCrypto.openPayload(input.room_code, input.secret, AeroCrypto.bytesToBase64(raw));
}} catch (_) {{
  tamperRejected = true;
}}

let wrongKeyRejected = false;
try {{
  AeroCrypto.openPayload(input.room_code, 'wrong-secret', input.rust_text_ct);
}} catch (_) {{
  wrongKeyRejected = true;
}}

let wrongRoomRejected = false;
try {{
  AeroCrypto.openPayload('wrong-room', input.secret, input.rust_text_ct);
}} catch (_) {{
  wrongRoomRejected = true;
}}

// 验证 5：JS 加密中文文字与大图载荷，交回给 Rust 解密验证
const jsTextCt = AeroCrypto.sealPayload(input.room_code, input.secret, {{
  kind: 'text',
  text: input.js_text_plain,
}});

const jsImageCt = AeroCrypto.sealPayload(input.room_code, input.secret, {{
  kind: 'image',
  caption: input.js_image_caption,
  file_name: input.js_image_name,
  mime_type: input.js_image_mime,
  image_b64: input.js_image_b64,
  size_bytes: input.js_image_size,
}});

const jsAudioCt = AeroCrypto.sealPayload(input.room_code, input.secret, {{
  kind: 'audio',
  file_name: input.js_audio_name,
  mime_type: input.js_audio_mime,
  audio_b64: input.js_audio_b64,
  size_bytes: input.js_audio_size,
  duration_ms: input.js_audio_duration_ms,
}});

const jsCallCt = AeroCrypto.sealPayload(input.room_code, input.secret, {{
  kind: 'call_audio',
  call_id: input.js_call_id,
  from: 'js-peer',
  to: 'rust-peer',
  seq: 7,
  rate: 16000,
  pcm_b64: 'AAECAwQ=',
}});

process.stdout.write(JSON.stringify({{
  room_hash: gotRoomHash,
  auth_mac: gotAuthMac,
  js_text_ct: jsTextCt,
  js_image_ct: jsImageCt,
  js_audio_ct: jsAudioCt,
  js_call_ct: jsCallCt,
  tamper_rejected: tamperRejected,
  wrong_key_rejected: wrongKeyRejected,
  wrong_room_rejected: wrongRoomRejected,
}}));
"#
        );

        let mut child = Command::new("node")
            .arg("-e")
            .arg(&runner_js)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("调用本地 node 失败，请确认系统已安装 Node.js");

        {
            let stdin = child.stdin.as_mut().expect("获取 node stdin 失败");
            let payload_json = serde_json::to_vec(&input).unwrap();
            stdin.write_all(&payload_json).expect("写入测试数据到 node 失败");
        }

        let output = child.wait_with_output().expect("等待 node 退出失败");
        assert!(
            output.status.success(),
            "Node 跨语言加密验证失败!\nstderr:\n{}\nstdout:\n{}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );

        let res: NodeTestOutput = serde_json::from_slice(&output.stdout)
            .expect("解析 Node 输出 JSON 失败");

        assert_eq!(res.room_hash, expected_room_hash);
        assert_eq!(res.auth_mac, expected_auth_mac);
        assert!(res.tamper_rejected, "篡改密文未被 JS Poly1305 拒绝");
        assert!(res.wrong_key_rejected, "错误密钥未被 JS Poly1305 拒绝");
        assert!(res.wrong_room_rejected, "错误房间未被 JS Poly1305 拒绝");

        // 5. Rust 解密 JS 加密的中文文字载荷
        match open_payload(room_code, secret, &res.js_text_ct)
            .expect("Rust 解密 JS 加密的中文文字密文失败")
        {
            ChatPayload::Text { text } => assert_eq!(text, js_text_plain),
            other => panic!("期望 Text 载荷，收到: {:?}", other),
        }

        // 6. Rust 解密 JS 加密的 65,539 字节图片载荷
        match open_payload(room_code, secret, &res.js_image_ct)
            .expect("Rust 解密 JS 加密的图片密文失败")
        {
            ChatPayload::Image {
                caption,
                file_name,
                mime_type,
                image_b64,
                size_bytes,
            } => {
                assert_eq!(caption, js_image_caption);
                assert_eq!(file_name, js_image_name);
                assert_eq!(mime_type, js_image_mime);
                assert_eq!(image_b64, js_image_b64);
                assert_eq!(size_bytes, js_img_raw.len());
            }
            other => panic!("期望 Image 载荷，收到: {:?}", other),
        }

        // 7. Rust 解密 JS 加密的语音载荷
        match open_payload(room_code, secret, &res.js_audio_ct)
            .expect("Rust 解密 JS 加密的语音密文失败")
        {
            ChatPayload::Audio {
                file_name,
                mime_type,
                audio_b64,
                size_bytes,
                duration_ms,
            } => {
                assert_eq!(file_name, js_audio_name);
                assert_eq!(mime_type, js_audio_mime);
                assert_eq!(audio_b64, js_audio_b64);
                assert_eq!(size_bytes, js_audio_raw.len());
                assert_eq!(duration_ms, 3_456);
            }
            other => panic!("期望 Audio 载荷，收到: {:?}", other),
        }

        // 8. Rust 解密 JS 加密的实时通话音频帧（与聊天消息使用同一套房间密钥与 AEAD 封装）
        let raw_call = base64::engine::general_purpose::STANDARD
            .decode(&res.js_call_ct)
            .expect("解码 JS 通话密文 Base64 失败");
        let plain_call = open_bytes(&rust_call_key, &raw_call)
            .expect("Rust 解密 JS 加密的通话音频帧失败");
        let call_value: serde_json::Value = serde_json::from_slice(&plain_call).unwrap();
        assert_eq!(call_value["kind"], "call_audio");
        assert_eq!(call_value["call_id"], "call-js-002");
        assert_eq!(call_value["from"], "js-peer");
        assert_eq!(call_value["to"], "rust-peer");
        assert_eq!(call_value["seq"], 7);
        assert_eq!(call_value["rate"], 16000);
        assert_eq!(call_value["pcm_b64"], "AAECAwQ=");
    }
}
