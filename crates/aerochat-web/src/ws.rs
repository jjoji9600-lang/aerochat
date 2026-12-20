//! 零新依赖纯 Rust RFC 6455 WebSocket + 单页离线 HTML 静态服务
//!
//! 特性：
//! - 内置纯 Rust RFC 3174 SHA-1 计算 `Sec-WebSocket-Accept`
//! - 同端口识别普通 HTTP 请求（`GET /` 返回内嵌 HTML）与 WebSocket 升级请求（`GET /ws`）
//! - 支持单帧与分片帧拼接、最高 16 MiB 单条消息上限、自动解 Mask、自动响应 Ping 为 Pong
//! - 支持 7-bit / 16-bit / 64-bit payload 长度编解码

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tracing::debug;

/// RFC 6455 规定的 WebSocket 握手 GUID 魔数
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// HTTP 请求头读取上限（16 KiB，防止恶意慢速或超大头耗尽内存）
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// WebSocket 单条完整消息体积上限（16 MiB，与 aerochat-proto::MAX_FRAME_LEN 一致）
pub const MAX_WS_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// WebSocket 控制帧最大载荷长度（RFC 6455 规定不得超过 125 字节）
const MAX_CONTROL_FRAME_BYTES: usize = 125;

/// 从客户端收到的 WebSocket 消息类型
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsIncoming {
    /// UTF-8 文本消息（单帧或多分片拼接后的完整文本）
    Text(String),
    /// 二进制消息（单帧或多分片拼接后的完整字节）
    Binary(Vec<u8>),
    /// 客户端主动关闭或底层连接正常结束
    Close,
}

/// 纯 Rust RFC 3174 SHA-1 哈希实现（专用于 RFC 6455 WebSocket 握手摘要，零外部依赖）
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    // 填充：追加 0x80，补 0 至长度 ≡ 56 (mod 64)，再追加 64 位大端比特长度
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

/// 根据 RFC 6455 计算 `Sec-WebSocket-Accept` 响应头值
pub fn compute_websocket_accept(sec_websocket_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_websocket_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_websocket_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_digest(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// WebSocket 写半部（可安全克隆或独立给异步写协程使用）
pub struct WsWriteHalf<S = TcpStream> {
    inner: Arc<Mutex<WriteHalf<S>>>,
}

impl<S> Clone for WsWriteHalf<S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<S: AsyncWrite + Unpin> WsWriteHalf<S> {
    /// 发送 UTF-8 文本帧（自动选择 7-bit / 16-bit / 64-bit 长度编码）
    pub async fn send_text(&self, text: &str) -> Result<()> {
        self.send_frame(0x01, text.as_bytes()).await
    }

    /// 发送二进制帧
    pub async fn send_binary(&self, data: &[u8]) -> Result<()> {
        self.send_frame(0x02, data).await
    }

    /// 发送 Pong 控制帧
    pub async fn send_pong(&self, payload: &[u8]) -> Result<()> {
        let len = payload.len().min(MAX_CONTROL_FRAME_BYTES);
        self.send_frame(0x0A, &payload[..len]).await
    }

    /// 发送 Close 控制帧（1000 正常关闭）
    pub async fn send_close(&self) -> Result<()> {
        self.send_frame(0x08, &1000u16.to_be_bytes()).await
    }

    /// 底层按 RFC 6455 编码并写出服务端无掩码单帧（FIN=1）
    async fn send_frame(&self, opcode: u8, payload: &[u8]) -> Result<()> {
        let len = payload.len();
        let mut header = Vec::with_capacity(10);
        // FIN = 1, RSV = 0, opcode 占低 4 位
        header.push(0x80 | (opcode & 0x0F));

        // 服务端发送帧不加 Mask 位（最高位为 0）
        if len <= 125 {
            header.push(len as u8);
        } else if len <= 65_535 {
            header.push(126);
            header.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            header.push(127);
            header.extend_from_slice(&(len as u64).to_be_bytes());
        }

        let mut writer = self.inner.lock().await;
        writer
            .write_all(&header)
            .await
            .context("写入 WebSocket 帧头失败")?;
        if !payload.is_empty() {
            writer
                .write_all(payload)
                .await
                .context("写入 WebSocket 载荷失败")?;
        }
        writer.flush().await.context("刷新 WebSocket 写缓冲失败")?;
        Ok(())
    }
}

/// WebSocket 读半部（支持分片拼接、解 Mask、自动回 Pong）
pub struct WsReadHalf<S = TcpStream> {
    reader: ReadHalf<S>,
    writer: WsWriteHalf<S>,
    /// HTTP 升级阶段可能预先多读进来的后续字节
    leftover: Vec<u8>,
    leftover_pos: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsReadHalf<S> {
    /// 读取精确长度字节（优先消耗 HTTP 升级阶段的预读残余）
    async fn read_exact_bytes(&mut self, dst: &mut [u8]) -> std::io::Result<bool> {
        let mut filled = 0;

        if self.leftover_pos < self.leftover.len() {
            let avail = self.leftover.len() - self.leftover_pos;
            let take = avail.min(dst.len());
            dst[..take]
                .copy_from_slice(&self.leftover[self.leftover_pos..self.leftover_pos + take]);
            self.leftover_pos += take;
            filled += take;
            if self.leftover_pos == self.leftover.len() {
                self.leftover.clear();
                self.leftover_pos = 0;
            }
        }

        while filled < dst.len() {
            let n = self.reader.read(&mut dst[filled..]).await?;
            if n == 0 {
                if filled == 0 {
                    // 在帧边界干净 EOF
                    return Ok(false);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WebSocket 帧读取中途断开",
                ));
            }
            filled += n;
        }
        Ok(true)
    }

    /// 读取单个原始 RFC 6455 帧，返回 `(fin, opcode, payload)`；若对端在帧边界断开则返回 `None`
    async fn read_raw_frame(&mut self) -> Result<Option<(bool, u8, Vec<u8>)>> {
        let mut head = [0u8; 2];
        if !self
            .read_exact_bytes(&mut head)
            .await
            .context("读取 WebSocket 基础帧头失败")?
        {
            return Ok(None);
        }

        let fin = (head[0] & 0x80) != 0;
        let rsv = head[0] & 0x70;
        if rsv != 0 {
            bail!("收到未协商的 WebSocket RSV 保留位: 0x{:02x}", rsv);
        }
        let opcode = head[0] & 0x0F;
        let masked = (head[1] & 0x80) != 0;
        let len7 = head[1] & 0x7F;

        let payload_len: usize = match len7 {
            0..=125 => len7 as usize,
            126 => {
                let mut ext = [0u8; 2];
                if !self.read_exact_bytes(&mut ext).await? {
                    bail!("WebSocket 16-bit 长度字段截断");
                }
                u16::from_be_bytes(ext) as usize
            }
            127 => {
                let mut ext = [0u8; 8];
                if !self.read_exact_bytes(&mut ext).await? {
                    bail!("WebSocket 64-bit 长度字段截断");
                }
                let raw_len = u64::from_be_bytes(ext);
                // RFC 6455 规定最高有效位必须为 0
                if (raw_len & (1u64 << 63)) != 0 {
                    bail!("非法 WebSocket 64-bit 载荷长度");
                }
                usize::try_from(raw_len)
                    .map_err(|_| anyhow!("WebSocket 载荷长度超出平台寻址范围"))?
            }
            _ => unreachable!(),
        };

        // 校验控制帧规范与总长度上限
        let is_control = (opcode & 0x08) != 0;
        if is_control {
            if !fin {
                bail!("WebSocket 控制帧不允许分片");
            }
            if payload_len > MAX_CONTROL_FRAME_BYTES {
                bail!("WebSocket 控制帧载荷超限: {}", payload_len);
            }
        } else if payload_len > MAX_WS_MESSAGE_BYTES {
            bail!(
                "WebSocket 单帧体积超过 16 MiB 上限: {} bytes",
                payload_len
            );
        }

        let mask_key = if masked {
            let mut key = [0u8; 4];
            if !self.read_exact_bytes(&mut key).await? {
                bail!("WebSocket Mask 密钥截断");
            }
            Some(key)
        } else {
            None
        };

        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 && !self.read_exact_bytes(&mut payload).await? {
            bail!("WebSocket 载荷数据截断");
        }

        if let Some(key) = mask_key {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= key[i & 3];
            }
        }

        Ok(Some((fin, opcode, payload)))
    }

    /// 读取一条完整 WebSocket 消息（自动拼接分片、响应 Ping 为 Pong、识别 Close）
    pub async fn read_message(&mut self) -> Result<WsIncoming> {
        let mut frag_opcode: Option<u8> = None;
        let mut frag_buf: Vec<u8> = Vec::new();

        loop {
            let Some((fin, opcode, payload)) = self.read_raw_frame().await? else {
                return Ok(WsIncoming::Close);
            };

            match opcode {
                // 控制帧允许穿插在分片消息中间
                0x08 => {
                    let _ = self.writer.send_close().await;
                    return Ok(WsIncoming::Close);
                }
                0x09 => {
                    let _ = self.writer.send_pong(&payload).await;
                    continue;
                }
                0x0A => {
                    continue;
                }
                // 数据首帧：0x01 文本 / 0x02 二进制
                0x01 | 0x02 => {
                    if frag_opcode.is_some() {
                        bail!("分片消息尚未结束时收到新的数据首帧");
                    }
                    if fin {
                        return finish_data_message(opcode, payload);
                    }
                    frag_opcode = Some(opcode);
                    frag_buf = payload;
                }
                // 续帧：0x00 Continuation
                0x00 => {
                    let Some(op) = frag_opcode else {
                        bail!("未开始分片即收到续帧 (opcode=0x00)");
                    };
                    if frag_buf.len().saturating_add(payload.len()) > MAX_WS_MESSAGE_BYTES {
                        bail!(
                            "WebSocket 分片拼接总长度超过 16 MiB 上限: {}",
                            frag_buf.len().saturating_add(payload.len())
                        );
                    }
                    frag_buf.extend_from_slice(&payload);
                    if fin {
                        let full = std::mem::take(&mut frag_buf);
                        return finish_data_message(op, full);
                    }
                }
                other => {
                    bail!("不支持的 WebSocket opcode: 0x{:02x}", other);
                }
            }
        }
    }
}

/// 将完整的数据载荷转换为 `WsIncoming::Text` 或 `WsIncoming::Binary`
fn finish_data_message(opcode: u8, data: Vec<u8>) -> Result<WsIncoming> {
    match opcode {
        0x01 => {
            let text = String::from_utf8(data).context("WebSocket 文本帧包含非法 UTF-8 字节")?;
            Ok(WsIncoming::Text(text))
        }
        0x02 => Ok(WsIncoming::Binary(data)),
        _ => bail!("非法数据帧 opcode: 0x{:02x}", opcode),
    }
}

/// RFC 6455 WebSocket 连接句柄（默认承载 `TcpStream`）
pub struct WsConn<S = TcpStream> {
    peer_addr: Option<SocketAddr>,
    read_half: WsReadHalf<S>,
    write_half: WsWriteHalf<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsConn<S> {
    fn new(stream: S, peer_addr: Option<SocketAddr>, leftover: Vec<u8>) -> Self {
        let (reader, writer_raw) = tokio::io::split(stream);
        let write_half = WsWriteHalf {
            inner: Arc::new(Mutex::new(writer_raw)),
        };
        let read_half = WsReadHalf {
            reader,
            writer: write_half.clone(),
            leftover,
            leftover_pos: 0,
        };
        Self {
            peer_addr,
            read_half,
            write_half,
        }
    }

    /// 返回对端 TCP 地址（若底层为 TcpStream）
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    /// 拆分为独立读写半部，便于在异步服务端中配合 mpsc 写协程使用
    pub fn into_split(self) -> (WsReadHalf<S>, WsWriteHalf<S>) {
        (self.read_half, self.write_half)
    }

    /// 读取一条完整 WebSocket 消息（支持分片拼接、最高 16 MiB、自动响应 Ping 为 Pong、自动解 Mask）
    pub async fn read_message(&mut self) -> Result<WsIncoming> {
        self.read_half.read_message().await
    }

    /// 发送 UTF-8 文本消息（支持 7-bit / 16-bit / 64-bit 长度编码）
    pub async fn send_text(&mut self, text: &str) -> Result<()> {
        self.write_half.send_text(text).await
    }

    /// 发送二进制消息
    pub async fn send_binary(&mut self, data: &[u8]) -> Result<()> {
        self.write_half.send_binary(data).await
    }

    /// 主动发送 Close 帧关闭连接
    pub async fn send_close(&mut self) -> Result<()> {
        self.write_half.send_close().await
    }
}

/// 同端口分发 HTTP 单页 HTML 与 RFC 6455 WebSocket 升级握手
///
/// - 普通 `GET /`（不含 `Upgrade: websocket`）：返回 `200 OK` + `text/html; charset=utf-8` 的 `html` 并返回 `Ok(None)`；
/// - `GET /ws` 且带 `Upgrade: websocket` + `Sec-WebSocket-Key`：完成 RFC 6455 101 升级握手并返回 `Ok(Some(WsConn))`；
/// - 其他路径或非升级请求返回标准 HTTP 状态码（204/400/404/405）并返回 `Ok(None)`。
pub async fn serve_http_or_ws(stream: TcpStream, html: &'static str) -> Result<Option<WsConn>> {
    let _ = stream.set_nodelay(true);
    let peer_addr = stream.peer_addr().ok();
    serve_http_or_ws_stream(stream, peer_addr, html).await
}

/// 内部泛型实现（便于在无网络权限沙箱下使用 `tokio::io::duplex` 做全链路单元测试）
async fn serve_http_or_ws_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer_addr: Option<SocketAddr>,
    html: &'static str,
) -> Result<Option<WsConn<S>>> {
    // 1. 循环读取 HTTP 请求头直至遇到 `\r\n\r\n`
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            write_simple_http(
                &mut stream,
                "431 Request Header Fields Too Large",
                "Header too large",
            )
            .await?;
            return Ok(None);
        }
        let n = stream.read(&mut tmp).await.context("读取 HTTP 请求失败")?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let leftover = buf[header_end + 4..].to_vec();

    let header_str = std::str::from_utf8(header_bytes).context("HTTP 请求头包含非 UTF-8 字符")?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow!("HTTP 请求缺少请求行"))?;

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    // 解析所有请求头（键名统一小写）
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            headers
                .entry(key)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }

    let is_ws_upgrade = headers
        .get("upgrade")
        .map(|v| v.to_ascii_lowercase().contains("websocket"))
        .unwrap_or(false);

    // 2. WebSocket 升级分支：GET /ws 且含 Upgrade: websocket
    if method.eq_ignore_ascii_case("GET") && path == "/ws" && is_ws_upgrade {
        let Some(ws_key) = headers.get("sec-websocket-key") else {
            write_simple_http(&mut stream, "400 Bad Request", "Missing Sec-WebSocket-Key").await?;
            return Ok(None);
        };
        let accept = compute_websocket_accept(ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             \r\n"
        );
        stream
            .write_all(resp.as_bytes())
            .await
            .context("发送 WebSocket 101 握手响应失败")?;
        stream.flush().await.context("刷新 WebSocket 握手响应失败")?;
        debug!(path = %path, "完成 RFC 6455 WebSocket 升级握手");
        return Ok(Some(WsConn::new(stream, peer_addr, leftover)));
    }

    // 3. 普通 HTTP 页面分支：GET / 或 GET /index.html 或 HEAD /
    if (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
        && (path == "/" || path == "/index.html")
        && !is_ws_upgrade
    {
        let resp_head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\n\
             Cache-Control: no-store, max-age=0\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Connection: close\r\n\
             \r\n",
            html.len()
        );
        stream
            .write_all(resp_head.as_bytes())
            .await
            .context("发送 HTML 响应头失败")?;
        if method.eq_ignore_ascii_case("GET") {
            stream
                .write_all(html.as_bytes())
                .await
                .context("发送 HTML 响应体失败")?;
        }
        stream.flush().await.context("刷新 HTML 响应失败")?;
        let _ = stream.shutdown().await;
        return Ok(None);
    }

    // 4. 浏览器自动请求的 favicon.ico 返回 204，避免控制台 404 红字
    if method.eq_ignore_ascii_case("GET") && path == "/favicon.ico" {
        let resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return Ok(None);
    }

    // 5. 其他路径或方法返回 404 / 405
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        write_simple_http(&mut stream, "405 Method Not Allowed", "Method Not Allowed").await?;
    } else {
        write_simple_http(&mut stream, "404 Not Found", "Not Found").await?;
    }
    Ok(None)
}

/// 查找 HTTP 请求头结束分隔符 `\r\n\r\n` 的起始偏移
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// 写出简短纯文本 HTTP 错误响应并关闭连接
async fn write_simple_http<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    body: &str,
) -> Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6455 第 1.3 节官方握手测试向量验证
    #[test]
    fn rfc6455_official_accept_vector() {
        let accept = compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    /// 验证 SHA-1 标准向量（空串与 "abc"）
    #[test]
    fn sha1_standard_vectors() {
        assert_eq!(
            hex::encode(sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex::encode(sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    /// 构造客户端发往服务端的带 Mask RFC 6455 帧
    fn encode_client_masked_frame(fin: bool, opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
        let len = payload.len();
        if len <= 125 {
            out.push(0x80 | (len as u8));
        } else if len <= 65_535 {
            out.push(0x80 | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    /// 读取服务端发回的无掩码单帧
    async fn read_server_frame<S: AsyncRead + Unpin>(stream: &mut S) -> (u8, Vec<u8>) {
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await.unwrap();
        let opcode = head[0] & 0x0F;
        assert_eq!(head[1] & 0x80, 0, "服务端帧不应设置 Mask 位");
        let len7 = head[1] & 0x7F;
        let len: usize = match len7 {
            0..=125 => len7 as usize,
            126 => {
                let mut b = [0u8; 2];
                stream.read_exact(&mut b).await.unwrap();
                u16::from_be_bytes(b) as usize
            }
            127 => {
                let mut b = [0u8; 8];
                stream.read_exact(&mut b).await.unwrap();
                u64::from_be_bytes(b) as usize
            }
            _ => unreachable!(),
        };
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        (opcode, body)
    }

    /// 端到端实测：普通 GET / 返回静态 HTML
    #[tokio::test]
    async fn http_get_root_serves_html() {
        const TEST_HTML: &str = "<!doctype html><html><body>AeroChat Web OK</body></html>";
        let (mut cli, srv_io) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            let res = serve_http_or_ws_stream(srv_io, None, TEST_HTML)
                .await
                .unwrap();
            assert!(res.is_none());
        });

        cli.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        cli.read_to_string(&mut resp).await.unwrap();
        srv.await.unwrap();

        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("Content-Type: text/html; charset=utf-8"));
        assert!(resp.ends_with(TEST_HTML));
    }

    /// 端到端实测：WebSocket 握手、分片拼接、穿插 Ping 自动回 Pong、16-bit & 64-bit 长度编码
    #[tokio::test]
    async fn websocket_handshake_fragments_ping_and_large_frames() {
        let (mut cli, srv_io) = tokio::io::duplex(256 * 1024);

        let srv = tokio::spawn(async move {
            let mut ws = serve_http_or_ws_stream(srv_io, None, "<html></html>")
                .await
                .unwrap()
                .expect("应当成功升级为 WsConn");

            // 1. 收到分片拼接后的中文消息（中间穿插了 Ping）
            let msg1 = ws.read_message().await.unwrap();
            assert_eq!(msg1, WsIncoming::Text("你好，分片WebSocket测试！".to_string()));

            // 2. 服务端发回 16-bit 长度帧（500 字节）与 64-bit 长度帧（70,000 字节）
            let mid = "B".repeat(500);
            ws.send_text(&mid).await.unwrap();
            let big = "A".repeat(70_000);
            ws.send_text(&big).await.unwrap();

            // 3. 收到 Close 帧
            let close = ws.read_message().await.unwrap();
            assert_eq!(close, WsIncoming::Close);
        });

        let req = "GET /ws HTTP/1.1\r\n\
                   Host: localhost\r\n\
                   Upgrade: websocket\r\n\
                   Connection: keep-alive, Upgrade\r\n\
                   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                   Sec-WebSocket-Version: 13\r\n\
                   \r\n";
        cli.write_all(req.as_bytes()).await.unwrap();

        // 读取 101 响应头
        let mut resp_buf = Vec::new();
        let mut b = [0u8; 1];
        while find_header_end(&resp_buf).is_none() {
            cli.read_exact(&mut b).await.unwrap();
            resp_buf.push(b[0]);
        }
        let resp_str = String::from_utf8(resp_buf).unwrap();
        assert!(resp_str.contains("101 Switching Protocols"));
        assert!(resp_str.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        // 发送分片首帧 + 穿插 Ping + 分片尾帧
        let part1 = "你好，分片".as_bytes();
        let part2 = "WebSocket测试！".as_bytes();
        let f1 = encode_client_masked_frame(false, 0x01, part1, [0x11, 0x22, 0x33, 0x44]);
        let ping = encode_client_masked_frame(true, 0x09, b"hb-ping", [0x55, 0x66, 0x77, 0x88]);
        let f2 = encode_client_masked_frame(true, 0x00, part2, [0x99, 0xAA, 0xBB, 0xCC]);

        cli.write_all(&f1).await.unwrap();
        cli.write_all(&ping).await.unwrap();
        cli.write_all(&f2).await.unwrap();
        cli.flush().await.unwrap();

        // 客户端先收到自动回复的 Pong
        let (pong_op, pong_body) = read_server_frame(&mut cli).await;
        assert_eq!(pong_op, 0x0A);
        assert_eq!(pong_body, b"hb-ping");

        // 收到 16-bit 长度帧（500 字节）
        let (mid_op, mid_body) = read_server_frame(&mut cli).await;
        assert_eq!(mid_op, 0x01);
        assert_eq!(mid_body.len(), 500);
        assert!(mid_body.iter().all(|&x| x == b'B'));

        // 收到 64-bit 长度帧（70,000 字节）
        let (big_op, big_body) = read_server_frame(&mut cli).await;
        assert_eq!(big_op, 0x01);
        assert_eq!(big_body.len(), 70_000);
        assert!(big_body.iter().all(|&x| x == b'A'));

        // 发送 Close 帧并等待服务端回复 Close 与退出
        let close = encode_client_masked_frame(true, 0x08, &1000u16.to_be_bytes(), [1, 2, 3, 4]);
        cli.write_all(&close).await.unwrap();
        let (close_op, _) = read_server_frame(&mut cli).await;
        assert_eq!(close_op, 0x08);

        srv.await.unwrap();
    }
}
