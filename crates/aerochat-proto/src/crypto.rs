//! 防重放 HMAC-SHA256 认证与 抗量子混合加密流（NIST FIPS 203 ML-KEM-768 密钥封装 + XChaCha20-Poly1305）

use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::RngCore;
use sha2::Sha256;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

type HmacSha256 = Hmac<Sha256>;

/// E2EE 单个加密数据块明文上限（16 KiB，兼顾吞吐量与低延迟）
const E2EE_CHUNK_MAX: usize = 16 * 1024;
/// E2EE 帧密文长度上限（含 Poly1305 16 字节认证标签）
const E2EE_MAX_CIPHER_LEN: usize = E2EE_CHUNK_MAX + 64;

/// 计算防重放握手认证摘要（绝不明文传输 Token）
pub fn compute_auth_mac(token: &str, nonce: &str, client_id: &str, timestamp: i64) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(token.as_bytes()).expect("HMAC 支持任意长度密钥");
    mac.update(b"aerochat-auth-v1:");
    mac.update(nonce.as_bytes());
    mac.update(b":");
    mac.update(client_id.as_bytes());
    mac.update(b":");
    mac.update(&timestamp.to_be_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// 校验握手认证摘要并验证时间窗口（默认允许 ±300 秒时钟偏差）
pub fn verify_auth_mac(
    token: &str,
    nonce: &str,
    client_id: &str,
    timestamp: i64,
    now_secs: i64,
    provided_hex: &str,
) -> bool {
    if (now_secs - timestamp).abs() > 300 {
        return false;
    }
    let expected = compute_auth_mac(token, nonce, client_id, timestamp);
    // 常量时间比较，避免时序侧信道
    if expected.len() != provided_hex.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.as_bytes().iter().zip(provided_hex.as_bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// 生成密码学安全随机十六进制 Nonce
pub fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// 端到端加密派生密钥材料
#[derive(Clone)]
pub struct E2eeKeyMaterial {
    /// 32 字节对称主密钥
    key: [u8; 32],
}

impl E2eeKeyMaterial {
    /// 使用 HKDF-SHA256 从共享口令与上下文盐派生 256-bit 静态认证主密钥
    pub fn derive(shared_secret: &str, context_salt: &str) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(context_salt.as_bytes()), shared_secret.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(b"aerochat-e2ee-xchacha20poly1305-v1", &mut key)
            .expect("HKDF 32 字节派生恒成功");
        Self { key }
    }

    pub fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&self.key).into())
    }

    /// 结合一次性抗量子 ML-KEM-768 共享密钥与静态主密钥、双向随机盐，派生具备「抗量子前向保密」的会话加密器
    fn derive_pqc_session_cipher(
        &self,
        mlkem_shared: &[u8],
        init_salt: &[u8; 15],
        resp_salt: &[u8; 15],
    ) -> XChaCha20Poly1305 {
        let mut ikm = Vec::with_capacity(self.key.len() + mlkem_shared.len());
        ikm.extend_from_slice(&self.key);
        ikm.extend_from_slice(mlkem_shared);

        let mut salt = [0u8; 30];
        salt[..15].copy_from_slice(init_salt);
        salt[15..30].copy_from_slice(resp_salt);

        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut session_key = [0u8; 32];
        hk.expand(b"aerochat-pqc-mlkem768-xchacha20poly1305-v2", &mut session_key)
            .expect("HKDF 抗量子会话密钥派生恒成功");
        XChaCha20Poly1305::new((&session_key).into())
    }
}

/// 构造唯一 24 字节 XNonce：15 字节随机盐 + 1 字节方向标记 + 8 字节单调递增序号
fn make_chunk_nonce(salt: &[u8; 15], direction: u8, counter: u64) -> XNonce {
    let mut raw = [0u8; 24];
    raw[..15].copy_from_slice(salt);
    raw[15] = direction;
    raw[16..24].copy_from_slice(&counter.to_be_bytes());
    *XNonce::from_slice(&raw)
}

/// 双向透明加密流：底层为任意异步流，上层暴露标准明文 `AsyncRead + AsyncWrite`。
/// 在建立时交换 15 字节会话随机盐并做方向绑定，彻底杜绝 Nonce 复用与反射攻击。
pub struct E2eeStream<S> {
    inner: S,
    cipher: XChaCha20Poly1305,
    tx_salt: [u8; 15],
    rx_salt: [u8; 15],
    tx_dir: u8,
    rx_dir: u8,
    tx_counter: u64,
    rx_counter: u64,
    // 读取状态机缓冲
    read_plain_buf: Vec<u8>,
    read_plain_pos: usize,
    read_frame_len_buf: [u8; 4],
    read_frame_len_pos: usize,
    read_cipher_buf: Vec<u8>,
    read_cipher_pos: usize,
    read_eof: bool,
    // 写入状态机缓冲（已封装的完整密文帧）
    write_wire_buf: Vec<u8>,
    write_wire_pos: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> E2eeStream<S> {
    /// 执行 NIST FIPS 203 抗量子 ML-KEM-768 临时密钥封装握手 + 双向会话盐交换。
    /// 即使未来量子计算机破解所有椭圆曲线，或静态共享口令在多年后泄露，历史流量仍具物理级抗量子前向保密！
    pub async fn handshake(mut inner: S, material: &E2eeKeyMaterial, is_initiator: bool) -> Result<Self> {
        let mut tx_salt = [0u8; 15];
        rand::rngs::OsRng.fill_bytes(&mut tx_salt);

        let mut rx_salt = [0u8; 15];
        let (cipher, init_salt, resp_salt) = if is_initiator {
            // 发起端生成一次性 ML-KEM-768 密钥对（公钥 1184 字节）
            let (dk, ek) = MlKem768::generate(&mut rand::rngs::OsRng);
            let ek_bytes = ek.as_bytes();
            inner.write_all(&tx_salt).await.context("发送抗量子会话盐失败")?;
            inner
                .write_all(ek_bytes.as_slice())
                .await
                .context("发送 ML-KEM-768 抗量子公钥失败")?;
            inner.flush().await.context("刷新抗量子握手失败")?;

            // 接收响应端会话盐与 ML-KEM-768 封装密文（1088 字节）
            inner.read_exact(&mut rx_salt).await.context("接收对端会话盐失败")?;
            let mut ct_bytes = Ciphertext::<MlKem768>::default();
            inner
                .read_exact(ct_bytes.as_mut_slice())
                .await
                .context("接收 ML-KEM-768 封装密文失败")?;

            let shared = dk
                .decapsulate(&ct_bytes)
                .map_err(|_| anyhow!("ML-KEM-768 解封装失败"))?;
            let c = material.derive_pqc_session_cipher(shared.as_slice(), &tx_salt, &rx_salt);
            (c, tx_salt, rx_salt)
        } else {
            // 响应端读取发起端盐与 ML-KEM-768 公钥（1184 字节）
            inner.read_exact(&mut rx_salt).await.context("接收发起端会话盐失败")?;
            let mut ek_raw = Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::default();
            inner
                .read_exact(ek_raw.as_mut_slice())
                .await
                .context("接收 ML-KEM-768 抗量子公钥失败")?;
            let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_raw);

            // 使用抗量子格密码封装出 32 字节临时共享密钥 + 1088 字节密文
            let (ct, shared) = ek
                .encapsulate(&mut rand::rngs::OsRng)
                .map_err(|_| anyhow!("ML-KEM-768 封装失败"))?;
            inner.write_all(&tx_salt).await.context("发送响应端会话盐失败")?;
            inner
                .write_all(ct.as_slice())
                .await
                .context("发送 ML-KEM-768 封装密文失败")?;
            inner.flush().await.context("刷新抗量子响应失败")?;

            let c = material.derive_pqc_session_cipher(shared.as_slice(), &rx_salt, &tx_salt);
            (c, rx_salt, tx_salt)
        };
        let _ = (init_salt, resp_salt);

        let (tx_dir, rx_dir) = if is_initiator { (0x01, 0x02) } else { (0x02, 0x01) };
        Ok(Self {
            inner,
            cipher,
            tx_salt,
            rx_salt,
            tx_dir,
            rx_dir,
            tx_counter: 0,
            rx_counter: 0,
            read_plain_buf: Vec::new(),
            read_plain_pos: 0,
            read_frame_len_buf: [0u8; 4],
            read_frame_len_pos: 0,
            read_cipher_buf: Vec::new(),
            read_cipher_pos: 0,
            read_eof: false,
            write_wire_buf: Vec::new(),
            write_wire_pos: 0,
        })
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for E2eeStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();

        // 若当前仍有未消费的已解密明文，直接返回
        if this.read_plain_pos < this.read_plain_buf.len() {
            let avail = &this.read_plain_buf[this.read_plain_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.read_plain_pos += n;
            if this.read_plain_pos == this.read_plain_buf.len() {
                this.read_plain_buf.clear();
                this.read_plain_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if this.read_eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            // 第一步：读取 4 字节密文长度头
            if this.read_cipher_buf.is_empty() {
                while this.read_frame_len_pos < 4 {
                    let mut tmp = ReadBuf::new(&mut this.read_frame_len_buf[this.read_frame_len_pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                if this.read_frame_len_pos == 0 {
                                    this.read_eof = true;
                                    return Poll::Ready(Ok(()));
                                } else {
                                    return Poll::Ready(Err(std::io::Error::new(
                                        std::io::ErrorKind::UnexpectedEof,
                                        "E2EE 帧头被截断",
                                    )));
                                }
                            }
                            this.read_frame_len_pos += n;
                        }
                    }
                }
                let frame_len = u32::from_be_bytes(this.read_frame_len_buf) as usize;
                this.read_frame_len_pos = 0;
                if frame_len == 0 || frame_len > E2EE_MAX_CIPHER_LEN {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("非法 E2EE 密文块长度: {}", frame_len),
                    )));
                }
                this.read_cipher_buf.resize(frame_len, 0);
                this.read_cipher_pos = 0;
            }

            // 第二步：读取完整密文块并解密验证认证标签
            while this.read_cipher_pos < this.read_cipher_buf.len() {
                let mut tmp = ReadBuf::new(&mut this.read_cipher_buf[this.read_cipher_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = tmp.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "E2EE 密文块被截断",
                            )));
                        }
                        this.read_cipher_pos += n;
                    }
                }
            }

            let nonce = make_chunk_nonce(&this.rx_salt, this.rx_dir, this.rx_counter);
            this.rx_counter = this.rx_counter.wrapping_add(1);
            let decrypted = this.cipher.decrypt(&nonce, this.read_cipher_buf.as_ref());
            this.read_cipher_buf.clear();
            this.read_cipher_pos = 0;

            match decrypted {
                Ok(plain) => {
                    if plain.is_empty() {
                        continue;
                    }
                    let n = plain.len().min(buf.remaining());
                    buf.put_slice(&plain[..n]);
                    if n < plain.len() {
                        this.read_plain_buf = plain;
                        this.read_plain_pos = n;
                    }
                    return Poll::Ready(Ok(()));
                }
                Err(_) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "E2EE 解密或完整性校验失败（密钥不匹配或数据遭篡改）",
                    )));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for E2eeStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();

        // 若上一次仍有未写完的密文帧，优先刷完底层
        while this.write_wire_pos < this.write_wire_buf.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.write_wire_buf[this.write_wire_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "写入 E2EE 密文返回 0 字节",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_wire_pos += n,
            }
        }
        this.write_wire_buf.clear();
        this.write_wire_pos = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(E2EE_CHUNK_MAX);
        let nonce = make_chunk_nonce(&this.tx_salt, this.tx_dir, this.tx_counter);
        this.tx_counter = this.tx_counter.wrapping_add(1);
        let ciphertext = this
            .cipher
            .encrypt(&nonce, &buf[..take])
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "E2EE 加密失败"))?;

        this.write_wire_buf.reserve(4 + ciphertext.len());
        this.write_wire_buf
            .extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        this.write_wire_buf.extend_from_slice(&ciphertext);

        // 尽可能立刻写出，剩余部分在后续 poll_write/poll_flush 中继续写出
        while this.write_wire_pos < this.write_wire_buf.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.write_wire_buf[this.write_wire_pos..])
            {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "写入 E2EE 密文返回 0 字节",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_wire_pos += n,
            }
        }
        if this.write_wire_pos == this.write_wire_buf.len() {
            this.write_wire_buf.clear();
            this.write_wire_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        while this.write_wire_pos < this.write_wire_buf.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.write_wire_buf[this.write_wire_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "刷新 E2EE 缓冲返回 0",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_wire_pos += n,
            }
        }
        this.write_wire_buf.clear();
        this.write_wire_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

/// 辅助单次字节块加密（供 UDP P2P 加密数据包等场景使用）
pub fn seal_bytes(material: &E2eeKeyMaterial, plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce_raw = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce_raw);
    let cipher = material.cipher();
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce_raw), plaintext)
        .map_err(|_| anyhow!("加密失败"))?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce_raw);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// 辅助单次字节块解密
pub fn open_bytes(material: &E2eeKeyMaterial, sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < 24 + 16 {
        bail!("密文长度不足");
    }
    let (nonce_raw, ct) = sealed.split_at(24);
    let cipher = material.cipher();
    cipher
        .decrypt(XNonce::from_slice(nonce_raw), ct)
        .map_err(|_| anyhow!("解密认证失败"))
}

/// 计算加密聊天室的匿名房间指纹（SHA-256），服务端不掌握明文房间名
pub fn room_hash(room_code: &str) -> String {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(b"aerochat-room-v1:");
    hasher.update(room_code.trim().as_bytes());
    hex::encode(hasher.finalize())
}

/// 端到端加密任意 ChatPayload（文字或高清图片整体封装在 XChaCha20-Poly1305 密文内，服务端完全不可区分）
pub fn seal_payload(
    room_code: &str,
    secret: &str,
    payload: &crate::types::ChatPayload,
) -> Result<String> {
    use base64::Engine;
    let json = serde_json::to_vec(payload).context("序列化聊天载荷失败")?;
    let key = E2eeKeyMaterial::derive(secret.trim(), &format!("room:{}", room_code.trim()));
    let sealed = seal_bytes(&key, &json)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sealed))
}

/// 端到端解密 ChatPayload（密钥或房间暗号不匹配时自动认证拒绝）
pub fn open_payload(
    room_code: &str,
    secret: &str,
    ciphertext_b64: &str,
) -> Result<crate::types::ChatPayload> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(ciphertext_b64.trim())
        .context("聊天密文 Base64 解码失败")?;
    let key = E2eeKeyMaterial::derive(secret.trim(), &format!("room:{}", room_code.trim()));
    let plain = open_bytes(&key, &raw)?;
    serde_json::from_slice(&plain).context("反序列化聊天载荷失败")
}

/// 兼容旧接口：端到端加密一条纯文本消息
pub fn chat_room_hash(room: &str) -> String {
    room_hash(room)
}

pub fn seal_chat_text(room: &str, secret: &str, plaintext: &str) -> Result<String> {
    seal_payload(
        room,
        secret,
        &crate::types::ChatPayload::Text {
            text: plaintext.to_string(),
        },
    )
}

pub fn open_chat_text(room: &str, secret: &str, ciphertext_b64: &str) -> Result<String> {
    match open_payload(room, secret, ciphertext_b64)? {
        crate::types::ChatPayload::Text { text } => Ok(text),
        crate::types::ChatPayload::Image { caption, .. } => Ok(caption),
        // 语音消息没有文字配文；旧接口仅用于兼容提取文本
        crate::types::ChatPayload::Audio { .. } => Ok(String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_mac_and_replay_window() {
        let now = 1_750_000_000i64;
        let mac = compute_auth_mac("super-secret", "nonce123", "client-a", now);
        assert!(verify_auth_mac("super-secret", "nonce123", "client-a", now, now + 10, &mac));
        assert!(!verify_auth_mac("wrong-secret", "nonce123", "client-a", now, now + 10, &mac));
        assert!(!verify_auth_mac("super-secret", "nonce123", "client-a", now, now + 600, &mac));
    }

    #[tokio::test]
    async fn e2ee_stream_roundtrip_large_payload() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let key = E2eeKeyMaterial::derive("my-e2ee-passphrase", "tunnel-01");

        let key_a = key.clone();
        let h_a = tokio::spawn(async move {
            let mut sa = E2eeStream::handshake(a, &key_a, true).await.unwrap();
            let payload: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
            sa.write_all(&payload).await.unwrap();
            sa.flush().await.unwrap();
            let mut reply = vec![0u8; 5];
            sa.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"PONG!");
            payload
        });

        let h_b = tokio::spawn(async move {
            let mut sb = E2eeStream::handshake(b, &key, false).await.unwrap();
            let mut received = vec![0u8; 100_000];
            sb.read_exact(&mut received).await.unwrap();
            sb.write_all(b"PONG!").await.unwrap();
            sb.flush().await.unwrap();
            received
        });

        let sent = h_a.await.unwrap();
        let recv = h_b.await.unwrap();
        assert_eq!(sent, recv);
    }

    #[tokio::test]
    async fn e2ee_rejects_wrong_key() {
        let (a, b) = tokio::io::duplex(4096);
        let key1 = E2eeKeyMaterial::derive("key-one", "t1");
        let key2 = E2eeKeyMaterial::derive("key-two", "t1");

        let h_a = tokio::spawn(async move {
            let mut sa = E2eeStream::handshake(a, &key1, true).await.unwrap();
            sa.write_all(b"top secret message").await.unwrap();
            sa.flush().await.unwrap();
        });

        let mut sb = E2eeStream::handshake(b, &key2, false).await.unwrap();
        let mut buf = [0u8; 32];
        let err = sb.read(&mut buf).await;
        assert!(err.is_err());
        let _ = h_a.await;
    }

    #[test]
    fn chat_e2ee_seal_open_and_wrong_secret_rejected() {
        let ct = seal_chat_text("room-1", "pass-abc", "你好 aerochat 抗量子聊天！").unwrap();
        assert!(!ct.contains("aerochat"));
        let plain = open_chat_text("room-1", "pass-abc", &ct).unwrap();
        assert_eq!(plain, "你好 aerochat 抗量子聊天！");
        assert!(open_chat_text("room-1", "wrong-pass", &ct).is_err());
        assert!(open_chat_text("other-room", "pass-abc", &ct).is_err());
    }

    /// 语音消息载荷往返加解密：文件名、MIME、音频字节与时长均应完整保留
    #[test]
    fn chat_e2ee_audio_payload_roundtrip_and_wrong_secret_rejected() {
        let audio_b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_string();
        let payload = crate::types::ChatPayload::Audio {
            file_name: "语音消息_测试.webm".to_string(),
            mime_type: "audio/webm".to_string(),
            audio_b64: audio_b64.clone(),
            size_bytes: 32,
            duration_ms: 4321,
        };
        let ct = seal_payload("语音房间-A", "voice-secret-2026", &payload).unwrap();
        let opened = open_payload("语音房间-A", "voice-secret-2026", &ct).unwrap();
        match opened {
            crate::types::ChatPayload::Audio {
                file_name,
                mime_type,
                audio_b64: opened_b64,
                size_bytes,
                duration_ms,
            } => {
                assert_eq!(file_name, "语音消息_测试.webm");
                assert_eq!(mime_type, "audio/webm");
                assert_eq!(opened_b64, audio_b64);
                assert_eq!(size_bytes, 32);
                assert_eq!(duration_ms, 4321);
            }
            _ => panic!("解密后的载荷类型应为 Audio"),
        }
        assert!(open_payload("语音房间-A", "wrong-secret", &ct).is_err());
        assert!(open_payload("语音房间-B", "voice-secret-2026", &ct).is_err());
    }
}
