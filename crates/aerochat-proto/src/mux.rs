//! 统一双栈多路复用传输抽象：支持原生 QUIC (UDP) 与加密 TCP-Mux (XChaCha20-Poly1305) 自动无缝回退

use crate::crypto::{E2eeKeyMaterial, E2eeStream};
use anyhow::{anyhow, bail, Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};

const FRAME_OPEN: u8 = 0x01;
const FRAME_DATA: u8 = 0x02;
const FRAME_FIN: u8 = 0x03;
const FRAME_RST: u8 = 0x04;
const FRAME_GOAWAY: u8 = 0x05;

/// 单次多路复用 DATA 帧最大负载（16 KiB，公平交织防止大流饿死控制流）
const MUX_CHUNK_MAX: usize = 16 * 1024;
/// 单流接收通道缓冲帧数
const STREAM_CHAN_CAP: usize = 128;

/// 统一连接句柄：对上层屏蔽底层是 QUIC (UDP) 还是加密 TCP-Mux
#[derive(Clone)]
pub enum AeroConn {
    Quic(quinn::Connection),
    TcpMux(Arc<TcpMuxSession>),
}

impl AeroConn {
    pub fn transport_label(&self) -> &'static str {
        match self {
            AeroConn::Quic(_) => "QUIC (UDP)",
            AeroConn::TcpMux(_) => "TCP-Mux (E2EE)",
        }
    }

    pub fn remote_address(&self) -> SocketAddr {
        match self {
            AeroConn::Quic(c) => c.remote_address(),
            AeroConn::TcpMux(s) => s.peer_addr,
        }
    }

    /// 主动打开一条新的双向逻辑子流
    pub async fn open_bi(&self) -> Result<AeroStream> {
        match self {
            AeroConn::Quic(c) => {
                let (send, recv) = c.open_bi().await.context("打开 QUIC 子流失败")?;
                Ok(AeroStream::Quic { send, recv })
            }
            AeroConn::TcpMux(s) => Ok(AeroStream::Mux(s.open_stream().await?)),
        }
    }

    /// 接受对端发起的新双向逻辑子流
    pub async fn accept_bi(&self) -> Result<AeroStream> {
        match self {
            AeroConn::Quic(c) => {
                let (send, recv) = c.accept_bi().await.context("接受 QUIC 子流失败")?;
                Ok(AeroStream::Quic { send, recv })
            }
            AeroConn::TcpMux(s) => Ok(AeroStream::Mux(s.accept_stream().await?)),
        }
    }

    /// 优雅关闭整条主控传输连接
    pub fn close(&self, reason: &[u8]) {
        match self {
            AeroConn::Quic(c) => c.close(0u32.into(), reason),
            AeroConn::TcpMux(s) => s.close(),
        }
    }
}

/// 统一双向异步子流（可直接用于 read_frame/write_frame、E2eeStream、HTTP 透视、SOCKS5、copy_bidirectional）
pub enum AeroStream {
    Quic {
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    Mux(MuxStream),
}

impl AeroStream {
    /// 将统一子流拆分为独立读写端（供控制流全双工读写协程与高速双向拷贝使用）
    pub fn into_split(self) -> (AeroReadHalf, AeroWriteHalf) {
        match self {
            AeroStream::Quic { send, recv } => (AeroReadHalf::Quic(recv), AeroWriteHalf::Quic(send)),
            AeroStream::Mux(m) => {
                let (r, w) = m.into_split();
                (AeroReadHalf::Mux(r), AeroWriteHalf::Mux(w))
            }
        }
    }
}

impl AsyncRead for AeroStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            AeroStream::Quic { recv, .. } => Pin::new(recv).poll_read(cx, buf),
            AeroStream::Mux(m) => Pin::new(m).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for AeroStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.as_mut().get_mut() {
            AeroStream::Quic { send, .. } => Pin::new(send)
                .poll_write(cx, buf)
                .map_err(std::io::Error::other),
            AeroStream::Mux(m) => Pin::new(m).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            AeroStream::Quic { send, .. } => Pin::new(send)
                .poll_flush(cx)
                .map_err(std::io::Error::other),
            AeroStream::Mux(m) => Pin::new(m).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            AeroStream::Quic { send, .. } => Pin::new(send)
                .poll_shutdown(cx)
                .map_err(std::io::Error::other),
            AeroStream::Mux(m) => Pin::new(m).poll_shutdown(cx),
        }
    }
}

/// 拆分后的读半部
pub enum AeroReadHalf {
    Quic(quinn::RecvStream),
    Mux(MuxReadHalf),
}

impl AsyncRead for AeroReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            AeroReadHalf::Quic(r) => Pin::new(r).poll_read(cx, buf),
            AeroReadHalf::Mux(r) => Pin::new(r).poll_read(cx, buf),
        }
    }
}

/// 拆分后的写半部
pub enum AeroWriteHalf {
    Quic(quinn::SendStream),
    Mux(MuxWriteHalf),
}

impl AeroWriteHalf {
    /// 立即重置/中止子流（用于 Kick 强制踢断）
    pub fn reset_stream(&mut self) {
        match self {
            AeroWriteHalf::Quic(s) => {
                let _ = s.reset(0u32.into());
            }
            AeroWriteHalf::Mux(w) => w.reset(),
        }
    }
}

impl AsyncWrite for AeroWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.as_mut().get_mut() {
            AeroWriteHalf::Quic(s) => Pin::new(s)
                .poll_write(cx, buf)
                .map_err(std::io::Error::other),
            AeroWriteHalf::Mux(w) => Pin::new(w).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            AeroWriteHalf::Quic(s) => Pin::new(s)
                .poll_flush(cx)
                .map_err(std::io::Error::other),
            AeroWriteHalf::Mux(w) => Pin::new(w).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            AeroWriteHalf::Quic(s) => Pin::new(s)
                .poll_shutdown(cx)
                .map_err(std::io::Error::other),
            AeroWriteHalf::Mux(w) => Pin::new(w).poll_shutdown(cx),
        }
    }
}

// ======================= 轻量加密 TCP 多路复用引擎 =======================

struct OutboundFrame {
    kind: u8,
    stream_id: u32,
    payload: Bytes,
}

/// 基于 XChaCha20-Poly1305 加密流的轻量多路复用会话
pub struct TcpMuxSession {
    peer_addr: SocketAddr,
    next_id: AtomicU32,
    closed: AtomicBool,
    tx_frames: mpsc::Sender<OutboundFrame>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Option<Bytes>>>>>,
    accept_rx: Mutex<mpsc::Receiver<MuxStream>>,
}

impl TcpMuxSession {
    /// 在已有 TcpStream 上完成 XChaCha20-Poly1305 握手并启动全双工多路复用调度器
    pub async fn establish(
        tcp: TcpStream,
        token: &str,
        is_client: bool,
    ) -> Result<Arc<Self>> {
        let _ = tcp.set_nodelay(true);
        let peer_addr = tcp.peer_addr()?;
        let key = E2eeKeyMaterial::derive(token, "aerochat-tcpmux-transport-v1");
        let enc = E2eeStream::handshake(tcp, &key, is_client)
            .await
            .context("TCP-Mux 加密传输握手失败（请核对 Token）")?;

        let (mut enc_r, mut enc_w) = tokio::io::split(enc);
        let (tx_frames, mut rx_frames) = mpsc::channel::<OutboundFrame>(512);
        let (accept_tx, accept_rx) = mpsc::channel::<MuxStream>(128);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Option<Bytes>>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let sess = Arc::new(Self {
            peer_addr,
            // 客户端使用奇数流 ID（1, 3, 5...），服务端使用偶数流 ID（2, 4, 6...），永不冲突
            next_id: AtomicU32::new(if is_client { 1 } else { 2 }),
            closed: AtomicBool::new(false),
            tx_frames: tx_frames.clone(),
            streams: streams.clone(),
            accept_rx: Mutex::new(accept_rx),
        });

        // 写协程：顺序将各逻辑子流的帧序列化写出到加密 TCP 流
        let sess_w = Arc::downgrade(&sess);
        tokio::spawn(async move {
            let mut hdr = [0u8; 9];
            while let Some(frame) = rx_frames.recv().await {
                hdr[0] = frame.kind;
                hdr[1..5].copy_from_slice(&frame.stream_id.to_be_bytes());
                hdr[5..9].copy_from_slice(&(frame.payload.len() as u32).to_be_bytes());
                if enc_w.write_all(&hdr).await.is_err() {
                    break;
                }
                if !frame.payload.is_empty() && enc_w.write_all(&frame.payload).await.is_err() {
                    break;
                }
                if enc_w.flush().await.is_err() {
                    break;
                }
                if frame.kind == FRAME_GOAWAY {
                    break;
                }
            }
            if let Some(s) = sess_w.upgrade() {
                s.mark_closed().await;
            }
        });

        // 读协程：持续解帧并按 stream_id 路由至对应逻辑子流
        let sess_r = Arc::downgrade(&sess);
        tokio::spawn(async move {
            let mut hdr = [0u8; 9];
            loop {
                if enc_r.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let kind = hdr[0];
                let stream_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
                if len > MUX_CHUNK_MAX * 4 {
                    break;
                }
                let mut data = vec![0u8; len];
                if len > 0 && enc_r.read_exact(&mut data).await.is_err() {
                    break;
                }

                match kind {
                    FRAME_OPEN => {
                        let (stx, srx) = mpsc::channel::<Option<Bytes>>(STREAM_CHAN_CAP);
                        streams.lock().await.insert(stream_id, stx);
                        let ms = MuxStream::new(stream_id, srx, tx_frames.clone(), streams.clone());
                        if accept_tx.send(ms).await.is_err() {
                            break;
                        }
                    }
                    FRAME_DATA => {
                        let sender = streams.lock().await.get(&stream_id).cloned();
                        if let Some(stx) = sender {
                            let _ = stx.send(Some(Bytes::from(data))).await;
                        }
                    }
                    FRAME_FIN | FRAME_RST => {
                        if let Some(stx) = streams.lock().await.remove(&stream_id) {
                            let _ = stx.send(None).await;
                        }
                    }
                    FRAME_GOAWAY => break,
                    _ => break,
                }
            }
            if let Some(s) = sess_r.upgrade() {
                s.mark_closed().await;
            }
        });

        Ok(sess)
    }

    async fn mark_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let mut map = self.streams.lock().await;
        map.clear();
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.tx_frames.try_send(OutboundFrame {
            kind: FRAME_GOAWAY,
            stream_id: 0,
            payload: Bytes::new(),
        });
    }

    pub async fn open_stream(&self) -> Result<MuxStream> {
        if self.closed.load(Ordering::Relaxed) {
            bail!("TCP-Mux 会话已关闭");
        }
        let stream_id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let (stx, srx) = mpsc::channel::<Option<Bytes>>(STREAM_CHAN_CAP);
        self.streams.lock().await.insert(stream_id, stx);
        self.tx_frames
            .send(OutboundFrame {
                kind: FRAME_OPEN,
                stream_id,
                payload: Bytes::new(),
            })
            .await
            .map_err(|_| anyhow!("TCP-Mux 发送队列已关闭"))?;
        Ok(MuxStream::new(
            stream_id,
            srx,
            self.tx_frames.clone(),
            self.streams.clone(),
        ))
    }

    pub async fn accept_stream(&self) -> Result<MuxStream> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("TCP-Mux 会话已关闭"))
    }
}

/// 单条多路复用逻辑子流
pub struct MuxStream {
    read: MuxReadHalf,
    write: MuxWriteHalf,
}

impl MuxStream {
    fn new(
        stream_id: u32,
        rx: mpsc::Receiver<Option<Bytes>>,
        tx_frames: mpsc::Sender<OutboundFrame>,
        streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Option<Bytes>>>>>,
    ) -> Self {
        Self {
            read: MuxReadHalf {
                stream_id,
                rx,
                buf: BytesMut::new(),
                eof: false,
                streams,
            },
            write: MuxWriteHalf {
                stream_id,
                tx_frames,
                closed: false,
            },
        }
    }

    pub fn into_split(self) -> (MuxReadHalf, MuxWriteHalf) {
        (self.read, self.write)
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

pub struct MuxReadHalf {
    stream_id: u32,
    rx: mpsc::Receiver<Option<Bytes>>,
    buf: BytesMut,
    eof: bool,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Option<Bytes>>>>>,
}

impl Drop for MuxReadHalf {
    fn drop(&mut self) {
        let id = self.stream_id;
        let map = self.streams.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                map.lock().await.remove(&id);
            });
        }
    }
}

impl AsyncRead for MuxReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.buf.is_empty() {
            let n = this.buf.len().min(buf.remaining());
            buf.put_slice(&this.buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) | Poll::Ready(Some(None)) => {
                this.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Some(chunk))) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.buf.put_slice(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

pub struct MuxWriteHalf {
    stream_id: u32,
    tx_frames: mpsc::Sender<OutboundFrame>,
    closed: bool,
}

impl MuxWriteHalf {
    pub fn reset(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.tx_frames.try_send(OutboundFrame {
                kind: FRAME_RST,
                stream_id: self.stream_id,
                payload: Bytes::new(),
            });
        }
    }
}

impl Drop for MuxWriteHalf {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.tx_frames.try_send(OutboundFrame {
                kind: FRAME_FIN,
                stream_id: self.stream_id,
                payload: Bytes::new(),
            });
        }
    }
}

impl AsyncWrite for MuxWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "TCP-Mux 子流已关闭",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MUX_CHUNK_MAX);
        match this.tx_frames.try_send(OutboundFrame {
            kind: FRAME_DATA,
            stream_id: this.stream_id,
            payload: Bytes::copy_from_slice(&buf[..take]),
        }) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "TCP-Mux 主连接已断开",
            ))),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.closed {
            this.closed = true;
            let _ = this.tx_frames.try_send(OutboundFrame {
                kind: FRAME_FIN,
                stream_id: this.stream_id,
                payload: Bytes::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_mux_concurrent_streams_work() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let sess = TcpMuxSession::establish(tcp, "mux-secret", false)
                .await
                .unwrap();
            for _ in 0..2 {
                let mut s = sess.accept_stream().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap();
                    s.write_all(&buf[..n]).await.unwrap();
                    s.shutdown().await.unwrap();
                });
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let cli = TcpMuxSession::establish(tcp, "mux-secret", true)
            .await
            .unwrap();

        let mut s1 = cli.open_stream().await.unwrap();
        let mut s2 = cli.open_stream().await.unwrap();

        s1.write_all(b"stream-one-payload").await.unwrap();
        s2.write_all(b"stream-two-payload").await.unwrap();

        let mut r1 = vec![0u8; 18];
        let mut r2 = vec![0u8; 18];
        s1.read_exact(&mut r1).await.unwrap();
        s2.read_exact(&mut r2).await.unwrap();

        assert_eq!(&r1, b"stream-one-payload");
        assert_eq!(&r2, b"stream-two-payload");
        cli.close();
        let _ = srv_task.await;
    }
}

