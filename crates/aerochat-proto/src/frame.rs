//! 长度前缀异步帧编解码器（16 MiB 上限，支持加密图片原子帧）

use crate::types::MAX_FRAME_LEN;
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg).context("序列化帧失败")?;
    if payload.len() > MAX_FRAME_LEN {
        bail!("消息帧超出上限 ({} > {})", payload.len(), MAX_FRAME_LEN);
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_be_bytes()).await.context("写入帧头失败")?;
    writer.write_all(&payload).await.context("写入帧体失败")?;
    writer.flush().await.context("刷新帧输出失败")?;
    Ok(())
}

pub async fn read_frame<R, T>(reader: &mut R) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .context("读取帧头失败（连接可能已关闭）")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        bail!("非法帧长度: {}", len);
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await.context("读取帧体失败")?;
    let msg = serde_json::from_slice(&payload).context("反序列化帧失败")?;
    Ok(msg)
}
