//! AeroChat 独立零知识密文中继服务端入口（单文件直接部署至 Linux / Windows VPS）

use aerochat_server::{start_server, ServerConfig};
use anyhow::{Context, Result};
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "aerochat-server",
    version,
    about = "AeroChat 抗量子端到端加密聊天零知识中继服务端 (QUIC UDP + 加密 TCP-Mux)"
)]
struct Cli {
    /// 可选 TOML 配置文件路径
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// 监听地址（同时监听 UDP QUIC 与同端口加密 TCP-Mux）
    #[arg(short, long, default_value = "0.0.0.0:7553")]
    bind: SocketAddr,

    /// Web 网页版与 WebSocket 监听地址（供浏览器免安装打开聊天室）
    #[arg(long, default_value = "0.0.0.0:7554")]
    web_bind: SocketAddr,

    /// 共享接入认证令牌（支持通过环境变量 AEROCHAT_TOKEN 传入）
    #[arg(short, long)]
    token: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cfg = if let Some(path) = cli.config {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("读取服务端配置文件失败: {}", path.display()))?;
        toml::from_str::<ServerConfig>(&raw).context("解析服务端 TOML 配置失败")?
    } else {
        let token = cli
            .token
            .or_else(|| std::env::var("AEROCHAT_TOKEN").ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "aerochat-change-me".to_string());
        ServerConfig {
            bind_addr: cli.bind,
            web_bind_addr: Some(cli.web_bind),
            token,
        }
    };

    let handle = start_server(cfg).await?;
    println!("============================================================");
    println!("  AeroChat Server 已启动 (QUIC UDP + ML-KEM-768 TCP-Mux + Web)");
    println!("  QUIC (UDP)  : {}", handle.quic_addr);
    println!("  TCP-Mux     : {}", handle.tcp_mux_addr);
    println!("  Web 聊天页  : http://{}", handle.web_addr);
    println!("  TLS 指纹    : {}", handle.cert_fingerprint);
    println!("============================================================");
    println!("提示: 服务端仅做零知识密文盲广播与有界内存补发，按 Ctrl+C 优雅退出。");

    tokio::signal::ctrl_c().await?;
    println!("\n收到退出信号，正在优雅关闭所有客户端会话...");
    handle.shutdown();
    Ok(())
}
