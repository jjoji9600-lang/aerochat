//! QUIC TLS 证书自动生成、SHA-256 指纹固定（Pinning）与抗弱网传输参数配置
#![allow(deprecated)]

use anyhow::{Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

/// ALPN 协议标识
pub const AEROCHAT_ALPN: &[u8] = b"aerochat-quic/1";

/// 自动生成服务端自签名 TLS 证书（DER 格式）及 SHA-256 指纹
pub fn generate_self_signed_cert(
    san_names: &[String],
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>, String)> {
    let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string(), "aerochat.local".to_string()];
    for n in san_names {
        if !names.contains(n) {
            names.push(n.clone());
        }
    }
    let certified = rcgen::generate_simple_self_signed(names).context("生成自签名证书失败")?;
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));
    let fp = cert_fingerprint_sha256(&cert_der);
    Ok((cert_der, key_der, fp))
}

/// 计算证书 DER 的 SHA-256 指纹（冒号分隔十六进制，便于人工核对与 Pinning）
pub fn cert_fingerprint_sha256(cert: &CertificateDer<'_>) -> String {
    let digest = Sha256::digest(cert.as_ref());
    hex::encode(digest)
}

/// 构造调优后的 QUIC TransportConfig（抗弱网、低心跳、高并发子流）
pub fn build_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(25)
            .try_into()
            .expect("idle timeout 在合法范围内"),
    ));
    transport.max_concurrent_bidi_streams(1024u32.into());
    transport.max_concurrent_uni_streams(256u32.into());
    Arc::new(transport)
}

/// 构造 QUIC 服务端配置
pub fn build_server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig> {
    ensure_crypto_provider();
    let mut rustls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .context("构造 rustls 服务端配置失败")?;
    rustls_cfg.alpn_protocols = vec![AEROCHAT_ALPN.to_vec()];
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(rustls_cfg).context("转换 QUIC 服务端配置失败")?,
    ));
    server_cfg.transport_config(build_transport_config());
    Ok(server_cfg)
}

/// 构造 QUIC 客户端配置（支持可选 SHA-256 证书指纹强制固定）
pub fn build_client_config(expected_fingerprint: Option<String>) -> Result<quinn::ClientConfig> {
    ensure_crypto_provider();
    let verifier = Arc::new(FingerprintCertVerifier {
        expected_sha256: expected_fingerprint
            .map(|s| s.trim().replace(':', "").to_lowercase())
            .filter(|s| !s.is_empty()),
    });
    let mut rustls_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    rustls_cfg.alpn_protocols = vec![AEROCHAT_ALPN.to_vec()];

    let mut client_cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(rustls_cfg).context("转换 QUIC 客户端配置失败")?,
    ));
    client_cfg.transport_config(build_transport_config());
    Ok(client_cfg)
}

/// 确保进程内安装一次 ring 加密提供者
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// 支持自签名场景下的 SHA-256 证书指纹验证器
#[derive(Debug)]
struct FingerprintCertVerifier {
    expected_sha256: Option<String>,
}

impl ServerCertVerifier for FingerprintCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some(expected) = &self.expected_sha256 {
            let actual = cert_fingerprint_sha256(end_entity);
            if actual != *expected {
                return Err(rustls::Error::General(format!(
                    "服务端证书 SHA-256 指纹不匹配！期望 {}，实际 {}",
                    expected, actual
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

