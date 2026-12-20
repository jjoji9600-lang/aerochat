//! AeroChat 共享协议、抗量子混合加密（ML-KEM-768 + XChaCha20-Poly1305）与双栈多路复用传输层

pub mod crypto;
pub mod frame;
pub mod mux;
pub mod tls;
pub mod types;

pub use crypto::{
    compute_auth_mac, open_payload, random_hex, room_hash, seal_payload, verify_auth_mac,
    E2eeKeyMaterial, E2eeStream,
};
pub use frame::{read_frame, write_frame};
pub use mux::{AeroConn, AeroReadHalf, AeroStream, AeroWriteHalf, TcpMuxSession};
pub use tls::{build_client_config, build_server_config, cert_fingerprint_sha256, generate_self_signed_cert};
pub use types::*;
