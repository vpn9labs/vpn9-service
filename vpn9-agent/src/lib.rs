pub use agent::VPN9Agent;
pub use agent_id::AgentId;
pub use config::AgentConfig;
pub use runtime_security::RuntimeSecurity;
pub use secure_system_info::{NetInterface, OsInfo, collect_os_info, secure_zero_memory};
pub use version::{VersionInfo, get_version, get_version_info};
pub use wireguard_config::{InterfaceSpec, WireGuardConfig};
pub use wireguard_error::WireGuardError;
pub use wireguard_manager::WireGuardManager;
pub use wireguard_peer::PeerSpec;

pub mod agent;
pub mod agent_id;
pub mod config;
pub mod firewall;
pub mod routing;
pub mod runtime_security;
pub mod secure_system_info;
pub mod version;
mod wireguard_config;
mod wireguard_error;
mod wireguard_forwarding;
pub mod wireguard_manager;
mod wireguard_peer;

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Registration error: {0}")]
    Registration(&'static str),

    #[error("Failed to read CA certificate file {path}: {source}")]
    CaCertificateRead {
        path: String,
        source: std::io::Error,
    },

    #[error("Failed to install default crypto provider")]
    CryptoProvider,

    #[error("Connection error: {0}")]
    Connection(#[from] tonic::transport::Error),

    #[error("Invalid control-plane URL: {0}")]
    InvalidControlPlaneUrl(#[from] http::uri::InvalidUri),

    #[error("gRPC error: {0}")]
    Grpc(#[from] tonic::Status),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("System info error: {0}")]
    SystemInfo(String),

    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),

    #[error("WireGuard error: {0}")]
    WireGuard(#[from] WireGuardError),
}
