//! VPN9 Control Plane
//!
//! A modular control plane implementation for the VPN9 system that provides:
//! - Agent registration and management
//! - TLS-secured gRPC communication
//! - Agent session tracking and key exchange metadata
//!
//! ## Architecture
//!
//! The control plane is organized into several modules:
//! - `config`: Configuration management and environment variable handling
//! - `service`: Main gRPC service implementation
//! - `agent_manager`: Agent registration and subscription handling
//! - `key_manager`: Agent session tracking and port assignment
//! - `server`: TLS server setup and startup logic
//!
//! ## Example Usage
//!
//! ```rust,no_run
//! use vpn9_control_plane::{Config, TlsServerBuilder};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Initialize logging and crypto
//!     vpn9_control_plane::server::TlsServer::init_logging();
//!     vpn9_control_plane::server::TlsServer::init_crypto()?;
//!
//!     // Load configuration
//!     let config = Config::from_env()?;
//!
//!     // Create and start server
//!     let server = TlsServerBuilder::new()
//!         .with_config(config)
//!         .build()?;
//!
//!     server.run().await
//! }
//! ```

pub mod agent_manager;
pub mod config;
pub mod device_registry;
pub mod key_manager;
pub mod keystore;
mod relay_allocator;
pub mod server;
pub mod service;

// Re-export commonly used types for convenience
pub use agent_manager::{AgentManager, AgentStats};
pub use config::Config;
pub use key_manager::{AgentConnection, AgentKeys, KeyManager};
pub use server::{TlsServer, TlsServerBuilder};
pub use service::{ControlPlaneDeps, VPN9ControlPlane};

/// Current version of the VPN9 Control Plane
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default configuration values
pub mod defaults {
    /// Default bind address for the control plane server
    pub const BIND_ADDRESS: &str = "0.0.0.0:50051";
    /// Default version string
    pub const VERSION: &str = "1.0.0";
    /// Default TLS certificate path
    pub const TLS_CERT_PATH: &str = "./certs/server.crt";
    /// Default TLS key path
    pub const TLS_KEY_PATH: &str = "./certs/server.key";
    /// Default TLS domain
    pub const TLS_DOMAIN: &str = "vpn9-control-plane";
}

/// Error types used throughout the control plane
pub mod error {
    use std::fmt;

    /// Configuration-related errors
    #[derive(Debug)]
    pub enum ConfigError {
        /// Missing required environment variable
        MissingEnvVar(String),
        /// Invalid configuration value
        InvalidValue(String),
        /// File not found
        FileNotFound(String),
        /// Permission denied
        PermissionDenied(String),
    }

    impl fmt::Display for ConfigError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                ConfigError::MissingEnvVar(var) => {
                    write!(f, "Missing environment variable: {var}")
                }
                ConfigError::InvalidValue(msg) => write!(f, "Invalid configuration value: {msg}"),
                ConfigError::FileNotFound(path) => write!(f, "File not found: {path}"),
                ConfigError::PermissionDenied(msg) => write!(f, "Permission denied: {msg}"),
            }
        }
    }

    impl std::error::Error for ConfigError {}
}
