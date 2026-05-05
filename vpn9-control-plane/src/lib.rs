//! VPN9 Control Plane
//!
//! A modular control plane implementation for the VPN9 system that provides:
//! - Agent registration and management
//! - TLS-secured gRPC communication
//! - Agent session tracking and key exchange metadata
//!
//! The public API intentionally stays small: configuration, TLS server setup, and
//! the control-plane service type. Agent registration, session tracking, relay
//! allocation, registry polling, and key storage are internal implementation
//! details.
//!
//! ## Example Usage
//!
//! ```rust,no_run
//! use vpn9_control_plane::{Config, TlsServerBuilder, TlsServerError};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), TlsServerError> {
//!     // Initialize logging and crypto
//!     vpn9_control_plane::TlsServer::init_logging();
//!     vpn9_control_plane::TlsServer::init_crypto()?;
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

mod agent_manager;
mod config;
mod device_registry;
mod health_lifecycle;
mod key_manager;
mod keystore;
mod relay_allocator;
mod server;
mod service;
mod subscription_messages;
mod subscription_session;

pub use config::{Config, ConfigError};
pub use server::{TlsServer, TlsServerBuilder, TlsServerError};
pub use service::{ControlPlaneError, VPN9ControlPlane};
