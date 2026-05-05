use std::fs;
use tonic::transport::{Identity, Server, ServerTlsConfig};
use tracing::{error, info};

use vpn9_core::control_plane::control_plane_server::ControlPlaneServer;

use crate::config::{Config, ConfigError};
use crate::service::{ControlPlaneDeps, ControlPlaneError, VPN9ControlPlane};

#[derive(Debug, thiserror::Error)]
pub enum TlsServerError {
    #[error("Configuration is required")]
    MissingConfig,

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error("Failed to read certificate file {path}: {source}")]
    CertificateRead {
        path: String,
        source: std::io::Error,
    },

    #[error("Failed to read private key file {path}: {source}")]
    PrivateKeyRead {
        path: String,
        source: std::io::Error,
    },

    #[error("Failed to initialize control-plane dependencies: {0}")]
    Dependencies(#[from] ControlPlaneError),

    #[error("TLS server transport error: {0}")]
    Transport(#[from] tonic::transport::Error),

    #[error("Failed to install default crypto provider")]
    CryptoProvider,
}

/// TLS server configuration and startup logic
#[derive(Debug)]
pub struct TlsServer {
    config: Config,
}

impl TlsServer {
    /// Create a new TLS server instance
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    /// Initialize and start the TLS server
    pub async fn run(&self) -> Result<(), TlsServerError> {
        info!(
            bind_address = %self.config.bind_address,
            "Starting VPN9 Control Plane server with TLS"
        );

        // Load TLS certificate and key
        let cert = fs::read(&self.config.tls_cert_path).map_err(|source| {
            TlsServerError::CertificateRead {
                path: self.config.tls_cert_path.clone(),
                source,
            }
        })?;

        let key = fs::read(&self.config.tls_key_path).map_err(|source| {
            TlsServerError::PrivateKeyRead {
                path: self.config.tls_key_path.clone(),
                source,
            }
        })?;

        let identity = Identity::from_pem(cert, key);
        let tls_config = ServerTlsConfig::new().identity(identity);

        info!(
            cert_path = %self.config.tls_cert_path,
            key_path = %self.config.tls_key_path,
            "TLS certificate and private key loaded successfully"
        );

        let deps = ControlPlaneDeps::for_production(self.config.clone()).await?;
        let control_plane = VPN9ControlPlane::from_deps(deps);

        info!("VPN9 Control Plane server starting...");
        let mut server_builder = Server::builder().tls_config(tls_config).map_err(|source| {
            error!(error = %source, "Failed to configure TLS for server");
            TlsServerError::Transport(source)
        })?;
        let server = server_builder.add_service(ControlPlaneServer::new(control_plane));

        info!(
            bind_address = %self.config.bind_address,
            "Server ready to listen on address"
        );
        info!("VPN9 Control Plane server is now listening for gRPC connections");

        server
            .serve(self.config.bind_address)
            .await
            .map_err(|source| {
                error!(
                    error = %source,
                    bind_address = %self.config.bind_address,
                    "Server failed to start or encountered error"
                );
                TlsServerError::Transport(source)
            })?;
        info!("Server shut down gracefully");

        info!("VPN9 Control Plane server stopped");
        Ok(())
    }

    /// Initialize cryptographic providers
    pub fn init_crypto() -> Result<(), TlsServerError> {
        rustls::crypto::ring::default_provider()
            .install_default()
            .map_err(|_| TlsServerError::CryptoProvider)?;
        info!("Cryptographic providers initialized");
        Ok(())
    }

    /// Initialize tracing/logging
    pub fn init_logging() {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "vpn9_control_plane=info,tonic=warn".into()),
            )
            .init();
        info!("Logging initialized");
    }
}

/// Builder pattern for creating and configuring a TLS server
pub struct TlsServerBuilder {
    config: Option<Config>,
}

impl TlsServerBuilder {
    /// Create a new server builder
    pub fn new() -> Self {
        Self { config: None }
    }

    /// Set the configuration for the server
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = Some(config);
        self
    }

    /// Build the TLS server
    pub fn build(self) -> Result<TlsServer, TlsServerError> {
        let config = self.config.ok_or(TlsServerError::MissingConfig)?;
        config.validate()?;
        Ok(TlsServer::new(config))
    }
}

impl Default for TlsServerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_server_creation() {
        let config = Config::default();
        let server = TlsServer::new(config);
        assert_eq!(server.config.bind_address.port(), 50051);
    }

    #[test]
    fn test_server_builder() {
        let config = Config::default();
        let builder = TlsServerBuilder::new().with_config(config);
        // Note: build() would fail in tests due to missing cert files
        assert!(builder.config.is_some());
    }

    #[test]
    fn test_server_builder_missing_config() {
        let builder = TlsServerBuilder::new();
        let result = builder.build();
        assert!(matches!(result, Err(TlsServerError::MissingConfig)));
    }
}
