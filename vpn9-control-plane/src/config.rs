use std::net::SocketAddr;
use std::str::FromStr;
use tracing::{info, warn};

use ipnet::{Ipv4Net, Ipv6Net};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("Invalid bind address '{value}': {source}")]
    BindAddress {
        value: String,
        source: std::net::AddrParseError,
    },

    #[error("TLS certificate file not found: {path}")]
    TlsCertificateMissing { path: String },

    #[error("TLS key file not found: {path}")]
    TlsKeyMissing { path: String },
}

/// Configuration for the VPN9 Control Plane server
#[derive(Debug, Clone)]
pub struct Config {
    /// The address and port to bind the server to
    pub bind_address: SocketAddr,
    /// Current version of the control plane
    pub current_version: String,
    /// Path to the TLS certificate file
    pub tls_cert_path: String,
    /// Path to the TLS private key file
    pub tls_key_path: String,
    /// Domain name for TLS verification
    pub tls_domain: String,
    // WireGuard settings are managed by agents; kept for compatibility only
    /// Redis URL for device registry
    pub redis_url: String,
    /// Poll interval in seconds for registry refresh
    pub registry_poll_interval_secs: u64,
    /// IPv4 pool for assigning relay interface addresses
    pub relay_ipv4_pool: Ipv4Net,
    /// Optional IPv6 pool for relay interface addresses
    pub relay_ipv6_pool: Option<Ipv6Net>,
}

impl Config {
    /// Load configuration from environment variables with sensible defaults
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_address_raw =
            std::env::var("VPN9_BIND_ADDRESS").unwrap_or_else(|_| "0.0.0.0:50051".to_string());
        let bind_address = bind_address_raw
            .parse()
            .map_err(|source| ConfigError::BindAddress {
                value: bind_address_raw,
                source,
            })?;

        let current_version = std::env::var("VPN9_CONTROL_PLANE_VERSION").unwrap_or_else(|_| {
            warn!("VPN9_CONTROL_PLANE_VERSION not set, using default: 1.0.0");
            "1.0.0".to_string()
        });

        let tls_cert_path = std::env::var("VPN9_TLS_CERT_PATH")
            .unwrap_or_else(|_| "./certs/server.crt".to_string());

        let tls_key_path =
            std::env::var("VPN9_TLS_KEY_PATH").unwrap_or_else(|_| "./certs/server.key".to_string());

        let tls_domain =
            std::env::var("VPN9_TLS_DOMAIN").unwrap_or_else(|_| "vpn9-control-plane".to_string());

        // WireGuard settings are managed entirely by agents; no control-plane reads

        let redis_url = std::env::var("KREDIS_URL")
            .or_else(|_| std::env::var("REDIS_URL"))
            .unwrap_or_else(|_| "redis://127.0.0.1:6379/1".to_string());

        let registry_poll_interval_secs: u64 = std::env::var("VPN9_REGISTRY_POLL_INTERVAL_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10);

        let relay_ipv4_pool = std::env::var("VPN9_RELAY_IPV4_POOL")
            .ok()
            .and_then(|cidr| Ipv4Net::from_str(&cidr).ok())
            .unwrap_or_else(|| Ipv4Net::from_str("10.9.0.0/17").expect("static cidr"));

        let relay_ipv6_pool = std::env::var("VPN9_RELAY_IPV6_POOL")
            .ok()
            .and_then(|cidr| Ipv6Net::from_str(&cidr).ok());

        info!(
            bind_address = %bind_address,
            current_version = %current_version,
            tls_cert_path = %tls_cert_path,
            tls_key_path = %tls_key_path,
            tls_domain = %tls_domain,
            // WireGuard settings removed from control plane; managed by agents
            redis_url = %redis_url,
            registry_poll_interval_secs = %registry_poll_interval_secs,
            relay_ipv4_pool = %relay_ipv4_pool,
            relay_ipv6_pool = relay_ipv6_pool.as_ref().map(|p| p.to_string()),
            "Configuration loaded from environment"
        );

        Ok(Config {
            bind_address,
            current_version,
            tls_cert_path,
            tls_key_path,
            tls_domain,
            redis_url,
            registry_poll_interval_secs,
            relay_ipv4_pool,
            relay_ipv6_pool,
        })
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), ConfigError> {
        // Check if TLS files exist
        if !std::path::Path::new(&self.tls_cert_path).exists() {
            return Err(ConfigError::TlsCertificateMissing {
                path: self.tls_cert_path.clone(),
            });
        }

        if !std::path::Path::new(&self.tls_key_path).exists() {
            return Err(ConfigError::TlsKeyMissing {
                path: self.tls_key_path.clone(),
            });
        }

        info!("Configuration validation completed successfully");
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bind_address: "0.0.0.0:50051".parse().unwrap(),
            current_version: "1.0.0".to_string(),
            tls_cert_path: "./certs/server.crt".to_string(),
            tls_key_path: "./certs/server.key".to_string(),
            tls_domain: "vpn9-control-plane".to_string(),
            redis_url: "redis://127.0.0.1:6379/1".to_string(),
            registry_poll_interval_secs: 10,
            relay_ipv4_pool: Ipv4Net::from_str("10.9.0.0/17").expect("static cidr"),
            relay_ipv6_pool: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, ConfigError};

    #[test]
    fn validate_reports_missing_tls_certificate_as_typed_error() {
        let config = Config {
            tls_cert_path: "/definitely/missing/vpn9/server.crt".to_string(),
            tls_key_path: "/definitely/missing/vpn9/server.key".to_string(),
            ..Config::default()
        };

        let err = config.validate().unwrap_err();

        assert!(matches!(err, ConfigError::TlsCertificateMissing { .. }));
    }
}
