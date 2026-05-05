use defguard_wireguard_rs::error::WireguardInterfaceError;
use defguard_wireguard_rs::net::IpAddrParseError;
use ipnetwork::IpNetworkError;

use crate::firewall::FirewallError;
use crate::routing::RouteError;

#[derive(Debug, thiserror::Error)]
pub enum WireGuardError {
    #[error("WireGuard API not initialized")]
    ApiNotInitialized,

    #[error("WireGuard interface not configured")]
    InterfaceNotConfigured,

    #[error("WireGuard backend error: {0}")]
    Backend(#[from] WireguardInterfaceError),

    #[error("Firewall error: {0}")]
    Firewall(#[from] FirewallError),

    #[error("Route error: {0}")]
    Route(#[from] RouteError),

    #[error("Invalid interface address: {0}")]
    InterfaceAddress(#[from] IpAddrParseError),

    #[error("Invalid interface network: {0}")]
    InterfaceNetwork(#[from] IpNetworkError),

    #[error("Invalid peer public key: {0}")]
    KeyDecode(#[from] base64::DecodeError),

    #[error("Invalid public key length")]
    KeyLength,

    #[error("Invalid peer endpoint: {0}")]
    PeerEndpoint(#[from] std::net::AddrParseError),
}
