use std::fmt;
use std::str::FromStr;

use defguard_wireguard_rs::net::IpAddrMask;
use ipnetwork::IpNetwork;
use zeroize::{Zeroize, Zeroizing};

use crate::WireGuardError;

const REDACTED: &str = "[REDACTED]";

#[derive(Clone)]
pub struct InterfaceSpec {
    pub private_key: String,
    pub public_key: String,
    pub listen_port: u32,
    pub interface_ipv4: String,
    pub interface_ipv6: Option<String>,
}

impl InterfaceSpec {
    #[must_use]
    pub fn new(
        private_key: String,
        public_key: String,
        listen_port: u32,
        interface_ipv4: String,
        interface_ipv6: Option<String>,
    ) -> Self {
        Self {
            private_key,
            public_key,
            listen_port,
            interface_ipv4,
            interface_ipv6,
        }
    }
}

impl fmt::Debug for InterfaceSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterfaceSpec")
            .field("private_key", &REDACTED)
            .field("public_key", &self.public_key)
            .field("listen_port", &self.listen_port)
            .field("interface_ipv4", &self.interface_ipv4)
            .field("interface_ipv6", &self.interface_ipv6)
            .finish()
    }
}

#[derive(Clone)]
pub struct WireGuardConfig {
    private_key: SensitiveString,
    pub public_key: String,
    pub listen_port: u32,
    pub interface_ipv4: String,
    pub interface_ipv6: Option<String>,
    pub interface_name: String,
    pub static_ipv4s: Vec<String>,
}

impl WireGuardConfig {
    pub(super) fn from_spec(
        spec: InterfaceSpec,
        interface_name: String,
        static_ipv4s: Vec<String>,
    ) -> Self {
        Self {
            private_key: SensitiveString::new(spec.private_key),
            public_key: spec.public_key,
            listen_port: spec.listen_port,
            interface_ipv4: spec.interface_ipv4,
            interface_ipv6: spec.interface_ipv6,
            interface_name,
            static_ipv4s,
        }
    }

    pub(super) fn private_key(&self) -> &SensitiveString {
        &self.private_key
    }

    pub(super) fn clear_private_key(&mut self) {
        self.private_key.clear();
    }

    pub(super) fn interface_addresses(&self) -> Result<Vec<IpAddrMask>, WireGuardError> {
        let mut addresses = vec![IpAddrMask::from_str(&self.interface_ipv4)?];

        if let Some(ref ipv6) = self.interface_ipv6 {
            addresses.push(IpAddrMask::from_str(ipv6)?);
        }

        for extra in &self.static_ipv4s {
            let trimmed = extra.trim();
            if trimmed.is_empty() {
                continue;
            }
            addresses.push(IpAddrMask::from_str(trimmed)?);
        }

        Ok(addresses)
    }

    pub(super) fn assigned_networks(&self) -> Result<Vec<IpNetwork>, WireGuardError> {
        let mut networks = vec![IpNetwork::from_str(&self.interface_ipv4)?];

        if let Some(ref ipv6) = self.interface_ipv6
            && !ipv6.trim().is_empty()
        {
            networks.push(IpNetwork::from_str(ipv6)?);
        }

        for extra in &self.static_ipv4s {
            if extra.trim().is_empty() {
                continue;
            }
            networks.push(IpNetwork::from_str(extra)?);
        }

        Ok(networks)
    }
}

impl fmt::Debug for WireGuardConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardConfig")
            .field("public_key", &self.public_key)
            .field("listen_port", &self.listen_port)
            .field("interface_ipv4", &self.interface_ipv4)
            .field("interface_ipv6", &self.interface_ipv6)
            .field("interface_name", &self.interface_name)
            .field("static_ipv4s", &self.static_ipv4s)
            .finish()
    }
}

pub(super) struct ConfigGuard<'a> {
    guard: std::sync::MutexGuard<'a, Option<WireGuardConfig>>,
}

impl<'a> ConfigGuard<'a> {
    pub(super) fn new(guard: std::sync::MutexGuard<'a, Option<WireGuardConfig>>) -> Self {
        Self { guard }
    }

    pub(super) fn insert(&mut self, config: WireGuardConfig) -> &mut WireGuardConfig {
        self.guard.insert(config)
    }
}

impl<'a> Drop for ConfigGuard<'a> {
    fn drop(&mut self) {
        if let Some(config) = self.guard.as_mut() {
            config.clear_private_key();
        }
    }
}

#[derive(Clone)]
pub(super) struct SensitiveString(Zeroizing<String>);

impl SensitiveString {
    fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub(super) fn as_str(&self) -> &str {
        self.0.as_ref()
    }

    fn clear(&mut self) {
        self.0.zeroize();
        self.0 = Zeroizing::new(String::new());
    }

    pub(super) fn sensitive(&self) -> Sensitive<'_> {
        Sensitive(self.as_str())
    }
}

impl fmt::Debug for SensitiveString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for SensitiveString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

pub(super) struct Sensitive<'a>(&'a str);

impl<'a> fmt::Debug for Sensitive<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = self.0;
        f.write_str(REDACTED)
    }
}

impl<'a> fmt::Display for Sensitive<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = self.0;
        f.write_str(REDACTED)
    }
}

pub(super) fn load_static_ipv4s() -> Vec<String> {
    std::env::var("VPN9_WG_STATIC_IPV4S")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{InterfaceSpec, WireGuardConfig};

    fn sample_spec() -> InterfaceSpec {
        InterfaceSpec::new(
            "private-key".to_string(),
            "public-key".to_string(),
            51820,
            "10.9.0.2/32".to_string(),
            Some("fd00::2/128".to_string()),
        )
    }

    #[test]
    fn interface_spec_debug_redacts_private_key() {
        let debug = format!("{:?}", sample_spec());

        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("private-key"));
    }

    #[test]
    fn wireguard_config_debug_redacts_private_key() {
        let config = WireGuardConfig::from_spec(sample_spec(), "wg0".to_string(), Vec::new());
        let debug = format!("{config:?}");

        assert!(debug.contains("public-key"));
        assert!(!debug.contains("private-key"));
    }

    #[test]
    fn assigned_networks_include_primary_ipv4_ipv6_and_static_ipv4s() {
        let config = WireGuardConfig::from_spec(
            sample_spec(),
            "wg0".to_string(),
            vec!["10.9.0.3/32".to_string(), " ".to_string()],
        );

        let networks: Vec<String> = config
            .assigned_networks()
            .unwrap()
            .into_iter()
            .map(|network| network.to_string())
            .collect();

        assert_eq!(networks, vec!["10.9.0.2/32", "fd00::2/128", "10.9.0.3/32"]);
    }
}
