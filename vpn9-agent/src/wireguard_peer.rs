use std::str::FromStr;

use base64::Engine;
use defguard_wireguard_rs::{host::Peer, key::Key, net::IpAddrMask};

use crate::WireGuardError;

const DEFAULT_ALLOWED_IP: &str = "0.0.0.0/0";

#[derive(Clone, Debug)]
pub struct PeerSpec {
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    pub endpoint: Option<String>,
}

impl PeerSpec {
    #[must_use]
    pub fn new(public_key: String, allowed_ips: Vec<String>, endpoint: Option<String>) -> Self {
        Self {
            public_key,
            allowed_ips: normalize_allowed_ips(allowed_ips),
            endpoint,
        }
    }
}

pub(super) fn build_peer(spec: &PeerSpec) -> Result<(Key, Peer), WireGuardError> {
    let peer_key = parse_peer_key(&spec.public_key)?;
    let mut peer = Peer::new(peer_key.clone());

    for ip_str in &spec.allowed_ips {
        peer.allowed_ips.push(IpAddrMask::from_str(ip_str)?);
    }

    if let Some(ref endpoint) = spec.endpoint {
        peer.endpoint = Some(endpoint.parse()?);
    }

    Ok((peer_key, peer))
}

pub(super) fn parse_peer_key(peer_public_key: &str) -> Result<Key, WireGuardError> {
    let peer_key_bytes = base64::engine::general_purpose::STANDARD.decode(peer_public_key)?;
    if peer_key_bytes.len() != 32 {
        return Err(WireGuardError::KeyLength);
    }

    Ok(peer_key_bytes.as_slice().try_into()?)
}

fn normalize_allowed_ips(allowed_ips: Vec<String>) -> Vec<String> {
    if allowed_ips.is_empty() {
        vec![DEFAULT_ALLOWED_IP.to_string()]
    } else {
        allowed_ips
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;

    use super::PeerSpec;
    use super::build_peer;
    use super::parse_peer_key;

    fn valid_public_key() -> String {
        base64::engine::general_purpose::STANDARD.encode([7_u8; 32])
    }

    #[test]
    fn peer_spec_defaults_empty_allowed_ips_to_default_route() {
        let spec = PeerSpec::new(valid_public_key(), Vec::new(), None);

        assert_eq!(spec.allowed_ips, vec!["0.0.0.0/0"]);
    }

    #[test]
    fn peer_spec_preserves_explicit_allowed_ips() {
        let spec = PeerSpec::new(
            valid_public_key(),
            vec!["10.0.0.10/32".to_string(), "fd00::10/128".to_string()],
            None,
        );

        assert_eq!(spec.allowed_ips, vec!["10.0.0.10/32", "fd00::10/128"]);
    }

    #[test]
    fn parse_peer_key_rejects_invalid_key_length() {
        let short_key = base64::engine::general_purpose::STANDARD.encode([1_u8; 31]);

        let err = parse_peer_key(&short_key).unwrap_err();

        assert_eq!(err.to_string(), "Invalid public key length");
    }

    #[test]
    fn build_peer_constructs_allowed_ips_and_endpoint() {
        let spec = PeerSpec::new(
            valid_public_key(),
            vec!["10.0.0.10/32".to_string()],
            Some("127.0.0.1:51820".to_string()),
        );

        let (_key, peer) = build_peer(&spec).unwrap();

        assert_eq!(peer.allowed_ips.len(), 1);
        assert_eq!(peer.allowed_ips[0].to_string(), "10.0.0.10/32");
        assert_eq!(peer.endpoint.unwrap().to_string(), "127.0.0.1:51820");
    }
}
