use std::sync::Mutex;

use tracing::{error, info, warn};

use crate::firewall::{self, FirewallError, ForwardingState};

pub(super) struct ForwardingController {
    state: Mutex<ForwardingState>,
}

impl ForwardingController {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(ForwardingState::default()),
        }
    }

    pub(super) fn configure(&self, wg_iface: &str) -> Result<(), FirewallError> {
        let cidr_v4 = firewall::wireguard_cidr_from_env();
        let cidr_v6 = firewall::wireguard_ipv6_cidr_from_env();
        let egress_override = std::env::var("VPN9_EGRESS_IFACE").ok();

        match firewall::ensure_forwarding(
            wg_iface,
            cidr_v4.as_str(),
            cidr_v6.as_deref(),
            egress_override.as_deref(),
        ) {
            Ok(state) => {
                let mut guard = self.state.lock().unwrap();
                *guard = state;
                info!(
                    interface = wg_iface,
                    ipv4_cidr = %cidr_v4,
                    ipv6_cidr = cidr_v6.as_deref().unwrap_or("disabled"),
                    egress = egress_override.as_deref().unwrap_or("auto"),
                    "nftables forwarding configured"
                );
                Ok(())
            }
            Err(err) => {
                error!(?err, "Failed to configure nftables forwarding rules");
                Err(err)
            }
        }
    }

    pub(super) fn cleanup(&self) {
        let mut guard = self.state.lock().unwrap();
        if let Err(err) = firewall::teardown_forwarding(&mut guard) {
            warn!(?err, "Failed to teardown nftables rules during cleanup");
        }
    }
}

impl Default for ForwardingController {
    fn default() -> Self {
        Self::new()
    }
}
