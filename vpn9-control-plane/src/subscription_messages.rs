use std::time::{SystemTime, UNIX_EPOCH};

use vpn9_core::control_plane::{
    AgentRegistration, AgentSubscriptionMessage, HealthCheck, PeerAdd, PeerRemove,
    agent_subscription_message::Message,
};

use crate::device_registry::DeviceRecord;
use crate::key_manager::AgentKeys;

pub(crate) fn peer_add_message(agent_id: &str, dev: &DeviceRecord) -> AgentSubscriptionMessage {
    subscription_message(
        agent_id,
        Message::PeerAdd(PeerAdd {
            agent_id: agent_id.to_string(),
            public_key: dev.public_key.clone(),
            allowed_ips: dev.allowed_ips.clone(),
            ipv6: dev.ipv6.clone(),
        }),
    )
}

pub(crate) fn peer_remove_message(agent_id: &str, public_key: &str) -> AgentSubscriptionMessage {
    subscription_message(
        agent_id,
        Message::PeerRemove(PeerRemove {
            agent_id: agent_id.to_string(),
            public_key: public_key.to_string(),
        }),
    )
}

pub(crate) fn registration_message(
    agent_id: &str,
    agent_keys: &AgentKeys,
    relay_private_key: &str,
    interface_ipv4: &str,
    interface_ipv6: &str,
) -> AgentSubscriptionMessage {
    subscription_message(
        agent_id,
        Message::AgentRegistration(AgentRegistration {
            status: "registered_and_subscribed".to_string(),
            wg_public_key: agent_keys.public_key.clone(),
            wg_private_key: relay_private_key.to_string(),
            wg_listen_port: agent_keys.listen_port,
            wg_interface_ipv4: interface_ipv4.to_string(),
            wg_interface_ipv6: interface_ipv6.to_string(),
        }),
    )
}

pub(crate) fn health_check_message(agent_id: &str) -> AgentSubscriptionMessage {
    subscription_message(
        agent_id,
        Message::HealthCheck(HealthCheck {
            agent_id: agent_id.to_string(),
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64,
        }),
    )
}

fn subscription_message(agent_id: &str, message: Message) -> AgentSubscriptionMessage {
    AgentSubscriptionMessage {
        agent_id: agent_id.to_string(),
        message: Some(message),
    }
}
