use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use std::time::Duration;

use tokio::sync::{broadcast, mpsc};
use tokio::time::interval;
use tonic::Status;
use tracing::{debug, error, info, warn};
use vpn9_core::control_plane::AgentSubscriptionMessage;

use crate::device_registry::{DeviceRecord, DeviceRegistry, RegistryDiff};
use crate::health_lifecycle::{
    AgentHealthTrackers, AgentLifecycleLock, cleanup_session_owned_state,
};
use crate::key_manager::{AgentKeys, KeyManager};
use crate::relay_allocator::RelayAllocator;
use crate::subscription_messages::{
    health_check_message, peer_add_message, peer_remove_message, registration_message,
};

const MAX_MISSED_CHECKS: u32 = 3;
const SEED_CHUNK_SIZE: usize = 50;

pub(crate) type AgentSubscriptionSender = mpsc::Sender<Result<AgentSubscriptionMessage, Status>>;
type RegistryUpdatesReceiver = broadcast::Receiver<RegistryDiff>;

pub(crate) struct SessionIdentity {
    agent_id: String,
    agent_keys: AgentKeys,
    relay_private_key: String,
    interface_ipv4: String,
    interface_ipv6: String,
}

pub(crate) struct SessionTransport {
    tx: AgentSubscriptionSender,
    registry: Option<Arc<DeviceRegistry>>,
}

pub(crate) struct SessionState {
    key_manager: KeyManager,
    health_trackers: AgentHealthTrackers,
    lifecycle_lock: AgentLifecycleLock,
    health_counter: Arc<AtomicU32>,
    relay_allocator: RelayAllocator,
}

pub(crate) struct AgentSubscriptionSession {
    identity: SessionIdentity,
    transport: SessionTransport,
    state: SessionState,
}

impl SessionIdentity {
    pub(crate) fn new(
        agent_id: String,
        agent_keys: AgentKeys,
        relay_private_key: String,
        interface_ipv4: String,
        interface_ipv6: String,
    ) -> Self {
        Self {
            agent_id,
            agent_keys,
            relay_private_key,
            interface_ipv4,
            interface_ipv6,
        }
    }

    fn agent_id(&self) -> &str {
        &self.agent_id
    }

    fn registration_message(&self) -> AgentSubscriptionMessage {
        registration_message(
            &self.agent_id,
            &self.agent_keys,
            &self.relay_private_key,
            &self.interface_ipv4,
            &self.interface_ipv6,
        )
    }
}

impl SessionTransport {
    pub(crate) fn new(tx: AgentSubscriptionSender, registry: Option<Arc<DeviceRegistry>>) -> Self {
        Self { tx, registry }
    }

    async fn send(&self, message: AgentSubscriptionMessage) -> bool {
        self.tx.send(Ok(message)).await.is_ok()
    }

    fn registry(&self) -> Option<&DeviceRegistry> {
        self.registry.as_deref()
    }

    fn subscribe_registry(&self) -> Option<RegistryUpdatesReceiver> {
        self.registry
            .as_ref()
            .map(|registry| registry.subscribe_updates())
    }
}

impl SessionState {
    pub(crate) fn new(
        key_manager: KeyManager,
        health_trackers: AgentHealthTrackers,
        lifecycle_lock: AgentLifecycleLock,
        health_counter: Arc<AtomicU32>,
        relay_allocator: RelayAllocator,
    ) -> Self {
        Self {
            key_manager,
            health_trackers,
            lifecycle_lock,
            health_counter,
            relay_allocator,
        }
    }

    fn record_missed_health_check(&self) -> u32 {
        self.health_counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    async fn cleanup_owned_state(&self, agent_id: &str) -> bool {
        let _guard = self.lifecycle_lock.lock().await;
        cleanup_session_owned_state(
            &self.key_manager,
            &self.relay_allocator,
            &self.health_trackers,
            agent_id,
            &self.health_counter,
        )
        .await
    }
}

impl AgentSubscriptionSession {
    pub(crate) fn new(
        identity: SessionIdentity,
        transport: SessionTransport,
        state: SessionState,
    ) -> Self {
        Self {
            identity,
            transport,
            state,
        }
    }

    pub(crate) async fn run(self) {
        if !self.send_registration().await {
            self.cleanup().await;
            return;
        }

        if self.seed_existing_peers().await {
            self.run_health_and_registry_loop().await;
        }

        warn!(
            agent_id = %self.identity.agent_id(),
            "Agent subscription ended, cleaning up connection"
        );
        self.cleanup().await;
    }

    async fn send_registration(&self) -> bool {
        let subscription_msg = self.identity.registration_message();

        if self.transport.send(subscription_msg).await {
            info!(
                agent_id = %self.identity.agent_id(),
                "Agent registration completed successfully"
            );
            return true;
        }

        warn!(
            agent_id = %self.identity.agent_id(),
            "Failed to send registration response - client disconnected"
        );
        false
    }

    async fn seed_existing_peers(&self) -> bool {
        let Some(registry) = self.transport.registry() else {
            return true;
        };

        let devices = registry.list_all_devices().await;
        if devices.is_empty() {
            debug!(agent_id = %self.identity.agent_id(), "No devices found in registry to seed");
            return true;
        }

        info!(
            agent_id = %self.identity.agent_id(),
            device_count = devices.len(),
            chunk_size = SEED_CHUNK_SIZE,
            "Seeding device peers from registry"
        );

        self.seed_peer_messages(&devices).await
    }

    pub(crate) async fn seed_peer_messages(&self, devices: &[DeviceRecord]) -> bool {
        for chunk in devices.chunks(SEED_CHUNK_SIZE) {
            for dev in chunk {
                let msg = peer_add_message(self.identity.agent_id(), dev);
                if !self.transport.send(msg).await {
                    warn!(agent_id = %self.identity.agent_id(), "Client disconnected while seeding peers");
                    return false;
                }
            }
            tokio::task::yield_now().await;
        }

        true
    }

    async fn run_health_and_registry_loop(&self) {
        let mut health_interval = interval(Duration::from_secs(30));
        let mut drift_interval = interval(Duration::from_secs(120));
        let mut updates_rx = self.transport.subscribe_registry();

        loop {
            tokio::select! {
                _ = health_interval.tick() => {
                    if !self.send_health_check().await {
                        break;
                    }
                }

                _ = drift_interval.tick() => {
                    self.send_drift_peer_adds().await;
                }

                Some(diff) = receive_registry_diff(&mut updates_rx) => {
                    if !self.forward_registry_diff(diff).await {
                        break;
                    }
                }
            }
        }
    }

    async fn send_health_check(&self) -> bool {
        let health_check = health_check_message(self.identity.agent_id());

        if !self.transport.send(health_check).await {
            warn!(
                agent_id = %self.identity.agent_id(),
                "Health check failed - client disconnected"
            );
            return false;
        }

        let missed = self.state.record_missed_health_check();
        if missed > MAX_MISSED_CHECKS {
            error!(
                agent_id = %self.identity.agent_id(),
                missed_checks = missed,
                "Agent failed health checks, removing connection"
            );
            return false;
        }

        true
    }

    async fn send_drift_peer_adds(&self) {
        let Some(registry) = self.transport.registry() else {
            return;
        };

        let devices = registry.list_all_devices().await;
        for dev in devices {
            let msg = peer_add_message(self.identity.agent_id(), &dev);
            if !self.transport.send(msg).await {
                warn!(agent_id = %self.identity.agent_id(), "Client disconnected while sending drift PeerAdd");
                break;
            }
        }
    }

    async fn forward_registry_diff(&self, diff: RegistryDiff) -> bool {
        match diff {
            RegistryDiff::Added(dev) => {
                info!(agent_id = %self.identity.agent_id(), device_pub = %dev.public_key, "Registry add: sending PeerAdd");
                let msg = peer_add_message(self.identity.agent_id(), &dev);
                if !self.transport.send(msg).await {
                    warn!(agent_id = %self.identity.agent_id(), "Client disconnected while sending device add");
                    return false;
                }
            }
            RegistryDiff::Removed {
                public_key,
                device_id,
            } => {
                info!(agent_id = %self.identity.agent_id(), device_pub = %public_key, device_id = %device_id, "Device removed from registry; issuing PeerRemove");
                let msg = peer_remove_message(self.identity.agent_id(), &public_key);
                if !self.transport.send(msg).await {
                    warn!(agent_id = %self.identity.agent_id(), "Client disconnected while sending device remove");
                    return false;
                }
            }
        }

        true
    }

    pub(crate) async fn cleanup(&self) {
        if !self
            .state
            .cleanup_owned_state(self.identity.agent_id())
            .await
        {
            debug!(
                agent_id = %self.identity.agent_id(),
                "Skipping stale subscription cleanup for superseded agent session"
            );
        }
    }
}

async fn receive_registry_diff(
    updates_rx: &mut Option<RegistryUpdatesReceiver>,
) -> Option<RegistryDiff> {
    updates_rx.as_mut()?.recv().await.ok()
}
