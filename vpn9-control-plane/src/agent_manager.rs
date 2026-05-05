use std::collections::HashMap;
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use std::time::Duration;

use tokio::sync::{Mutex, RwLock, mpsc};
use tokio::time::interval;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::{debug, error, info, warn};

use vpn9_core::control_plane::{AgentSubscriptionMessage, AgentSubscriptionRequest};

use crate::Config;
use crate::device_registry::DeviceRegistry;
use crate::health_lifecycle::{
    AgentHealthTrackers, AgentLifecycleLock, cleanup_expired_agent_state,
    cleanup_registration_state, cleanup_session_owned_state, install_health_tracker,
    remove_session_health_tracker,
};
use crate::key_manager::KeyManager;
use crate::keystore::StrongBoxKeystore;
use crate::relay_allocator::{InterfaceAssignment, RelayAllocator, RelayAllocatorError};
use crate::subscription_session::{
    AgentSubscriptionSession, SessionIdentity, SessionState, SessionTransport,
};

/// Manages agent subscriptions and registrations
pub struct AgentManager {
    key_manager: KeyManager,
    registry: Option<Arc<DeviceRegistry>>,
    keystore: Option<Arc<StrongBoxKeystore>>,
    health_trackers: AgentHealthTrackers,
    lifecycle_lock: AgentLifecycleLock,
    relay_allocator: RelayAllocator,
}

impl AgentManager {
    pub fn new(config: &Config) -> Self {
        Self::new_with_cleanup_with_registry(config, true, None, None)
    }

    #[cfg(test)]
    pub fn new_with_cleanup(config: &Config, start_cleanup: bool) -> Self {
        Self::new_with_cleanup_with_registry(config, start_cleanup, None, None)
    }

    pub fn new_with_cleanup_with_registry(
        config: &Config,
        start_cleanup: bool,
        registry: Option<Arc<DeviceRegistry>>,
        keystore: Option<Arc<StrongBoxKeystore>>,
    ) -> Self {
        let relay_allocator = RelayAllocator::new(
            config.relay_ipv4_pool,
            config.relay_ipv6_pool,
            config.redis_url.as_str(),
        );

        let manager = Self {
            key_manager: KeyManager::new(),
            registry,
            keystore,
            health_trackers: Arc::new(RwLock::new(HashMap::new())),
            lifecycle_lock: Arc::new(Mutex::new(())),
            relay_allocator,
        };

        if start_cleanup {
            manager.start_cleanup_task();
        }
        manager
    }

    /// Start a background task to clean up expired agents
    fn start_cleanup_task(&self) {
        let key_manager = self.key_manager.clone();
        let relay_allocator = self.relay_allocator.clone();
        let health_trackers = self.health_trackers.clone();
        let lifecycle_lock = self.lifecycle_lock.clone();
        tokio::spawn(async move {
            let mut cleanup_interval = interval(Duration::from_secs(60));

            loop {
                cleanup_interval.tick().await;
                let expired_agents = cleanup_expired_agent_state(
                    &key_manager,
                    &relay_allocator,
                    &health_trackers,
                    &lifecycle_lock,
                )
                .await;

                if !expired_agents.is_empty() {
                    info!(
                        expired_count = expired_agents.len(),
                        expired_agents = ?expired_agents,
                        "Cleaned up expired agent connections"
                    );
                }
            }
        });
    }

    fn allocate_interface_assignment(&self, agent_id: &str) -> Result<InterfaceAssignment, Status> {
        self.relay_allocator
            .allocate(agent_id)
            .map_err(relay_allocator_error_to_status)
    }

    fn interface_ipv6_with_prefix(&self, assignment: InterfaceAssignment) -> String {
        let Some(ipv6) = assignment.ipv6 else {
            return String::new();
        };

        self.relay_allocator
            .ipv6_prefix_len()
            .map(|prefix_len| format!("{ipv6}/{prefix_len}"))
            .unwrap_or_else(|| ipv6.to_string())
    }

    async fn cleanup_registration_state(&self, agent_id: &str) -> bool {
        let _guard = self.lifecycle_lock.lock().await;
        cleanup_registration_state(
            &self.key_manager,
            &self.relay_allocator,
            &self.health_trackers,
            agent_id,
        )
        .await
    }

    /// Subscribe an agent to the control plane
    pub async fn subscribe_agent(
        &self,
        request: Request<AgentSubscriptionRequest>,
    ) -> Result<Response<ReceiverStream<Result<AgentSubscriptionMessage, Status>>>, Status> {
        let req = request.into_inner();
        info!(
            agent_id = %req.agent_id,
            hostname = %req.hostname,
            os_version = %req.os_version,
            kernel_version = %req.kernel_version,
            public_ip = %req.public_ip,
            cpu_count = req.cpu_count,
            total_memory_mb = req.total_memory_mb,
            "Agent registration and subscription request received"
        );

        let (tx, rx) = mpsc::channel(128);
        let agent_id = req.agent_id.clone();

        let (relay_pub_b64, relay_priv_b64) = if let Some(ks) = self.keystore.as_ref() {
            match ks.get_or_create_and_decrypt(&agent_id).await {
                Ok(t) => t,
                Err(e) => {
                    error!(agent_id = %agent_id, error=%e.to_string(), "Keystore failed to get_or_create keys");
                    return Err(Status::internal("Failed to provision relay keys"));
                }
            }
        } else {
            // Fallback to agent-provided key (testing only); no private key delivery
            (req.wg_public_key.clone(), String::new())
        };

        let health_counter = Arc::new(AtomicU32::new(0));
        let (agent_keys, interface_assignment) = {
            let _guard = self.lifecycle_lock.lock().await;
            install_health_tracker(&self.health_trackers, &agent_id, health_counter.clone()).await;

            let agent_keys_result = self
                .key_manager
                .register_agent(&agent_id, &req.hostname, &relay_pub_b64)
                .map_err(|err| err.to_string());

            let agent_keys = match agent_keys_result {
                Ok(keys) => {
                    debug!(
                        agent_id = %agent_id,
                        listen_port = keys.listen_port,
                        hostname = %req.hostname,
                        public_ip = %req.public_ip,
                        "Agent registered successfully with connection tracking"
                    );
                    keys
                }
                Err(error) => {
                    error!(
                        agent_id = %agent_id,
                        error = %error,
                        "Failed to register agent"
                    );
                    remove_session_health_tracker(
                        &self.health_trackers,
                        &agent_id,
                        &health_counter,
                    )
                    .await;
                    return Err(Status::internal("Failed to register agent"));
                }
            };

            let interface_assignment = match self.allocate_interface_assignment(&agent_id) {
                Ok(assignment) => assignment,
                Err(status) => {
                    error!(
                        agent_id = %agent_id,
                        error = %status.message(),
                        "Failed to allocate relay interface address"
                    );
                    cleanup_session_owned_state(
                        &self.key_manager,
                        &self.relay_allocator,
                        &self.health_trackers,
                        &agent_id,
                        &health_counter,
                    )
                    .await;
                    return Err(status);
                }
            };

            (agent_keys, interface_assignment)
        };

        let interface_ipv4_with_prefix = format!(
            "{}/{}",
            interface_assignment.ipv4,
            self.relay_allocator.ipv4_prefix_len()
        );
        let interface_ipv6_with_prefix = self.interface_ipv6_with_prefix(interface_assignment);
        info!(
            agent_id = %agent_id,
            interface_ipv4 = %interface_ipv4_with_prefix,
            interface_ipv6 = %interface_ipv6_with_prefix,
            "Assigned relay WireGuard interface addresses"
        );

        let session = AgentSubscriptionSession::new(
            SessionIdentity::new(
                agent_id,
                agent_keys,
                relay_priv_b64,
                interface_ipv4_with_prefix,
                interface_ipv6_with_prefix,
            ),
            SessionTransport::new(tx, self.registry.clone()),
            SessionState::new(
                self.key_manager.clone(),
                self.health_trackers.clone(),
                self.lifecycle_lock.clone(),
                health_counter,
                self.relay_allocator.clone(),
            ),
        );

        tokio::spawn(async move {
            session.run().await;
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    /// List all registered agents
    pub fn list_registered_agents(&self) -> Vec<String> {
        self.key_manager.list_agents()
    }

    /// Remove an agent from the system
    pub async fn remove_agent(&self, agent_id: &str) -> bool {
        self.cleanup_registration_state(agent_id).await
    }

    /// Get agent statistics with accurate active/total counts
    #[cfg(test)]
    pub fn get_agent_stats(&self) -> AgentStats {
        let (active_count, total_count) = self.key_manager.get_agent_counts();
        let active_agents = self.key_manager.list_agents();

        AgentStats {
            total_agents: total_count,
            active_agents: active_count,
            registered_agents: active_agents,
        }
    }

    pub async fn record_health_response(
        &self,
        agent_id: &str,
        timestamp: i64,
        status: String,
    ) -> bool {
        let _guard = self.lifecycle_lock.lock().await;
        let tracker = {
            let trackers = self.health_trackers.read().await;
            trackers.get(agent_id).cloned()
        };

        match tracker {
            Some(counter) if self.key_manager.has_agent_connection(agent_id) => {
                counter.store(0, Ordering::Relaxed);
                self.key_manager.update_agent_activity(agent_id);
                debug!(
                    agent_id = %agent_id,
                    status = %status,
                    timestamp,
                    "Health response recorded"
                );
                true
            }
            _ => {
                warn!(
                    agent_id = %agent_id,
                    "Health response received for unknown agent"
                );
                false
            }
        }
    }
}

impl Default for AgentManager {
    fn default() -> Self {
        let config = Config::default();
        Self::new(&config)
    }
}

/// Statistics about registered agents
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct AgentStats {
    pub total_agents: usize,
    pub active_agents: usize,
    pub registered_agents: Vec<String>,
}

fn relay_allocator_error_to_status(err: RelayAllocatorError) -> Status {
    match err {
        RelayAllocatorError::LockPoisoned => Status::internal("IPv4 allocator lock poisoned"),
        RelayAllocatorError::EmptyPool => {
            Status::internal("Relay IPv4 pool has no usable host addresses")
        }
        RelayAllocatorError::Exhausted => {
            Status::resource_exhausted("No available relay IPv4 addresses in configured pool")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::str::FromStr;
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };
    use std::time::{Duration, SystemTime};

    use ipnet::Ipv4Net;
    use tokio::sync::{Mutex, RwLock, mpsc};
    use tonic::Request;
    use vpn9_core::control_plane::AgentSubscriptionRequest;

    use super::AgentManager;
    use crate::Config;
    use crate::device_registry::DeviceRecord;
    use crate::health_lifecycle::{
        AgentHealthTrackers, AgentLifecycleLock, cleanup_expired_agent_state,
        install_health_tracker,
    };
    use crate::key_manager::{AgentKeys, KeyManager};
    use crate::relay_allocator::RelayAllocator;
    use crate::subscription_session::{
        AgentSubscriptionSender, AgentSubscriptionSession, SessionIdentity, SessionState,
        SessionTransport,
    };

    fn make_agent_manager() -> AgentManager {
        let config = Config::default();
        AgentManager::new_with_cleanup(&config, false)
    }

    fn subscription_request(agent_id: &str) -> AgentSubscriptionRequest {
        AgentSubscriptionRequest {
            agent_id: agent_id.to_string(),
            hostname: format!("{agent_id}.example"),
            public_ip: "203.0.113.10".to_string(),
            os_version: "linux".to_string(),
            kernel_version: "6.8".to_string(),
            wg_public_key: format!("{agent_id}-public-key"),
            cpu_count: 2,
            total_memory_mb: 4096,
        }
    }

    fn device_record(id: usize) -> DeviceRecord {
        DeviceRecord {
            id: format!("device-{id}"),
            public_key: format!("device-{id}-public-key"),
            ipv6: format!("fd00::{id}"),
            allowed_ips: vec![format!("10.0.0.{id}/32")],
        }
    }

    fn test_relay_allocator() -> RelayAllocator {
        let config = Config::default();
        RelayAllocator::new(
            config.relay_ipv4_pool,
            config.relay_ipv6_pool,
            config.redis_url.as_str(),
        )
    }

    fn test_subscription_session(
        tx: AgentSubscriptionSender,
        relay_allocator: RelayAllocator,
    ) -> AgentSubscriptionSession {
        test_subscription_session_with_state(
            tx,
            KeyManager::new(),
            Arc::new(RwLock::new(HashMap::new())),
            Arc::new(AtomicU32::new(0)),
            relay_allocator,
        )
    }

    fn test_subscription_session_with_state(
        tx: AgentSubscriptionSender,
        key_manager: KeyManager,
        health_trackers: AgentHealthTrackers,
        health_counter: Arc<AtomicU32>,
        relay_allocator: RelayAllocator,
    ) -> AgentSubscriptionSession {
        test_subscription_session_with_lifecycle(
            tx,
            key_manager,
            health_trackers,
            Arc::new(Mutex::new(())),
            health_counter,
            relay_allocator,
        )
    }

    fn test_subscription_session_with_lifecycle(
        tx: AgentSubscriptionSender,
        key_manager: KeyManager,
        health_trackers: AgentHealthTrackers,
        lifecycle_lock: AgentLifecycleLock,
        health_counter: Arc<AtomicU32>,
        relay_allocator: RelayAllocator,
    ) -> AgentSubscriptionSession {
        AgentSubscriptionSession::new(
            SessionIdentity::new(
                "agent-1".to_string(),
                AgentKeys {
                    public_key: "agent-public-key".to_string(),
                    listen_port: 51820,
                },
                String::new(),
                "10.9.0.1/24".to_string(),
                String::new(),
            ),
            SessionTransport::new(tx, None),
            SessionState::new(
                key_manager,
                health_trackers,
                lifecycle_lock,
                health_counter,
                relay_allocator,
            ),
        )
    }

    #[test]
    fn test_agent_manager_creation() {
        let agent_manager = make_agent_manager();
        let stats = agent_manager.get_agent_stats();
        assert_eq!(stats.total_agents, 0);
        assert!(stats.registered_agents.is_empty());
    }

    #[test]
    fn test_list_registered_agents_empty() {
        let agent_manager = make_agent_manager();
        let agents = agent_manager.list_registered_agents();
        assert!(agents.is_empty());
    }

    #[tokio::test]
    async fn test_record_health_response_resets_counter() {
        let manager = make_agent_manager();
        manager
            .key_manager
            .register_agent("agent-1", "host-a", "agent-1-public-key")
            .expect("register agent");
        let counter = Arc::new(AtomicU32::new(2));
        {
            let mut trackers = manager.health_trackers.write().await;
            trackers.insert("agent-1".to_string(), counter.clone());
        }

        let accepted = manager
            .record_health_response("agent-1", 123, "ok".to_string())
            .await;
        assert!(accepted);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn test_record_health_response_unknown_agent() {
        let manager = make_agent_manager();
        let accepted = manager
            .record_health_response("ghost", 0, "ok".to_string())
            .await;
        assert!(!accepted);
    }

    #[tokio::test]
    async fn record_health_response_rejects_stale_tracker_without_registered_agent() {
        let manager = make_agent_manager();
        {
            let mut trackers = manager.health_trackers.write().await;
            trackers.insert("agent-1".to_string(), Arc::new(AtomicU32::new(2)));
        }

        let accepted = manager
            .record_health_response("agent-1", 123, "ok".to_string())
            .await;

        assert!(!accepted);
    }

    #[tokio::test]
    async fn stale_subscription_cleanup_does_not_remove_newer_registration_state() {
        let key_manager = KeyManager::new();
        key_manager
            .register_agent("agent-1", "old-host", "old-public-key")
            .expect("register old session");
        let relay_allocator = test_relay_allocator();
        let original_assignment = relay_allocator
            .allocate("agent-1")
            .expect("allocate relay assignment");
        let old_counter = Arc::new(AtomicU32::new(0));
        let new_counter = Arc::new(AtomicU32::new(0));
        let health_trackers = Arc::new(RwLock::new(HashMap::from([(
            "agent-1".to_string(),
            new_counter.clone(),
        )])));
        let (tx, _rx) = mpsc::channel(1);
        let old_session = test_subscription_session_with_state(
            tx,
            key_manager.clone(),
            health_trackers.clone(),
            old_counter,
            relay_allocator.clone(),
        );

        key_manager
            .register_agent("agent-1", "new-host", "new-public-key")
            .expect("register new session");

        old_session.cleanup().await;

        let active_connection = key_manager
            .get_agent_connection("agent-1")
            .expect("new registration should survive stale cleanup");
        assert_eq!(active_connection.hostname, "new-host");
        let active_tracker = health_trackers
            .read()
            .await
            .get("agent-1")
            .cloned()
            .expect("new health tracker should survive stale cleanup");
        assert!(Arc::ptr_eq(&active_tracker, &new_counter));
        assert_eq!(
            relay_allocator
                .allocate("agent-1")
                .expect("relay assignment should survive stale cleanup"),
            original_assignment
        );
    }

    #[tokio::test]
    async fn new_session_token_blocks_old_cleanup_before_key_registration_is_replaced() {
        let key_manager = KeyManager::new();
        key_manager
            .register_agent("agent-1", "old-host", "old-public-key")
            .expect("register old session");
        let relay_allocator = test_relay_allocator();
        let original_assignment = relay_allocator
            .allocate("agent-1")
            .expect("allocate relay assignment");
        let old_counter = Arc::new(AtomicU32::new(0));
        let new_counter = Arc::new(AtomicU32::new(0));
        let health_trackers = Arc::new(RwLock::new(HashMap::from([(
            "agent-1".to_string(),
            old_counter.clone(),
        )])));
        let (tx, _rx) = mpsc::channel(1);
        let old_session = test_subscription_session_with_state(
            tx,
            key_manager.clone(),
            health_trackers.clone(),
            old_counter,
            relay_allocator.clone(),
        );

        install_health_tracker(&health_trackers, "agent-1", new_counter.clone()).await;
        old_session.cleanup().await;

        let active_connection = key_manager
            .get_agent_connection("agent-1")
            .expect("existing registration should survive stale cleanup");
        assert_eq!(active_connection.hostname, "old-host");
        let active_tracker = health_trackers
            .read()
            .await
            .get("agent-1")
            .cloned()
            .expect("new session token should stay active");
        assert!(Arc::ptr_eq(&active_tracker, &new_counter));
        assert_eq!(
            relay_allocator
                .allocate("agent-1")
                .expect("relay assignment should survive stale cleanup"),
            original_assignment
        );
    }

    #[tokio::test]
    async fn lifecycle_lock_serializes_reconnect_transition_against_old_cleanup() {
        let key_manager = KeyManager::new();
        key_manager
            .register_agent("agent-1", "old-host", "old-public-key")
            .expect("register old session");
        let relay_allocator = test_relay_allocator();
        let original_assignment = relay_allocator
            .allocate("agent-1")
            .expect("allocate relay assignment");
        let old_counter = Arc::new(AtomicU32::new(0));
        let new_counter = Arc::new(AtomicU32::new(0));
        let health_trackers = Arc::new(RwLock::new(HashMap::from([(
            "agent-1".to_string(),
            old_counter.clone(),
        )])));
        let lifecycle_lock = Arc::new(Mutex::new(()));
        let (tx, _rx) = mpsc::channel(1);
        let old_session = test_subscription_session_with_lifecycle(
            tx,
            key_manager.clone(),
            health_trackers.clone(),
            lifecycle_lock.clone(),
            old_counter,
            relay_allocator.clone(),
        );

        let reconnect_guard = lifecycle_lock.lock().await;
        let cleanup_task = tokio::spawn(async move {
            old_session.cleanup().await;
        });
        tokio::task::yield_now().await;
        assert!(!cleanup_task.is_finished());

        install_health_tracker(&health_trackers, "agent-1", new_counter.clone()).await;
        key_manager
            .register_agent("agent-1", "new-host", "new-public-key")
            .expect("register new session");
        drop(reconnect_guard);
        cleanup_task.await.expect("cleanup task should finish");

        let active_connection = key_manager
            .get_agent_connection("agent-1")
            .expect("new registration should survive old cleanup");
        assert_eq!(active_connection.hostname, "new-host");
        let active_tracker = health_trackers
            .read()
            .await
            .get("agent-1")
            .cloned()
            .expect("new session token should stay active");
        assert!(Arc::ptr_eq(&active_tracker, &new_counter));
        assert_eq!(
            relay_allocator
                .allocate("agent-1")
                .expect("relay assignment should survive old cleanup"),
            original_assignment
        );
    }

    #[tokio::test]
    async fn remove_agent_clears_health_tracker_and_rejects_late_health_response() {
        let manager = make_agent_manager();
        let response = manager
            .subscribe_agent(Request::new(subscription_request("agent-1")))
            .await;
        assert!(response.is_ok());

        assert!(manager.remove_agent("agent-1").await);

        let accepted = manager
            .record_health_response("agent-1", 123, "ok".to_string())
            .await;
        assert!(!accepted);
        assert!(!manager.health_trackers.read().await.contains_key("agent-1"));
    }

    #[tokio::test]
    async fn cleanup_expired_agents_removes_health_trackers() {
        let manager = make_agent_manager();

        let response = manager
            .subscribe_agent(Request::new(subscription_request("agent-1")))
            .await;
        assert!(response.is_ok());
        age_agent_connection(&manager.key_manager, "agent-1", Duration::from_secs(301));

        let expired_agents = cleanup_expired_agent_state(
            &manager.key_manager,
            &manager.relay_allocator,
            &manager.health_trackers,
            &manager.lifecycle_lock,
        )
        .await;
        assert_eq!(expired_agents, vec!["agent-1".to_string()]);

        let accepted = manager
            .record_health_response("agent-1", 123, "ok".to_string())
            .await;
        assert!(!accepted);
        assert!(!manager.health_trackers.read().await.contains_key("agent-1"));
    }

    fn age_agent_connection(key_manager: &KeyManager, agent_id: &str, age: Duration) {
        key_manager.set_agent_last_seen_for_test(agent_id, SystemTime::now() - age);
    }

    #[tokio::test]
    async fn seed_peer_messages_stops_when_client_is_disconnected() {
        let relay_allocator = test_relay_allocator();
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let session = test_subscription_session(tx, relay_allocator);
        let devices = (1..=75).map(device_record).collect::<Vec<_>>();

        assert!(!session.seed_peer_messages(&devices).await);
    }

    #[tokio::test]
    async fn subscribe_agent_cleans_registration_state_when_relay_pool_is_exhausted() {
        let config = Config {
            relay_ipv4_pool: Ipv4Net::from_str("10.9.0.0/30").expect("valid cidr"),
            redis_url: "redis://127.0.0.1:0".to_string(),
            ..Default::default()
        };
        let manager = AgentManager::new_with_cleanup(&config, false);

        let first = manager
            .subscribe_agent(Request::new(subscription_request("agent-1")))
            .await;
        assert!(first.is_ok());
        let second = manager
            .subscribe_agent(Request::new(subscription_request("agent-2")))
            .await;
        assert!(second.is_ok());

        let failed = manager
            .subscribe_agent(Request::new(subscription_request("agent-3")))
            .await;
        assert!(matches!(failed, Err(status) if status.code() == tonic::Code::ResourceExhausted));

        assert!(
            !manager
                .list_registered_agents()
                .iter()
                .any(|agent| agent == "agent-3")
        );
        assert!(!manager.health_trackers.read().await.contains_key("agent-3"));
    }
}
