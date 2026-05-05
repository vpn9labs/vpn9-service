use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use tracing::info;

const RELAY_LISTEN_PORT: u32 = 51820;

#[derive(Clone, Debug)]
pub(crate) struct AgentKeys {
    pub(crate) public_key: String,
    pub(crate) listen_port: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct AgentConnection {
    last_seen: SystemTime,
    #[cfg(test)]
    pub(crate) hostname: String,
}

impl AgentConnection {
    fn new(hostname: &str) -> Self {
        #[cfg(not(test))]
        let _ = hostname;

        Self {
            last_seen: SystemTime::now(),
            #[cfg(test)]
            hostname: hostname.to_string(),
        }
    }

    fn update_last_seen(&mut self) {
        self.last_seen = SystemTime::now();
    }

    fn is_expired(&self, timeout: Duration) -> bool {
        self.last_seen.elapsed().unwrap_or(Duration::MAX) > timeout
    }
}

#[derive(Clone, Debug)]
pub(crate) struct KeyManager {
    agent_connections: Arc<Mutex<HashMap<String, AgentConnection>>>,
    connection_timeout: Duration,
}

impl KeyManager {
    pub(crate) fn new() -> Self {
        Self {
            agent_connections: Arc::new(Mutex::new(HashMap::new())),
            connection_timeout: Duration::from_secs(300),
        }
    }

    fn connections(&self) -> MutexGuard<'_, HashMap<String, AgentConnection>> {
        self.agent_connections
            .lock()
            .expect("agent connection registry lock poisoned")
    }

    /// Register a new agent connection with agent-provided public key.
    pub(crate) fn register_agent(
        &self,
        agent_id: &str,
        hostname: &str,
        agent_public_key: &str,
    ) -> Result<AgentKeys, Box<dyn std::error::Error>> {
        let listen_port = RELAY_LISTEN_PORT;
        let agent_keys = AgentKeys {
            public_key: agent_public_key.to_string(),
            listen_port,
        };

        let connection = AgentConnection::new(hostname);

        {
            let mut connections = self.connections();
            connections.insert(agent_id.to_string(), connection);
        }

        info!(
            agent_id = %agent_id,
            agent_public_key = %agent_public_key,
            listen_port,
            "Registered agent with WireGuard configuration"
        );

        Ok(agent_keys)
    }

    /// Update agent's last seen timestamp.
    pub(crate) fn update_agent_activity(&self, agent_id: &str) {
        let mut connections = self.connections();
        if let Some(connection) = connections.get_mut(agent_id) {
            connection.update_last_seen();
        }
    }

    pub(crate) fn has_agent_connection(&self, agent_id: &str) -> bool {
        let connections = self.connections();
        connections.contains_key(agent_id)
    }

    /// Get agent connection info.
    #[cfg(test)]
    pub(crate) fn get_agent_connection(&self, agent_id: &str) -> Option<AgentConnection> {
        let connections = self.connections();
        connections.get(agent_id).cloned()
    }

    /// Remove agent connection and keys.
    pub(crate) fn remove_agent_keys(&self, agent_id: &str) -> bool {
        let mut connections = self.connections();
        connections.remove(agent_id).is_some()
    }

    /// Clean up expired agent connections.
    pub(crate) fn cleanup_expired_agents(&self) -> Vec<String> {
        let mut connections = self.connections();
        let mut expired_agents = Vec::new();

        connections.retain(|agent_id, connection| {
            if connection.is_expired(self.connection_timeout) {
                expired_agents.push(agent_id.clone());
                false
            } else {
                true
            }
        });

        expired_agents
    }

    /// List all active agents (non-expired).
    pub(crate) fn list_agents(&self) -> Vec<String> {
        let connections = self.connections();
        connections
            .iter()
            .filter(|(_, conn)| !conn.is_expired(self.connection_timeout))
            .map(|(agent_id, _)| agent_id.clone())
            .collect()
    }

    /// Get count of active vs total agents.
    #[cfg(test)]
    pub(crate) fn get_agent_counts(&self) -> (usize, usize) {
        let connections = self.connections();
        let total = connections.len();
        let active = connections
            .values()
            .filter(|conn| !conn.is_expired(self.connection_timeout))
            .count();
        (active, total)
    }

    #[cfg(test)]
    pub(crate) fn set_agent_last_seen_for_test(&self, agent_id: &str, last_seen: SystemTime) {
        let mut connections = self.connections();
        let connection = connections
            .get_mut(agent_id)
            .expect("agent should be registered");
        connection.last_seen = last_seen;
    }
}

impl Default for KeyManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc as std_mpsc;
    use std::time::Duration as StdDuration;

    use tracing::span;
    use tracing::{Event, Metadata, Subscriber};

    use super::KeyManager;

    const TEST_PUBLIC_KEY_1: &str = "FxDknS+tXYeK478okCCqnbnA01W8P5n+nYEs3y9RelE=";
    const TEST_PUBLIC_KEY_2: &str = "vv6L6U/VUdyojOQMua5a/jWG91P3yn7su91EN3NmKF8=";

    #[test]
    fn test_register_agent_port_is_stable_51820() {
        let km = KeyManager::new();
        let keys1 = km
            .register_agent("agent-1", "host-a", TEST_PUBLIC_KEY_1)
            .expect("register");
        assert_eq!(keys1.listen_port, 51820);
        let keys2 = km
            .register_agent("agent-2", "host-b", TEST_PUBLIC_KEY_2)
            .expect("register");
        assert_eq!(keys2.listen_port, 51820);
    }

    #[test]
    fn register_agent_logs_after_releasing_connection_lock() {
        let km = KeyManager::new();
        let subscriber = ReentrantRegistrationSubscriber { km: km.clone() };
        let (done_tx, done_rx) = std_mpsc::channel();

        let worker = std::thread::spawn(move || {
            tracing::subscriber::with_default(subscriber, || {
                km.register_agent("agent-1", "host-a", TEST_PUBLIC_KEY_1)
                    .expect("register");
            });
            done_tx.send(()).expect("test receiver is alive");
        });

        done_rx
            .recv_timeout(StdDuration::from_secs(1))
            .expect("register_agent should not deadlock while emitting its log event");
        worker.join().expect("registration worker should finish");
    }

    struct ReentrantRegistrationSubscriber {
        km: KeyManager,
    }

    impl Subscriber for ReentrantRegistrationSubscriber {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }

        fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

        fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

        fn event(&self, _event: &Event<'_>) {
            let _ = self.km.get_agent_counts();
        }

        fn enter(&self, _span: &span::Id) {}

        fn exit(&self, _span: &span::Id) {}
    }
}
