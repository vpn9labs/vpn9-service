use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use ipnet::{Ipv4Net, Ipv6Net};
use redis::Commands;
use tracing::{debug, warn};

const IPV4_ALLOC_HASH_KEY: &str = "vpn9:allocator:relay_ipv4";

#[derive(Debug)]
pub(crate) enum RelayAllocatorError {
    LockPoisoned,
    EmptyPool,
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InterfaceAssignment {
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
}

#[derive(Clone)]
pub(crate) struct RelayAllocator {
    state: Arc<Mutex<Ipv4AllocatorState>>,
    store: Option<Arc<redis::Client>>,
    ipv4_first_host: u32,
    ipv4_host_capacity: u32,
    ipv4_prefix_len: u8,
    ipv6_pool: Option<Ipv6Net>,
}

#[derive(Debug, Default)]
struct Ipv4AllocatorState {
    assignments: HashMap<String, InterfaceAssignment>,
    in_use: HashSet<Ipv4Addr>,
    next_cursor: u32,
}

impl Ipv4AllocatorState {
    fn release_assignment(&mut self, agent_id: &str) -> bool {
        self.assignments
            .remove(agent_id)
            .map(|assignment| {
                self.in_use.remove(&assignment.ipv4);
                true
            })
            .unwrap_or(false)
    }
}

impl RelayAllocator {
    pub fn new(
        relay_ipv4_pool: Ipv4Net,
        relay_ipv6_pool: Option<Ipv6Net>,
        redis_url: &str,
    ) -> Self {
        let (ipv4_first_host, host_capacity) = calculate_ipv4_pool_bounds(relay_ipv4_pool);

        assert!(
            host_capacity > 0,
            "Relay IPv4 pool {relay_ipv4_pool} has no usable host addresses"
        );

        let mut state = Ipv4AllocatorState::default();
        let store = match redis::Client::open(redis_url) {
            Ok(client) => {
                if let Err(err) = hydrate_ipv4_allocator_state(
                    &client,
                    ipv4_first_host,
                    host_capacity,
                    relay_ipv6_pool,
                    &mut state,
                ) {
                    warn!(error = %err, "Failed to hydrate relay IPv4 allocator from Redis");
                }
                Some(Arc::new(client))
            }
            Err(err) => {
                warn!(error = %err, "Failed to initialize Redis client for relay IPv4 allocator");
                None
            }
        };

        Self {
            state: Arc::new(Mutex::new(state)),
            store,
            ipv4_first_host,
            ipv4_host_capacity: host_capacity,
            ipv4_prefix_len: relay_ipv4_pool.prefix_len(),
            ipv6_pool: relay_ipv6_pool,
        }
    }

    pub fn allocate(&self, agent_id: &str) -> Result<InterfaceAssignment, RelayAllocatorError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| RelayAllocatorError::LockPoisoned)?;

        if let Some(existing) = state.assignments.get(agent_id) {
            return Ok(*existing);
        }

        if let Some(restored) = self.try_restore_persisted_assignment(agent_id, &mut state) {
            return Ok(restored);
        }

        if self.ipv4_host_capacity == 0 {
            return Err(RelayAllocatorError::EmptyPool);
        }

        let mut newly_assigned: Option<InterfaceAssignment> = None;
        for _ in 0..self.ipv4_host_capacity {
            let offset = state.next_cursor % self.ipv4_host_capacity;
            state.next_cursor = state.next_cursor.wrapping_add(1);
            let candidate_u32 = self.ipv4_first_host + offset;
            let candidate = Ipv4Addr::from(candidate_u32);
            if state.in_use.insert(candidate) {
                let assignment = InterfaceAssignment {
                    ipv4: candidate,
                    ipv6: self.ipv6_from_offset(offset),
                };
                state.assignments.insert(agent_id.to_string(), assignment);
                newly_assigned = Some(assignment);
                break;
            }
        }

        let assignment = newly_assigned.ok_or(RelayAllocatorError::Exhausted)?;
        drop(state);

        if let Some(store) = self.store.as_ref()
            && let Err(err) = persist_assignment(store, agent_id, &assignment)
        {
            warn!(
                agent_id = %agent_id,
                ipv4 = %assignment.ipv4,
                error = %err,
                "Failed to persist relay IPv4 assignment"
            );
        }

        Ok(assignment)
    }

    pub fn release(&self, agent_id: &str) {
        let removed_from_memory = if let Ok(mut state) = self.state.lock() {
            state.release_assignment(agent_id)
        } else {
            false
        };

        if let Some(store) = self.store.as_ref() {
            if let Err(err) = remove_persisted_assignment(store, agent_id) {
                warn!(
                    agent_id = %agent_id,
                    error = %err,
                    "Failed to remove persisted relay IPv4 assignment"
                );
            } else if removed_from_memory {
                debug!(
                    agent_id = %agent_id,
                    "Removed persisted relay IPv4 assignment"
                );
            }
        }
    }

    pub fn cleanup(&self, agent_ids: &[String]) -> Vec<String> {
        let removed_agents = if let Ok(mut state) = self.state.lock() {
            agent_ids
                .iter()
                .filter(|agent| state.release_assignment(agent))
                .cloned()
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        if let Some(store) = self.store.as_ref()
            && !removed_agents.is_empty()
            && let Err(err) = remove_persisted_assignments(store, &removed_agents)
        {
            warn!(
                error = %err,
                removed_agents = ?removed_agents,
                "Failed to remove persisted relay IPv4 assignments for expired agents"
            );
        }

        removed_agents
    }

    pub fn ipv4_prefix_len(&self) -> u8 {
        self.ipv4_prefix_len
    }

    pub fn ipv6_prefix_len(&self) -> Option<u8> {
        self.ipv6_pool.map(|pool| pool.prefix_len())
    }

    fn assignment_from_ipv4(&self, ipv4: Ipv4Addr) -> Option<InterfaceAssignment> {
        let offset = offset_from_ipv4(ipv4, self.ipv4_first_host, self.ipv4_host_capacity)?;
        Some(InterfaceAssignment {
            ipv4,
            ipv6: self.ipv6_from_offset(offset),
        })
    }

    fn ipv6_from_offset(&self, offset: u32) -> Option<Ipv6Addr> {
        ipv6_from_pool_offset(self.ipv6_pool, offset)
    }

    fn try_restore_persisted_assignment(
        &self,
        agent_id: &str,
        state: &mut Ipv4AllocatorState,
    ) -> Option<InterfaceAssignment> {
        let store = self.store.as_ref()?;

        match store.get_connection() {
            Ok(mut conn) => {
                let persisted: redis::RedisResult<Option<String>> =
                    conn.hget(IPV4_ALLOC_HASH_KEY, agent_id);
                match persisted {
                    Ok(Some(ip_str)) => self.restore_persisted_ip(agent_id, &ip_str, state),
                    Ok(None) => None,
                    Err(err) => {
                        warn!(
                            agent_id = %agent_id,
                            error = %err,
                            "Failed to read persisted relay IPv4 assignment"
                        );
                        None
                    }
                }
            }
            Err(err) => {
                warn!(
                    agent_id = %agent_id,
                    error = %err,
                    "Failed to open Redis connection for relay IPv4 allocator"
                );
                None
            }
        }
    }

    fn restore_persisted_ip(
        &self,
        agent_id: &str,
        ip_str: &str,
        state: &mut Ipv4AllocatorState,
    ) -> Option<InterfaceAssignment> {
        let ipv4 = match ip_str.parse::<Ipv4Addr>() {
            Ok(ipv4) => ipv4,
            Err(err) => {
                warn!(
                    agent_id = %agent_id,
                    entry = %ip_str,
                    error = %err,
                    "Failed to parse persisted relay IPv4 assignment"
                );
                return None;
            }
        };

        let Some(assignment) = self.assignment_from_ipv4(ipv4) else {
            warn!(
                agent_id = %agent_id,
                ipv4 = %ipv4,
                "Persisted relay IPv4 outside configured pool; allocating new address"
            );
            return None;
        };

        if !state.in_use.insert(ipv4) {
            warn!(
                agent_id = %agent_id,
                ipv4 = %ipv4,
                "Persisted relay IPv4 already marked as in use; allocating new address"
            );
            return None;
        }

        state.assignments.insert(agent_id.to_string(), assignment);
        debug!(
            agent_id = %agent_id,
            ipv4 = %ipv4,
            "Restored relay IPv4 assignment from Redis"
        );
        Some(assignment)
    }
}

fn calculate_ipv4_pool_bounds(relay_ipv4_pool: Ipv4Net) -> (u32, u32) {
    let network = relay_ipv4_pool.network();
    let broadcast = relay_ipv4_pool.broadcast();
    let network_u32 = u32::from(network);
    let broadcast_u32 = u32::from(broadcast);
    let total_space = broadcast_u32.saturating_sub(network_u32);
    let host_capacity = total_space.saturating_sub(1);
    let ipv4_first_host = network_u32 + 1;
    (ipv4_first_host, host_capacity)
}

fn hydrate_ipv4_allocator_state(
    client: &redis::Client,
    ipv4_first_host: u32,
    host_capacity: u32,
    relay_ipv6_pool: Option<Ipv6Net>,
    state: &mut Ipv4AllocatorState,
) -> Result<(), redis::RedisError> {
    let mut conn = client.get_connection()?;
    let persisted: HashMap<String, String> = conn.hgetall(IPV4_ALLOC_HASH_KEY)?;
    for (agent_id, ipv4_str) in persisted {
        hydrate_persisted_assignment(
            state,
            &agent_id,
            &ipv4_str,
            ipv4_first_host,
            host_capacity,
            relay_ipv6_pool,
        );
    }

    state.next_cursor = state.assignments.len() as u32;
    debug!(
        restored_assignments = state.assignments.len(),
        "Hydrated relay IPv4 allocator state from Redis"
    );
    Ok(())
}

fn hydrate_persisted_assignment(
    state: &mut Ipv4AllocatorState,
    agent_id: &str,
    ipv4_str: &str,
    ipv4_first_host: u32,
    host_capacity: u32,
    relay_ipv6_pool: Option<Ipv6Net>,
) {
    let ipv4 = match ipv4_str.parse::<Ipv4Addr>() {
        Ok(ipv4) => ipv4,
        Err(err) => {
            warn!(
                agent_id = %agent_id,
                entry = %ipv4_str,
                error = %err,
                "Invalid IPv4 stored for relay assignment; skipping"
            );
            return;
        }
    };

    let ipv4_u32 = u32::from(ipv4);
    if ipv4_u32 < ipv4_first_host {
        warn!(
            agent_id = %agent_id,
            ipv4 = %ipv4,
            "Persisted relay IPv4 is below configured pool; skipping"
        );
        return;
    }

    let offset = ipv4_u32 - ipv4_first_host;
    if offset >= host_capacity {
        warn!(
            agent_id = %agent_id,
            ipv4 = %ipv4,
            "Persisted relay IPv4 outside configured pool; skipping"
        );
        return;
    }

    if !state.in_use.insert(ipv4) {
        warn!(
            agent_id = %agent_id,
            ipv4 = %ipv4,
            "Duplicate relay IPv4 assignment detected during hydration; skipping"
        );
        return;
    }

    state.assignments.insert(
        agent_id.to_string(),
        InterfaceAssignment {
            ipv4,
            ipv6: ipv6_from_pool_offset(relay_ipv6_pool, offset),
        },
    );
}

fn offset_from_ipv4(ipv4: Ipv4Addr, ipv4_first_host: u32, host_capacity: u32) -> Option<u32> {
    let ipv4_u32 = u32::from(ipv4);
    if ipv4_u32 < ipv4_first_host {
        return None;
    }

    let offset = ipv4_u32 - ipv4_first_host;
    (offset < host_capacity).then_some(offset)
}

fn ipv6_from_pool_offset(ipv6_pool: Option<Ipv6Net>, offset: u32) -> Option<Ipv6Addr> {
    ipv6_pool.map(|pool| {
        let base = u128::from(pool.network());
        let candidate_host = base + u128::from(offset) + 1;
        Ipv6Addr::from(candidate_host)
    })
}

fn persist_assignment(
    store: &redis::Client,
    agent_id: &str,
    assignment: &InterfaceAssignment,
) -> Result<(), redis::RedisError> {
    let mut conn = store.get_connection()?;
    let mut pipe = redis::pipe();
    pipe.cmd("HSET")
        .arg(IPV4_ALLOC_HASH_KEY)
        .arg(agent_id)
        .arg(assignment.ipv4.to_string());
    pipe.query::<()>(&mut conn)?;
    Ok(())
}

fn remove_persisted_assignment(
    store: &redis::Client,
    agent_id: &str,
) -> Result<(), redis::RedisError> {
    let mut conn = store.get_connection()?;
    redis::cmd("HDEL")
        .arg(IPV4_ALLOC_HASH_KEY)
        .arg(agent_id)
        .query::<()>(&mut conn)?;
    Ok(())
}

fn remove_persisted_assignments(
    store: &redis::Client,
    agent_ids: &[String],
) -> Result<(), redis::RedisError> {
    if agent_ids.is_empty() {
        return Ok(());
    }
    let mut conn = store.get_connection()?;
    let mut cmd = redis::cmd("HDEL");
    cmd.arg(IPV4_ALLOC_HASH_KEY);
    for agent in agent_ids {
        cmd.arg(agent);
    }
    let _: usize = cmd.query(&mut conn)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn in_memory_allocator() -> RelayAllocator {
        RelayAllocator::new(
            Ipv4Net::from_str("10.9.0.0/30").expect("valid cidr"),
            Some(Ipv6Net::from_str("fd00:9::/126").expect("valid cidr")),
            "redis://127.0.0.1:0",
        )
    }

    #[test]
    fn allocate_returns_stable_assignment_for_agent() {
        let allocator = in_memory_allocator();

        let first = allocator.allocate("agent-1").expect("allocation succeeds");
        let second = allocator.allocate("agent-1").expect("allocation succeeds");

        assert_eq!(first, second);
        assert_eq!(first.ipv4, Ipv4Addr::new(10, 9, 0, 1));
        assert_eq!(first.ipv6, Some(Ipv6Addr::from_str("fd00:9::1").unwrap()));
    }

    #[test]
    fn release_makes_address_available_again() {
        let allocator = in_memory_allocator();

        let first = allocator.allocate("agent-1").expect("allocation succeeds");
        allocator.release("agent-1");
        allocator.allocate("agent-2").expect("allocation succeeds");
        let reused = allocator.allocate("agent-3").expect("allocation succeeds");

        assert_eq!(first.ipv4, reused.ipv4);
    }

    #[test]
    fn cleanup_releases_only_assigned_agents() {
        let allocator = in_memory_allocator();
        let first = allocator.allocate("agent-1").expect("allocation succeeds");
        let second = allocator.allocate("agent-2").expect("allocation succeeds");

        let removed = allocator.cleanup(&["agent-1".to_string(), "ghost".to_string()]);
        let third = allocator.allocate("agent-3").expect("allocation succeeds");

        assert_eq!(removed, vec!["agent-1".to_string()]);
        assert_eq!(third.ipv4, first.ipv4);
        assert_eq!(
            allocator
                .allocate("agent-2")
                .expect("agent-2 remains assigned"),
            second
        );
    }

    #[test]
    fn exhausted_pool_reports_error() {
        let allocator = in_memory_allocator();

        allocator.allocate("agent-1").expect("allocation succeeds");
        allocator.allocate("agent-2").expect("allocation succeeds");

        assert!(matches!(
            allocator.allocate("agent-3"),
            Err(RelayAllocatorError::Exhausted)
        ));
    }
}
