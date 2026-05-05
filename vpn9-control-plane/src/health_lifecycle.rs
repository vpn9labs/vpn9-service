use std::collections::HashMap;
use std::sync::{Arc, atomic::AtomicU32};

use tokio::sync::{Mutex, RwLock};

use crate::key_manager::KeyManager;
use crate::relay_allocator::RelayAllocator;

pub(crate) type AgentHealthTrackers = Arc<RwLock<HashMap<String, Arc<AtomicU32>>>>;
pub(crate) type AgentLifecycleLock = Arc<Mutex<()>>;

async fn remove_health_tracker(health_trackers: &AgentHealthTrackers, agent_id: &str) {
    let mut trackers = health_trackers.write().await;
    trackers.remove(agent_id);
}

pub(crate) async fn cleanup_registration_state(
    key_manager: &KeyManager,
    relay_allocator: &RelayAllocator,
    health_trackers: &AgentHealthTrackers,
    agent_id: &str,
) -> bool {
    remove_health_tracker(health_trackers, agent_id).await;
    remove_agent_keys_and_release(key_manager, relay_allocator, agent_id)
}

pub(crate) async fn install_health_tracker(
    health_trackers: &AgentHealthTrackers,
    agent_id: &str,
    session_counter: Arc<AtomicU32>,
) {
    let mut trackers = health_trackers.write().await;
    trackers.insert(agent_id.to_string(), session_counter);
}

pub(crate) async fn remove_session_health_tracker(
    health_trackers: &AgentHealthTrackers,
    agent_id: &str,
    session_counter: &Arc<AtomicU32>,
) -> bool {
    let mut trackers = health_trackers.write().await;
    let Some(active_counter) = trackers.get(agent_id) else {
        return false;
    };

    if !Arc::ptr_eq(active_counter, session_counter) {
        return false;
    }

    trackers.remove(agent_id);
    true
}

pub(crate) async fn cleanup_session_owned_state(
    key_manager: &KeyManager,
    relay_allocator: &RelayAllocator,
    health_trackers: &AgentHealthTrackers,
    agent_id: &str,
    session_counter: &Arc<AtomicU32>,
) -> bool {
    if !remove_session_health_tracker(health_trackers, agent_id, session_counter).await {
        return false;
    }

    remove_agent_keys_and_release(key_manager, relay_allocator, agent_id)
}

fn remove_agent_keys_and_release(
    key_manager: &KeyManager,
    relay_allocator: &RelayAllocator,
    agent_id: &str,
) -> bool {
    let removed = key_manager.remove_agent_keys(agent_id);
    if removed {
        relay_allocator.release(agent_id);
    }
    removed
}

async fn remove_health_trackers(health_trackers: &AgentHealthTrackers, agent_ids: &[String]) {
    let mut trackers = health_trackers.write().await;
    for agent_id in agent_ids {
        trackers.remove(agent_id);
    }
}

pub(crate) async fn cleanup_expired_agent_state(
    key_manager: &KeyManager,
    relay_allocator: &RelayAllocator,
    health_trackers: &AgentHealthTrackers,
    lifecycle_lock: &AgentLifecycleLock,
) -> Vec<String> {
    let _guard = lifecycle_lock.lock().await;
    let expired_agents = key_manager.cleanup_expired_agents();
    if expired_agents.is_empty() {
        return expired_agents;
    }

    remove_health_trackers(health_trackers, &expired_agents).await;
    relay_allocator.cleanup(&expired_agents);
    expired_agents
}
