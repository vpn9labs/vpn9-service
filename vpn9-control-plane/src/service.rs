use std::sync::Arc;

use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::info;

use vpn9_core::control_plane::{
    AgentSubscriptionMessage, AgentSubscriptionRequest, HealthAck, HealthResponse,
    control_plane_server::ControlPlane,
};

use crate::agent_manager::AgentManager;
use crate::config::Config;
use crate::device_registry::DeviceRegistry;
use crate::keystore::StrongBoxKeystore;

#[derive(Debug, thiserror::Error)]
pub enum ControlPlaneError {
    #[error("Failed to connect to Redis at {url}: {source}")]
    RegistryConnect {
        url: String,
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[error("Failed initial device registry sync: {source}")]
    RegistrySync {
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[error("Failed to initialize keystore: {source}")]
    Keystore {
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

pub(crate) struct ControlPlaneDeps {
    config: Config,
    registry: Option<Arc<DeviceRegistry>>,
    keystore: Option<Arc<StrongBoxKeystore>>,
    start_cleanup: bool,
}

impl ControlPlaneDeps {
    fn new(config: Config) -> Self {
        Self {
            config,
            registry: None,
            keystore: None,
            start_cleanup: true,
        }
    }

    pub(crate) async fn for_production(config: Config) -> Result<Self, ControlPlaneError> {
        let registry = initialize_registry(&config).await?;
        let keystore = initialize_keystore(&config).await?;

        Ok(Self::new(config)
            .with_registry(registry)
            .with_keystore(keystore))
    }

    fn with_registry(mut self, registry: Arc<DeviceRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }

    fn with_keystore(mut self, keystore: Arc<StrongBoxKeystore>) -> Self {
        self.keystore = Some(keystore);
        self
    }

    #[cfg(test)]
    fn with_cleanup(mut self, start_cleanup: bool) -> Self {
        self.start_cleanup = start_cleanup;
        self
    }
}

/// Main VPN9 Control Plane service that implements the gRPC interface
pub struct VPN9ControlPlane {
    config: Config,
    agent_manager: AgentManager,
    registry: Option<Arc<DeviceRegistry>>,
}

impl VPN9ControlPlane {
    /// Create a new VPN9ControlPlane service instance
    pub fn new(config: Config) -> Self {
        Self::from_deps(ControlPlaneDeps::new(config))
    }

    pub(crate) fn from_deps(deps: ControlPlaneDeps) -> Self {
        info!(
            version = %deps.config.current_version,
            registry_enabled = deps.registry.is_some(),
            keystore_enabled = deps.keystore.is_some(),
            cleanup_enabled = deps.start_cleanup,
            "Initializing VPN9 Control Plane service"
        );

        let agent_manager = AgentManager::new_with_cleanup_with_registry(
            &deps.config,
            deps.start_cleanup,
            deps.registry.clone(),
            deps.keystore,
        );

        Self {
            config: deps.config,
            agent_manager,
            registry: deps.registry,
        }
    }

    /// Get the current version of the control plane
    pub fn current_version(&self) -> &str {
        &self.config.current_version
    }

    /// List all registered agents
    pub fn list_registered_agents(&self) -> Vec<String> {
        self.agent_manager.list_registered_agents()
    }

    /// Get agent statistics
    #[cfg(test)]
    pub(crate) fn get_agent_stats(&self) -> crate::agent_manager::AgentStats {
        self.agent_manager.get_agent_stats()
    }

    /// Remove an agent from the system
    pub async fn remove_agent(&self, agent_id: &str) -> bool {
        self.agent_manager.remove_agent(agent_id).await
    }
}

#[tonic::async_trait]
impl ControlPlane for VPN9ControlPlane {
    type SubscribeAgentStream = ReceiverStream<Result<AgentSubscriptionMessage, Status>>;

    /// Handle agent subscription and registration requests
    async fn subscribe_agent(
        &self,
        request: Request<AgentSubscriptionRequest>,
    ) -> Result<Response<Self::SubscribeAgentStream>, Status> {
        if self.registry.is_some() {
            info!("Device registry available; seeding peers on subscribe");
        }
        self.agent_manager.subscribe_agent(request).await
    }

    async fn report_health(
        &self,
        request: Request<HealthResponse>,
    ) -> Result<Response<HealthAck>, Status> {
        let body = request.into_inner();
        let accepted = self
            .agent_manager
            .record_health_response(&body.agent_id, body.timestamp, body.status)
            .await;
        Ok(Response::new(HealthAck { accepted }))
    }
}

async fn initialize_registry(config: &Config) -> Result<Arc<DeviceRegistry>, ControlPlaneError> {
    let registry = Arc::new(
        DeviceRegistry::new(&config.redis_url)
            .await
            .map_err(|source| ControlPlaneError::RegistryConnect {
                url: config.redis_url.clone(),
                source,
            })?,
    );
    registry
        .full_sync()
        .await
        .map_err(|source| ControlPlaneError::RegistrySync { source })?;
    registry
        .clone()
        .start_polling(config.registry_poll_interval_secs);
    Ok(registry)
}

async fn initialize_keystore(config: &Config) -> Result<Arc<StrongBoxKeystore>, ControlPlaneError> {
    StrongBoxKeystore::from_env(&config.redis_url)
        .await
        .map(Arc::new)
        .map_err(|source| ControlPlaneError::Keystore { source })
}

#[cfg(test)]
mod tests {
    use super::{ControlPlaneDeps, VPN9ControlPlane};
    use crate::Config;

    fn create_test_service() -> VPN9ControlPlane {
        let config = Config::default();

        VPN9ControlPlane::from_deps(ControlPlaneDeps::new(config).with_cleanup(false))
    }

    #[test]
    fn test_service_creation() {
        let service = create_test_service();
        assert_eq!(service.current_version(), "1.0.0");
    }

    #[test]
    fn test_list_registered_agents_empty() {
        let service = create_test_service();
        let agents = service.list_registered_agents();
        assert!(agents.is_empty());
    }

    #[test]
    fn test_get_agent_stats() {
        let service = create_test_service();
        let stats = service.get_agent_stats();
        assert_eq!(stats.total_agents, 0);
        assert_eq!(stats.active_agents, 0);
        assert!(stats.registered_agents.is_empty());
    }
}
