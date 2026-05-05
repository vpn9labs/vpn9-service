use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

#[cfg(target_os = "macos")]
use defguard_wireguard_rs::Userspace;
use defguard_wireguard_rs::{InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi};
use tracing::{debug, info, warn};
use zeroize::Zeroize;

use crate::WireGuardError;
use crate::routing::RouteManager;
use crate::wireguard_config::{self, ConfigGuard, InterfaceSpec, WireGuardConfig};
use crate::wireguard_forwarding::ForwardingController;
use crate::wireguard_peer::{self, PeerSpec};

#[derive(Clone, Debug)]
pub struct PeerSnapshot {
    pub public_key: String,
    pub last_handshake: Option<SystemTime>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub persistent_keepalive_interval: Option<u16>,
}

pub struct WireGuardManager {
    config: Arc<Mutex<Option<WireGuardConfig>>>,
    #[cfg(not(target_os = "macos"))]
    wg_api: Arc<Mutex<Option<WGApi<Kernel>>>>,
    #[cfg(target_os = "macos")]
    wg_api: Arc<Mutex<Option<WGApi<Userspace>>>>,
    interface_configured: Arc<Mutex<bool>>,
    forwarding: ForwardingController,
    route_manager: Arc<Mutex<RouteManager>>,
    peer_routes: Arc<Mutex<HashMap<String, Vec<String>>>>,
}

impl WireGuardManager {
    pub fn new() -> Self {
        Self {
            config: Arc::new(Mutex::new(None)),
            wg_api: Arc::new(Mutex::new(None)),
            interface_configured: Arc::new(Mutex::new(false)),
            forwarding: ForwardingController::new(),
            route_manager: Arc::new(Mutex::new(RouteManager::new())),
            peer_routes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn configure_wireguard(
        &self,
        private_key: String,
        public_key: String,
        listen_port: u32,
        interface_ipv4: String,
        interface_ipv6: Option<String>,
    ) -> Result<(), WireGuardError> {
        self.configure(InterfaceSpec::new(
            private_key,
            public_key,
            listen_port,
            interface_ipv4,
            interface_ipv6,
        ))
    }

    /// Configure WireGuard with protocol-free agent domain data.
    pub fn configure(&self, spec: InterfaceSpec) -> Result<(), WireGuardError> {
        info!("🔧 Configuring WireGuard interface...");

        let interface_name = self.get_interface_name();
        let static_ipv4s = wireguard_config::load_static_ipv4s();
        let public_key_for_log = spec.public_key.clone();
        let interface_ipv4_for_log = spec.interface_ipv4.clone();
        let interface_ipv6_for_log = spec.interface_ipv6.clone();
        let listen_port_for_log = spec.listen_port;
        let config = WireGuardConfig::from_spec(spec, interface_name.clone(), static_ipv4s.clone());

        let mut config_guard = ConfigGuard::new(self.config.lock().unwrap());
        let config_ref = config_guard.insert(config);
        debug!(
            "WireGuard private key staged: {}",
            config_ref.private_key().sensitive()
        );

        // Create WireGuard API instance
        #[cfg(not(target_os = "macos"))]
        let wg_api = WGApi::<Kernel>::new(interface_name.clone())?;
        #[cfg(target_os = "macos")]
        let wg_api = WGApi::<Userspace>::new(interface_name.clone())?;

        // Store API instance
        {
            let mut api_guard = self.wg_api.lock().unwrap();
            *api_guard = Some(wg_api);
        }

        // Create the interface
        self.create_interface()?;

        // Configure the interface with our keys
        self.apply_configuration(config_ref)?;

        debug!("WireGuard private key cleared after configuration");

        let assigned_networks = config_ref.assigned_networks()?;
        {
            let mut route_manager = self.route_manager.lock().unwrap();
            route_manager.replace_interface(interface_name.clone(), assigned_networks);
        }
        {
            let mut peer_routes = self.peer_routes.lock().unwrap();
            peer_routes.clear();
        }

        drop(config_guard);

        if let Err(err) = self.forwarding.configure(&interface_name) {
            self.forwarding.cleanup();
            self.remove_interface_best_effort();
            {
                let mut route_manager = self.route_manager.lock().unwrap();
                route_manager.reset();
            }
            {
                let mut peer_routes = self.peer_routes.lock().unwrap();
                peer_routes.clear();
            }
            {
                let mut config_guard = self.config.lock().unwrap();
                *config_guard = None;
            }
            return Err(err.into());
        }

        // Mark as configured
        {
            let mut configured = self.interface_configured.lock().unwrap();
            *configured = true;
        }

        info!("✅ WireGuard interface configured successfully!");
        info!("  Interface: {}", interface_name);
        info!("  IPv4: {}", interface_ipv4_for_log);
        if let Some(ipv6) = interface_ipv6_for_log {
            info!("  IPv6: {}", ipv6);
        }
        if !static_ipv4s.is_empty() {
            info!("  IPv4 static extras: {:?}", static_ipv4s);
        }
        info!("  Listen Port: {}", listen_port_for_log);
        info!("  Public Key: {}", public_key_for_log);

        Ok(())
    }

    fn get_interface_name(&self) -> String {
        if cfg!(target_os = "linux") || cfg!(target_os = "freebsd") {
            "wg0".to_string()
        } else {
            "utun3".to_string()
        }
    }

    fn create_interface(&self) -> Result<(), WireGuardError> {
        let api_guard = self.wg_api.lock().unwrap();
        if let Some(ref wg_api) = *api_guard {
            info!("Creating WireGuard interface...");
            wg_api.create_interface()?;

            // Read and display initial interface status
            let host = wg_api.read_interface_data()?;
            debug!("WireGuard interface created: {:#?}", host);
            Ok(())
        } else {
            Err(WireGuardError::ApiNotInitialized)
        }
    }

    pub fn peer_snapshots(&self) -> Result<Vec<PeerSnapshot>, WireGuardError> {
        if !self.is_configured() {
            return Ok(Vec::new());
        }

        let api_guard = self.wg_api.lock().unwrap();
        if let Some(ref wg_api) = *api_guard {
            let host = wg_api.read_interface_data()?;
            let snapshots = host
                .peers
                .into_iter()
                .map(|(key, peer)| PeerSnapshot {
                    public_key: key.to_lower_hex(),
                    last_handshake: peer.last_handshake,
                    tx_bytes: peer.tx_bytes,
                    rx_bytes: peer.rx_bytes,
                    persistent_keepalive_interval: peer.persistent_keepalive_interval,
                })
                .collect();
            Ok(snapshots)
        } else {
            Err(WireGuardError::ApiNotInitialized)
        }
    }

    fn apply_configuration(&self, config: &mut WireGuardConfig) -> Result<(), WireGuardError> {
        let api_guard = self.wg_api.lock().unwrap();
        if let Some(ref wg_api) = *api_guard {
            info!("Applying WireGuard configuration...");

            let mut interface_config = InterfaceConfiguration {
                name: config.interface_name.clone(),
                prvkey: config.private_key().as_str().to_owned(),
                addresses: config.interface_addresses()?,
                port: config.listen_port,
                peers: vec![], // No initial peers - they will be added when other agents connect
                mtu: Some(1420), // Standard WireGuard MTU
            };

            debug!("Interface configuration: {:#?}", interface_config);

            // Apply configuration
            #[cfg(not(windows))]
            let configure_result = wg_api.configure_interface(&interface_config);
            #[cfg(windows)]
            let configure_result = wg_api.configure_interface(&interface_config, &[]);

            interface_config.prvkey.zeroize();
            configure_result?;

            // Private key no longer needed after successful configuration.
            config.clear_private_key();

            // Read and display final interface status
            let host = wg_api.read_interface_data()?;
            debug!("WireGuard interface configured: {:#?}", host);
            Ok(())
        } else {
            Err(WireGuardError::ApiNotInitialized)
        }
    }

    /// Add a peer to the WireGuard interface.
    pub fn add_peer(&self, spec: PeerSpec) -> Result<(), WireGuardError> {
        if !self.is_configured() {
            return Err(WireGuardError::InterfaceNotConfigured);
        }

        let api_guard = self.wg_api.lock().unwrap();
        if let Some(ref wg_api) = *api_guard {
            let (peer_key, peer) = wireguard_peer::build_peer(&spec)?;
            wg_api.configure_peer(&peer)?;

            if let Err(err) = self
                .route_manager
                .lock()
                .unwrap()
                .add_routes(&spec.allowed_ips)
            {
                if let Err(remove_err) = wg_api.remove_peer(&peer_key) {
                    warn!(
                        ?remove_err,
                        peer = %spec.public_key,
                        "Failed to rollback WireGuard peer after routing error"
                    );
                }
                return Err(err.into());
            }
        } else {
            return Err(WireGuardError::ApiNotInitialized);
        }

        {
            let mut peer_routes = self.peer_routes.lock().unwrap();
            peer_routes.insert(spec.public_key, spec.allowed_ips);
        }
        Ok(())
    }

    /// Remove a peer from the WireGuard interface
    pub fn remove_peer(&self, peer_public_key: &str) -> Result<(), WireGuardError> {
        if !self.is_configured() {
            return Err(WireGuardError::InterfaceNotConfigured);
        }

        let routes = {
            let peer_routes = self.peer_routes.lock().unwrap();
            peer_routes.get(peer_public_key).cloned()
        };

        let api_guard = self.wg_api.lock().unwrap();
        if let Some(ref wg_api) = *api_guard {
            let peer_key = wireguard_peer::parse_peer_key(peer_public_key)?;
            wg_api.remove_peer(&peer_key)?;
        } else {
            return Err(WireGuardError::ApiNotInitialized);
        }

        if let Some(routes) = routes {
            self.route_manager.lock().unwrap().remove_routes(&routes)?;

            let mut peer_routes = self.peer_routes.lock().unwrap();
            peer_routes.remove(peer_public_key);
        }
        Ok(())
    }

    /// Get current interface status
    pub fn get_interface_status(&self) -> Result<String, WireGuardError> {
        if !self.is_configured() {
            return Err(WireGuardError::InterfaceNotConfigured);
        }

        let api_guard = self.wg_api.lock().unwrap();
        if let Some(ref wg_api) = *api_guard {
            let host = wg_api.read_interface_data()?;
            Ok(format!("{host:#?}"))
        } else {
            Err(WireGuardError::ApiNotInitialized)
        }
    }

    /// Cleanup - remove the interface
    pub fn cleanup(&self) -> Result<(), WireGuardError> {
        if !self.is_configured() {
            return Ok(()); // Nothing to cleanup
        }

        let api_guard = self.wg_api.lock().unwrap();
        if let Some(ref wg_api) = *api_guard {
            info!("🧹 Cleaning up WireGuard interface...");
            wg_api.remove_interface()?;
            info!("✅ WireGuard interface removed");
        }

        self.forwarding.cleanup();

        {
            let mut route_manager = self.route_manager.lock().unwrap();
            route_manager.reset();
        }

        {
            let mut peer_routes = self.peer_routes.lock().unwrap();
            peer_routes.clear();
        }

        // Reset state
        {
            let mut configured = self.interface_configured.lock().unwrap();
            *configured = false;
        }
        {
            let mut config_guard = self.config.lock().unwrap();
            *config_guard = None;
        }

        Ok(())
    }

    pub fn is_configured(&self) -> bool {
        let configured = self.interface_configured.lock().unwrap();
        *configured
    }

    pub fn get_config(&self) -> Option<WireGuardConfig> {
        let config_guard = self.config.lock().unwrap();
        config_guard.clone()
    }

    fn remove_interface_best_effort(&self) {
        let api_guard = self.wg_api.lock().unwrap();
        if let Some(ref wg_api) = *api_guard {
            if let Err(err) = wg_api.remove_interface() {
                warn!(
                    ?err,
                    "Failed to remove WireGuard interface after forwarding failure"
                );
            } else {
                info!("WireGuard interface removed after forwarding failure");
            }
        }

        {
            let mut configured = self.interface_configured.lock().unwrap();
            *configured = false;
        }

        {
            let mut route_manager = self.route_manager.lock().unwrap();
            route_manager.reset();
        }

        {
            let mut peer_routes = self.peer_routes.lock().unwrap();
            peer_routes.clear();
        }
    }
}

impl Drop for WireGuardManager {
    fn drop(&mut self) {
        // Attempt cleanup on drop
        if let Err(e) = self.cleanup() {
            warn!("Failed to cleanup WireGuard interface: {}", e);
        }
    }
}

impl Default for WireGuardManager {
    fn default() -> Self {
        Self::new()
    }
}
