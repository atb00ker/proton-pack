use std::sync::Arc;

use proton_pack_core::{TunnelService, VpnService};

use crate::config::AppConfig;

/// Shared state handed to every handler via `State<AppState>`.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub vpn: Arc<VpnService>,
    /// The container's own tunnel, while `PROTONPACK_TUNNEL` is on.
    pub tunnel: Option<Arc<TunnelService>>,
    /// SHA-256 of the administrator token that registers and removes clients, hex.
    pub admin_token_hash: Arc<str>,
}
