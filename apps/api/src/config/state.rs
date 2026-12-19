use std::sync::Arc;

use proton_pack_core::VpnService;

use crate::config::AppConfig;

/// Shared state handed to every handler via `State<AppState>`.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub vpn: Arc<VpnService>,
    /// SHA-256 of the administrator token that registers and removes clients, hex.
    pub admin_token_hash: Arc<str>,
}
