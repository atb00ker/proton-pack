use std::sync::Arc;

use proton_pack_core::VpnService;

use crate::config::AppConfig;
use crate::helpers::signing::PeerSigner;
use crate::helpers::tunnel::TunnelController;

/// Shared state handed to every handler via `State<AppState>`.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub vpn: Arc<VpnService>,
    pub peer_signer: Option<Arc<PeerSigner>>,
    /// The container's own tunnel, while `PROTONPACK_TUNNEL` is on.
    pub tunnel: Option<Arc<TunnelController>>,
    /// SHA-256 of the administrator token that registers and removes clients, hex.
    pub admin_token_hash: Arc<str>,
}
