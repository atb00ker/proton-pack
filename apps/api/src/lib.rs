//! HTTP adapter: builds the axum app from its dependencies.
//!
//! The server gets its dependencies from [`helpers::bootstrap::ApiContext::create`].
//! Route handlers never wire services themselves.

pub mod config;
pub mod helpers;
pub mod routes;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::{from_fn, map_response};
use proton_pack_core::{VpnService, hash_token};
use proton_pack_middleware::{
    catch_panics, deadline, method_not_allowed, not_found, request_id, request_logger,
    security_headers,
};

pub use crate::config::{AppConfig, AppState};
use crate::helpers::signing::PeerSigner;
use crate::helpers::tunnel::TunnelController;

pub struct AppDependencies {
    pub config: AppConfig,
    pub vpn: Arc<VpnService>,
    pub peer_signer: Option<Arc<PeerSigner>>,
    pub tunnel: Option<Arc<TunnelController>>,
    pub admin_token: String,
}

pub fn create_app(dependencies: AppDependencies) -> Router {
    let AppDependencies {
        config,
        vpn,
        peer_signer,
        tunnel,
        admin_token,
    } = dependencies;
    let state = AppState {
        config: Arc::new(config),
        vpn,
        peer_signer,
        tunnel,
        admin_token_hash: hash_token(&admin_token).into(),
    };

    let (router, openapi) = routes::router(&state).split_for_parts();

    // `layer` wraps everything added before it, so the last layer is the outermost.
    router
        .merge(routes::docs::router(openapi))
        .method_not_allowed_fallback(method_not_allowed)
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(4096))
        .layer(map_response(helpers::auth::challenge))
        .layer(from_fn(deadline))
        .layer(catch_panics())
        .layer(from_fn(request_logger))
        .layer(from_fn(request_id))
        .layer(from_fn(security_headers))
        .with_state(state)
}
