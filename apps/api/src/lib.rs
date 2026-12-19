//! HTTP adapter: builds the axum app from its dependencies.
//!
//! The server gets its dependencies from [`helpers::bootstrap::ApiContext::create`].
//! Route handlers never wire services themselves.

pub mod config;
pub mod helpers;
pub mod routes;

use std::sync::Arc;

use axum::Router;
use axum::middleware::from_fn;
use proton_pack_core::{VpnService, hash_token};
use proton_pack_middleware::{not_found, request_id, request_logger, security_headers};

pub use crate::config::{AppConfig, AppState};

pub struct AppDependencies {
    pub config: AppConfig,
    pub vpn: Arc<VpnService>,
    pub admin_token: String,
}

pub fn create_app(dependencies: AppDependencies) -> Router {
    let AppDependencies {
        config,
        vpn,
        admin_token,
    } = dependencies;
    let state = AppState {
        config: Arc::new(config),
        vpn,
        admin_token_hash: hash_token(&admin_token).into(),
    };

    let (router, openapi) = routes::router().split_for_parts();

    // `layer` wraps everything added before it, so the last layer is the outermost.
    router
        .merge(routes::docs::router(openapi))
        .fallback(not_found)
        .layer(from_fn(request_logger))
        .layer(from_fn(request_id))
        .layer(from_fn(security_headers))
        .with_state(state)
}
