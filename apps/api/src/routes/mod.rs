//! Route modules. Each exposes `router()` with its OpenAPI-documented handlers; mount it here.

pub mod docs;
pub mod health;
pub mod tunnel;
pub mod v1;

use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;

use crate::config::AppState;
use crate::routes::docs::ApiDoc;

/// The documented routes of the parts that are on, collected into one router plus the OpenAPI
/// document: the router API with `server`, the tunnel routes with `tunnel`.
pub fn router(state: &AppState) -> OpenApiRouter<AppState> {
    // utoipa fills `info.license` from the workspace `license` in Cargo.toml.
    let mut router = OpenApiRouter::with_openapi(ApiDoc::openapi()).merge(health::router());
    if state.config.server {
        router = router.merge(v1::router(state));
    }
    if state.tunnel.is_some() {
        router = router.merge(tunnel::router(state));
    }
    router
}
