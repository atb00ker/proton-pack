//! Health routes: API info, liveness and readiness.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use proton_pack_contracts::{HealthResponse, RootResponse};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(root))
        .routes(routes!(health))
        .routes(routes!(ready))
}

#[utoipa::path(
    get,
    path = "/",
    tag = "health",
    responses((status = OK, description = "API info", body = RootResponse))
)]
pub async fn root(State(state): State<AppState>) -> Json<RootResponse> {
    Json(RootResponse {
        status: "ok".to_owned(),
        environment: state.config.environment.to_string(),
    })
}

#[utoipa::path(
    get,
    path = "/health",
    tag = "health",
    responses((status = OK, description = "Liveness check", body = HealthResponse))
)]
pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "healthy".to_owned(),
    })
}

#[utoipa::path(
    get,
    path = "/health/ready",
    tag = "health",
    responses(
        (status = OK, description = "Ready: the tunnel is off or carries traffic", body = HealthResponse),
        (status = SERVICE_UNAVAILABLE, description = "The tunnel is on but not up yet, or down", body = HealthResponse)
    )
)]
pub async fn ready(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let ready = state
        .tunnel
        .as_ref()
        .is_none_or(|tunnel| tunnel.ready(crate::helpers::tasks::now()));
    let (status, text) = if ready {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not-ready")
    };
    (
        status,
        Json(HealthResponse {
            status: text.to_owned(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use proton_pack_middleware::REQUEST_ID_HEADER;
    use serde_json::json;

    use crate::helpers::testing::{app, call, get, send, tunnel_app};

    #[tokio::test]
    async fn root_returns_api_info() {
        let response = get(app(), "/").await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(
            response.body,
            json!({ "status": "ok", "environment": "local" })
        );
    }

    #[tokio::test]
    async fn health_returns_healthy_status() {
        let response = get(app(), "/health").await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body, json!({ "status": "healthy" }));
    }

    #[tokio::test]
    async fn ready_without_a_tunnel() {
        let response = get(app(), "/health/ready").await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body, json!({ "status": "ready" }));
    }

    #[tokio::test]
    async fn not_ready_until_the_tunnel_is_up() {
        let (app, _driver) = tunnel_app(true);
        let response = get(app, "/health/ready").await;
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.body, json!({ "status": "not-ready" }));
    }

    #[tokio::test]
    async fn echoes_the_incoming_request_id() {
        let request = Request::builder()
            .uri("/health")
            .header(REQUEST_ID_HEADER, "ray-health")
            .body(Body::empty())
            .expect("request");
        let response = send(app(), request).await;
        assert_eq!(response.headers[REQUEST_ID_HEADER], "ray-health");
    }

    #[tokio::test]
    async fn unknown_routes_return_the_error_envelope() {
        let response = get(app(), "/missing").await;
        assert_eq!(response.status, StatusCode::NOT_FOUND);
        assert_eq!(response.body["error"], "Not found");
        assert_eq!(response.body["code"], "NOT_FOUND");
        assert!(response.body["requestId"].is_string());
    }

    #[tokio::test]
    async fn other_methods_return_the_error_envelope() {
        let response = call(app(), "POST", "/health", None, None).await;
        assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers["allow"], "GET,HEAD");
        assert_eq!(response.body["code"], "METHOD_NOT_ALLOWED");
        assert!(response.body["requestId"].is_string());
    }
}
