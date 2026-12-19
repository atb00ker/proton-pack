//! Health routes: API info and liveness.

use axum::Json;
use axum::extract::State;
use proton_pack_contracts::{HealthResponse, RootResponse};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(root))
        .routes(routes!(health))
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

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use proton_pack_middleware::REQUEST_ID_HEADER;
    use serde_json::json;

    use crate::helpers::testing::{app, get, send};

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
}
