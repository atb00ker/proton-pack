//! The container's own tunnel: its state, and switching countries after startup. Both need the
//! administrator token.

use axum::Json;
use axum::extract::State;
use axum::middleware::from_fn_with_state;
use proton_pack_contracts::{DetailsResponse, ErrorResponse, TunnelCountryRequest, TunnelResponse};
use proton_pack_core::{DomainError, TunnelStatus};
use proton_pack_middleware::{HttpError, JsonBody};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;
use crate::helpers::auth::require_admin;
use crate::helpers::tasks::now;
use crate::helpers::tunnel::TunnelController;

pub fn router(state: &AppState) -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(show, switch))
        .route_layer(from_fn_with_state(state.clone(), require_admin))
}

#[utoipa::path(
    get,
    path = "/v1/tunnel",
    tag = "tunnel",
    security(("admin" = [])),
    responses(
        (status = REQUEST_TIMEOUT, description = "The request exceeded its deadline", body = ErrorResponse),
        (status = OK, description = "Tunnel state, server and traffic", body = DetailsResponse<TunnelResponse>),
        (status = UNAUTHORIZED, description = "Missing or wrong administrator token", body = ErrorResponse)
    )
)]
pub async fn show(
    State(state): State<AppState>,
) -> Result<Json<DetailsResponse<TunnelResponse>>, HttpError> {
    Ok(Json(DetailsResponse {
        data: response(tunnel(&state)?.status(now())),
    }))
}

#[utoipa::path(
    put,
    path = "/v1/tunnel",
    tag = "tunnel",
    request_body = TunnelCountryRequest,
    security(("admin" = [])),
    responses(
        (status = REQUEST_TIMEOUT, description = "The request exceeded its deadline", body = ErrorResponse),
        (status = OK, description = "Switched; the new server is set", body = DetailsResponse<TunnelResponse>),
        (status = UNAUTHORIZED, description = "Missing or wrong administrator token", body = ErrorResponse),
        (status = BAD_REQUEST, description = "Invalid request body", body = ErrorResponse),
        (status = UNSUPPORTED_MEDIA_TYPE, description = "Expected a JSON request body", body = ErrorResponse),
        (status = PAYLOAD_TOO_LARGE, description = "Request body exceeds 4 KiB", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "`UNKNOWN_COUNTRY`, `NO_SERVER_AVAILABLE`, `NOT_LOGGED_IN`, `SESSION_EXPIRED`, `PROTON_REFUSED` or `PROTON_UNREACHABLE`; the previous country stays", body = ErrorResponse)
    )
)]
pub async fn switch(
    State(state): State<AppState>,
    JsonBody(request): JsonBody<TunnelCountryRequest>,
) -> Result<Json<DetailsResponse<TunnelResponse>>, HttpError> {
    let status = tunnel(&state)?
        .set_country(request.country.as_deref())
        .await?;
    tracing::info!(
        country = status.country.as_deref().unwrap_or("any"),
        server = status.server.as_deref().unwrap_or_default(),
        "api.tunnel.switched"
    );
    Ok(Json(DetailsResponse {
        data: response(status),
    }))
}

/// The routes are mounted only while the tunnel is on; the error covers a miswired app.
fn tunnel(state: &AppState) -> Result<&TunnelController, DomainError> {
    state
        .tunnel
        .as_deref()
        .ok_or_else(|| DomainError::business_rule("The tunnel is turned off.", "TUNNEL_OFF"))
}

fn response(status: TunnelStatus) -> TunnelResponse {
    TunnelResponse {
        state: status.state.as_str().to_owned(),
        country: status.country,
        server: status.server,
        server_country: status.server_country,
        endpoint: status.endpoint,
        connected_at: status.connected_at,
        last_handshake_at: status.traffic.last_handshake,
        received_bytes: status.traffic.rx_bytes,
        sent_bytes: status.traffic.tx_bytes,
        error: status.error,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use axum::http::StatusCode;
    use proton_pack_core::{Catalog, DomainResult, SessionState, VpnProvider};
    use serde_json::json;
    use tokio::sync::Notify;

    use crate::helpers::testing::{
        ADMIN_TOKEN, FakeProvider, app, call, get, tunnel_app, tunnel_app_with,
    };

    #[derive(Default)]
    struct SlowProvider {
        first_call: AtomicBool,
        entered: Notify,
        release: Notify,
    }

    #[async_trait]
    impl VpnProvider for SlowProvider {
        fn session(&self) -> SessionState {
            SessionState::Active
        }

        fn validate_public_key(&self, _public_key: &str) -> DomainResult<()> {
            Ok(())
        }

        async fn catalog(&self) -> DomainResult<Catalog> {
            FakeProvider(SessionState::Active).catalog().await
        }

        async fn certify(&self, _public_key: &str, _device_name: &str) -> DomainResult<i64> {
            if !self.first_call.swap(true, Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Ok(i64::MAX)
        }
    }

    #[tokio::test]
    async fn rejects_a_misspelled_country_field() {
        let (app, _, _) = tunnel_app_with(true, Arc::new(FakeProvider(SessionState::Active)));
        let result = call(
            app,
            "PUT",
            "/v1/tunnel",
            Some(ADMIN_TOKEN),
            Some(json!({ "contry": "DE" })),
        )
        .await;
        assert_eq!(result.status, StatusCode::BAD_REQUEST);
        assert!(
            result.body["error"]
                .as_str()
                .expect("message")
                .contains("contry")
        );
    }

    #[tokio::test]
    async fn a_country_change_waits_for_the_watcher_while_status_still_answers() {
        let provider = Arc::new(SlowProvider::default());
        let (app, driver, tunnel) = tunnel_app_with(true, provider.clone());
        let watcher = tokio::spawn(async move { tunnel.check().await });
        tokio::time::timeout(Duration::from_secs(2), provider.entered.notified())
            .await
            .expect("watcher reached Proton");

        let change = call(
            app.clone(),
            "PUT",
            "/v1/tunnel",
            Some(ADMIN_TOKEN),
            Some(json!({ "country": "DE" })),
        );
        tokio::pin!(change);
        tokio::select! {
            biased;
            _ = &mut change => panic!("changed country while reconnect was running"),
            () = tokio::task::yield_now() => {}
        }
        let status = async {
            let response = call(app.clone(), "GET", "/v1/tunnel", Some(ADMIN_TOKEN), None).await;
            assert_eq!(response.status, StatusCode::OK);
            assert_eq!(response.body["data"]["state"], "connecting");
            let response = get(app.clone(), "/health/ready").await;
            assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        };
        tokio::time::timeout(Duration::from_secs(2), status)
            .await
            .expect("status and readiness responded while Proton was slow");

        provider.release.notify_one();
        watcher
            .await
            .expect("watcher task")
            .expect("watcher connected");
        let response = change.await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body["data"]["country"], "DE");
        let status = call(app, "GET", "/v1/tunnel", Some(ADMIN_TOKEN), None).await;
        assert_eq!(status.body["data"]["server"], "DE#1");
        assert_eq!(*driver.servers.lock().expect("lock"), ["CH#1", "DE#1"]);
    }

    #[tokio::test]
    async fn shows_the_tunnel_to_the_administrator_only() {
        let (app, _driver) = tunnel_app(true);
        let response = call(app.clone(), "GET", "/v1/tunnel", None, None).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);

        let response = call(app, "GET", "/v1/tunnel", Some(ADMIN_TOKEN), None).await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body["data"]["state"], "connecting");
        assert_eq!(response.body["data"]["country"], json!(null));
    }

    #[tokio::test]
    async fn switches_country() {
        let (app, driver) = tunnel_app(true);
        let body = json!({ "country": "de" });
        let response = call(
            app.clone(),
            "PUT",
            "/v1/tunnel",
            Some(ADMIN_TOKEN),
            Some(body),
        )
        .await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body["data"]["country"], "DE");
        assert_eq!(response.body["data"]["server"], "DE#1");
        assert_eq!(*driver.servers.lock().expect("lock"), ["DE#1"]);

        let body = json!({ "country": "XX" });
        let response = call(
            app.clone(),
            "PUT",
            "/v1/tunnel",
            Some(ADMIN_TOKEN),
            Some(body),
        )
        .await;
        assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response.body["code"], "UNKNOWN_COUNTRY");

        let response = call(app, "GET", "/v1/tunnel", Some(ADMIN_TOKEN), None).await;
        assert_eq!(response.body["data"]["country"], "DE");
    }

    #[tokio::test]
    async fn only_the_parts_that_are_on_are_served() {
        let response = call(app(), "GET", "/v1/tunnel", Some(ADMIN_TOKEN), None).await;
        assert_eq!(response.status, StatusCode::NOT_FOUND);

        let (tunnel_only, _driver) = tunnel_app(false);
        let response = call(tunnel_only.clone(), "GET", "/v1/countries", None, None).await;
        assert_eq!(response.status, StatusCode::NOT_FOUND);
        let response = call(tunnel_only, "GET", "/v1/tunnel", Some(ADMIN_TOKEN), None).await;
        assert_eq!(response.status, StatusCode::OK);
    }
}
