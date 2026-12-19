//! The container's own tunnel: its state, and switching countries after startup. Both need the
//! administrator token.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use proton_pack_contracts::{DetailsResponse, ErrorResponse, TunnelCountryRequest, TunnelResponse};
use proton_pack_core::{DomainError, TunnelService, TunnelStatus};
use proton_pack_middleware::{HttpError, JsonBody};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;
use crate::helpers::auth::admin;
use crate::helpers::tasks::now;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(show, switch))
}

#[utoipa::path(
    get,
    path = "/v1/tunnel",
    tag = "tunnel",
    security(("admin" = [])),
    responses(
        (status = OK, description = "Tunnel state, server and traffic", body = DetailsResponse<TunnelResponse>),
        (status = UNAUTHORIZED, description = "Missing or wrong administrator token", body = ErrorResponse)
    )
)]
pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DetailsResponse<TunnelResponse>>, HttpError> {
    admin(&state, &headers)?;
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
        (status = OK, description = "Switched; the new server is set", body = DetailsResponse<TunnelResponse>),
        (status = UNAUTHORIZED, description = "Missing or wrong administrator token", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "`UNKNOWN_COUNTRY`, `NO_SERVER_AVAILABLE`, `NOT_LOGGED_IN`, `SESSION_EXPIRED`, `PROTON_REFUSED` or `PROTON_UNREACHABLE`; the previous country stays", body = ErrorResponse)
    )
)]
pub async fn switch(
    State(state): State<AppState>,
    headers: HeaderMap,
    JsonBody(request): JsonBody<TunnelCountryRequest>,
) -> Result<Json<DetailsResponse<TunnelResponse>>, HttpError> {
    admin(&state, &headers)?;
    let status = tunnel(&state)?
        .set_country(request.country.as_deref(), now())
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
fn tunnel(state: &AppState) -> Result<&Arc<TunnelService>, DomainError> {
    state
        .tunnel
        .as_ref()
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
    use axum::http::StatusCode;
    use serde_json::json;

    use crate::helpers::testing::{ADMIN_TOKEN, app, call, tunnel_app};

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
