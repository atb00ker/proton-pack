//! Router API: clients register once with the administrator token, then fetch peers with their
//! own token. Keep it on the LAN.

use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use proton_pack_contracts::{
    CountryResponse, DetailsResponse, ErrorResponse, ListResponse, PeerQuery, PeerResponse,
    RegisterClientRequest, RegisteredClient, SignedPeerPayload, SignedPeerResponse, StatusResponse,
};
use proton_pack_core::{Client, DomainError};
use proton_pack_middleware::{HttpError, JsonBody, PathParams, QueryParams};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::config::AppState;
use crate::helpers::auth::{new_token, require_admin, require_client};
use crate::helpers::tasks::now;

pub fn router(state: &AppState) -> OpenApiRouter<AppState> {
    let admin = OpenApiRouter::new()
        .routes(routes!(register))
        .routes(routes!(remove))
        .route_layer(from_fn_with_state(state.clone(), require_admin));
    let clients = OpenApiRouter::new()
        .routes(routes!(peer))
        .routes(routes!(countries))
        .routes(routes!(status))
        .route_layer(from_fn_with_state(state.clone(), require_client));
    admin.merge(clients)
}

#[utoipa::path(
    post,
    path = "/v1/clients",
    tag = "clients",
    request_body = RegisterClientRequest,
    security(("admin" = [])),
    responses(
        (status = REQUEST_TIMEOUT, description = "The request exceeded its deadline", body = ErrorResponse),
        (status = CREATED, description = "Registered; the token is shown once", body = DetailsResponse<RegisteredClient>),
        (status = BAD_REQUEST, description = "Invalid name or key", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "Missing or wrong administrator token", body = ErrorResponse),
        (status = UNSUPPORTED_MEDIA_TYPE, description = "Expected a JSON request body", body = ErrorResponse),
        (status = PAYLOAD_TOO_LARGE, description = "Request body exceeds 4 KiB", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "`CLIENT_EXISTS`", body = ErrorResponse)
    )
)]
pub async fn register(
    State(state): State<AppState>,
    JsonBody(request): JsonBody<RegisterClientRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<RegisteredClient>>), HttpError> {
    let token = new_token()?;
    let registered = state
        .vpn
        .register(&request.name, &request.public_key, &token)?;
    tracing::info!(client = registered.name, "api.clients.registered");
    let data = RegisteredClient {
        name: registered.name,
        token,
    };
    Ok((StatusCode::CREATED, Json(DetailsResponse { data })))
}

#[utoipa::path(
    delete,
    path = "/v1/clients/{name}",
    tag = "clients",
    params(("name" = String, Path, description = "Client name")),
    security(("admin" = [])),
    responses(
        (status = REQUEST_TIMEOUT, description = "The request exceeded its deadline", body = ErrorResponse),
        (
            status = NO_CONTENT,
            description = "Local registration removed. Previously issued Proton certificates may remain valid.",
            headers(("Proton-Certificate-Status" = String, description = "may-remain-valid")
            )
        ),
        (status = BAD_REQUEST, description = "Malformed name", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "Missing or wrong administrator token", body = ErrorResponse),
        (status = NOT_FOUND, description = "No such client", body = ErrorResponse)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    PathParams(name): PathParams<String>,
) -> Result<impl IntoResponse, HttpError> {
    state.vpn.remove(&name)?;
    tracing::info!(client = name, "api.clients.removed");
    Ok((
        StatusCode::NO_CONTENT,
        [("proton-certificate-status", "may-remain-valid")],
    ))
}

#[utoipa::path(
    get,
    path = "/v1/peer",
    tag = "peers",
    params(PeerQuery),
    security(("client" = [])),
    responses(
        (status = REQUEST_TIMEOUT, description = "The request exceeded its deadline", body = ErrorResponse),
        (status = OK, description = "A peer signed by the broker for the supplied challenge", body = SignedPeerResponse),
        (status = BAD_REQUEST, description = "Malformed query string", body = ErrorResponse),
        (status = UNAUTHORIZED, description = "Missing or unknown client token", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "`UNKNOWN_COUNTRY`, `NO_SERVER_AVAILABLE`, `NOT_LOGGED_IN`, `SESSION_EXPIRED`, `PROTON_REFUSED` or `PROTON_UNREACHABLE` or `CERTIFICATE_EXPIRED`", body = ErrorResponse)
    )
)]
pub async fn peer(
    State(state): State<AppState>,
    Extension(client): Extension<Client>,
    QueryParams(query): QueryParams<PeerQuery>,
) -> Result<Json<SignedPeerResponse>, HttpError> {
    if query.nonce.len() != 32
        || !query
            .nonce
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(DomainError::validation(
            "The nonce must contain exactly 32 lowercase hexadecimal characters.",
        )
        .with_field("nonce")
        .into());
    }
    let signer = state.peer_signer.as_ref().ok_or_else(|| {
        DomainError::internal(
            "api.peer-signing.missing",
            "The router API needs a signing key.",
        )
    })?;
    let country = query
        .country
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("any"))
        .map(str::to_ascii_uppercase);
    let grant = state
        .vpn
        .peer(&client, country.as_deref(), query.avoid.as_deref(), now())
        .await?;
    grant.ensure_unexpired(now())?;
    let peer = grant.peer;
    tracing::info!(
        client = client.name,
        server = peer.server_name,
        "api.peer.issued"
    );
    Ok(Json(signer.sign(SignedPeerPayload {
        nonce: query.nonce,
        client: client.name,
        requested_country: country,
        client_public_key: grant.client_public_key,
        certificate_expires_at: grant.certificate_expires_at,
        data: PeerResponse {
            server_name: peer.server_name,
            country: peer.country,
            endpoint: peer.endpoint,
            server_public_key: peer.server_public_key,
            address: peer.address,
            dns: peer.dns,
        },
    })?))
}

#[utoipa::path(
    get,
    path = "/v1/countries",
    tag = "peers",
    security(("client" = [])),
    responses(
        (status = REQUEST_TIMEOUT, description = "The request exceeded its deadline", body = ErrorResponse),
        (status = OK, description = "Countries with usable servers", body = ListResponse<CountryResponse>),
        (status = UNAUTHORIZED, description = "Missing or unknown client token", body = ErrorResponse),
        (status = UNPROCESSABLE_ENTITY, description = "Session or server list unavailable", body = ErrorResponse)
    )
)]
pub async fn countries(
    State(state): State<AppState>,
) -> Result<Json<ListResponse<CountryResponse>>, HttpError> {
    let items: Vec<CountryResponse> = state
        .vpn
        .countries()?
        .into_iter()
        .map(|country| CountryResponse {
            code: country.code,
            servers: country.servers as u64,
        })
        .collect();
    Ok(Json(ListResponse {
        total: items.len() as u64,
        items,
    }))
}

#[utoipa::path(
    get,
    path = "/v1/status",
    tag = "peers",
    security(("client" = [])),
    responses(
        (status = REQUEST_TIMEOUT, description = "The request exceeded its deadline", body = ErrorResponse),
        (status = OK, description = "Session, server list and certificate state", body = DetailsResponse<StatusResponse>),
        (status = UNAUTHORIZED, description = "Missing or unknown client token", body = ErrorResponse)
    )
)]
pub async fn status(
    State(state): State<AppState>,
    Extension(client): Extension<Client>,
) -> Result<Json<DetailsResponse<StatusResponse>>, HttpError> {
    let status = state.vpn.status(&client);
    Ok(Json(DetailsResponse {
        data: StatusResponse {
            session: status.session.as_str().to_owned(),
            servers: status.servers as u64,
            refreshed_at: status.refreshed_at,
            certificate_expires_at: status.certificate_expires_at,
            certificate_error: status.certificate_error,
        },
    }))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use axum::http::StatusCode;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signature, VerifyingKey};
    use proton_pack_contracts::SignedPeerPayload;
    use proton_pack_core::SessionState;
    use proton_pack_proton::{ApiConfig, ProtonApi, ProtonProvider};
    use serde_json::json;

    use crate::helpers::auth::CHALLENGE;
    use crate::helpers::testing::{
        ADMIN_TOKEN, KEY, app, app_with, call, send, signed_app, tunnel_app, tunnel_app_with,
    };

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn peer_uri(query: &str) -> String {
        format!("/v1/peer?nonce={NONCE}{query}")
    }

    #[tokio::test]
    async fn every_v1_route_rejects_missing_or_wrong_token_types() {
        let (app, _) = tunnel_app(true);
        let client = register(app.clone()).await;
        let peer = peer_uri("");
        let registration = json!({"name": "second", "publicKey": KEY});
        for (method, uri, wrong_token, body) in [
            ("POST", "/v1/clients", client.as_str(), Some(registration)),
            ("DELETE", "/v1/clients/router", client.as_str(), None),
            ("GET", peer.as_str(), ADMIN_TOKEN, None),
            ("GET", "/v1/countries", ADMIN_TOKEN, None),
            ("GET", "/v1/status", ADMIN_TOKEN, None),
            ("GET", "/v1/tunnel", client.as_str(), None),
            (
                "PUT",
                "/v1/tunnel",
                client.as_str(),
                Some(json!({"country":"CH"})),
            ),
        ] {
            for token in [None, Some(wrong_token)] {
                let result = call(app.clone(), method, uri, token, body.clone()).await;
                assert_eq!(result.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            }
        }
    }

    #[tokio::test]
    async fn refuses_a_key_the_proton_certificate_adapter_cannot_convert() {
        let api = ProtonApi::new(ApiConfig {
            base_url: "http://127.0.0.1:1".to_owned(),
            app_version: "test".to_owned(),
            user_agent: "test".to_owned(),
        })
        .expect("adapter");
        let provider = ProtonProvider::new(
            api,
            PathBuf::from("/nonexistent/proton-pack-session.json"),
            None,
        )
        .expect("provider");
        let (app, _, _) = tunnel_app_with(true, Arc::new(provider));
        let body = json!({ "name": "router", "publicKey": "7P///////////////////////////////////////38=" });
        let response = call(
            app.clone(),
            "POST",
            "/v1/clients",
            Some(ADMIN_TOKEN),
            Some(body),
        )
        .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response.body["field"], "publicKey");

        let body = json!({ "name": "router", "publicKey": "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" });
        let response = call(app, "POST", "/v1/clients", Some(ADMIN_TOKEN), Some(body)).await;
        assert_eq!(response.status, StatusCode::CREATED);
    }

    async fn register(app: axum::Router) -> String {
        let body = json!({ "name": "router", "publicKey": KEY });
        let response = call(app, "POST", "/v1/clients", Some(ADMIN_TOKEN), Some(body)).await;
        assert_eq!(response.status, StatusCode::CREATED);
        assert_eq!(response.body["data"]["name"], "router");
        assert_eq!(response.body["data"].as_object().expect("data").len(), 2);
        response.body["data"]["token"]
            .as_str()
            .expect("token")
            .to_owned()
    }

    fn signed_peer(body: &serde_json::Value) -> SignedPeerPayload {
        serde_json::from_str(body["signedPayload"].as_str().expect("signed payload"))
            .expect("decoded peer")
    }

    #[tokio::test]
    async fn registers_a_client_and_hands_out_peers() {
        let app = app();
        let token = register(app.clone()).await;

        let response = call(app.clone(), "GET", &peer_uri(""), Some(&token), None).await;
        assert_eq!(response.status, StatusCode::OK);
        assert!(response.body.get("data").is_none());
        let peer = signed_peer(&response.body).data;
        assert_eq!(peer.server_name, "CH#1");
        assert_eq!(peer.endpoint, "192.0.2.1:51820");
        assert_eq!(peer.address, "10.2.0.2/32");

        let rotated = call(
            app.clone(),
            "GET",
            &peer_uri("&avoid=CH%231"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(signed_peer(&rotated.body).data.server_name, "DE#1");

        let unknown = call(
            app.clone(),
            "GET",
            &peer_uri("&country=XX"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(unknown.body["code"], "UNKNOWN_COUNTRY");

        let countries = call(app.clone(), "GET", "/v1/countries", Some(&token), None).await;
        assert_eq!(countries.body["total"], 2);
        assert_eq!(countries.body["items"][0]["code"], "CH");

        let status = call(app, "GET", "/v1/status", Some(&token), None).await;
        assert_eq!(status.body["data"]["session"], "active");
        assert_eq!(
            status.body["data"]["certificateExpiresAt"],
            4_102_444_800_i64
        );
    }

    #[tokio::test]
    async fn signs_the_nonce_client_requested_country_and_peer() {
        let (app, signer) = signed_app(SessionState::Active);
        let token = register(app.clone()).await;
        let public = STANDARD.decode(signer.public_key()).expect("public key");
        assert_eq!(public.len(), 42);
        assert_eq!(&public[..2], b"Ed");
        let verifying_key =
            VerifyingKey::from_bytes(public[10..].try_into().expect("public bytes")).expect("key");

        for (query, expected_country) in [
            ("", json!(null)),
            ("&country=", json!(null)),
            ("&country=any", json!(null)),
            ("&country=de", json!("DE")),
        ] {
            let response = call(app.clone(), "GET", &peer_uri(query), Some(&token), None).await;
            assert_eq!(response.status, StatusCode::OK, "{query}");
            let body = response.body;
            let payload = body["signedPayload"].as_str().expect("signed payload");
            let signature = STANDARD
                .decode(body["signature"].as_str().expect("signature"))
                .expect("signature bytes");
            assert_eq!(signature.len(), 74);
            assert_eq!(&signature[..10], &public[..10]);
            let signature = Signature::from_bytes(signature[10..].try_into().expect("signature"));
            verifying_key
                .verify_strict(payload.as_bytes(), &signature)
                .expect("signature verifies");
            let decoded: SignedPeerPayload = serde_json::from_str(payload).expect("signed JSON");
            assert_eq!(decoded.nonce, NONCE);
            assert_eq!(decoded.client, "router");
            assert_eq!(json!(decoded.requested_country), expected_country);
            assert_eq!(decoded.client_public_key, KEY);
            assert_eq!(decoded.certificate_expires_at, 4_102_444_800_i64);
            assert!(body.get("data").is_none());
        }
    }

    #[tokio::test]
    async fn rejects_missing_or_invalid_challenges() {
        let app = app();
        let token = register(app.clone()).await;
        let absent = call(app.clone(), "GET", "/v1/peer", Some(&token), None).await;
        assert_eq!(absent.status, StatusCode::BAD_REQUEST);
        assert_eq!(absent.body["code"], "VALIDATION_ERROR");
        for nonce in [
            "",
            "012345",
            "0123456789Abcdef0123456789abcdef",
            "fffffffffffffffffffffffffffffffz",
        ] {
            let uri = format!("/v1/peer?nonce={nonce}");
            let response = call(app.clone(), "GET", &uri, Some(&token), None).await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{nonce}");
            assert_eq!(response.body["field"], "nonce");
        }
    }

    #[tokio::test]
    async fn rejects_a_body_larger_than_four_kibibytes_after_authentication() {
        let body = json!({ "name": "router", "publicKey": "a".repeat(4096) });
        let response = call(app(), "POST", "/v1/clients", Some(ADMIN_TOKEN), Some(body)).await;
        assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(response.body["code"], "PAYLOAD_TOO_LARGE");
    }

    #[tokio::test]
    async fn requires_tokens() {
        let app = app();
        let body = json!({ "name": "router", "publicKey": KEY });
        let response = call(
            app.clone(),
            "POST",
            "/v1/clients",
            Some("wrong"),
            Some(body),
        )
        .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        assert_eq!(response.body["code"], "UNAUTHORIZED");
        let response = call(app.clone(), "GET", "/v1/peer", None, None).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        let token = register(app.clone()).await;
        let response = call(app, "DELETE", "/v1/clients/router", Some(&token), None).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn accepts_the_token_as_a_basic_password_after_a_challenge() {
        use axum::body::Body;
        use axum::http::Request;

        let app = app();
        let token = register(app.clone()).await;
        let response = call(app.clone(), "GET", "/v1/peer", None, None).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers["www-authenticate"], CHALLENGE);

        let request = Request::builder()
            .uri(peer_uri("&country=DE"))
            .header(
                "authorization",
                format!("Basic {}", STANDARD.encode(format!("router:{token}"))),
            )
            .body(Body::empty())
            .expect("request");
        let response = send(app.clone(), request).await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(signed_peer(&response.body).data.server_name, "DE#1");

        let request = Request::builder()
            .uri("/v1/peer")
            .header(
                "authorization",
                format!("Basic {}", STANDARD.encode("router:wrong")),
            )
            .body(Body::empty())
            .expect("request");
        assert_eq!(send(app, request).await.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn removes_clients() {
        let app = app();
        let token = register(app.clone()).await;
        let response = call(
            app.clone(),
            "DELETE",
            "/v1/clients/router",
            Some(ADMIN_TOKEN),
            None,
        )
        .await;
        assert_eq!(response.status, StatusCode::NO_CONTENT);
        assert_eq!(
            response.headers["proton-certificate-status"],
            "may-remain-valid"
        );
        let response = call(app, "GET", "/v1/status", Some(&token), None).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn explains_an_expired_session() {
        let app = app_with(SessionState::Expired);
        let token = register(app.clone()).await;
        let response = call(app, "GET", &peer_uri("&country=CH"), Some(&token), None).await;
        assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response.body["code"], "SESSION_EXPIRED");
        assert!(!response.body.to_string().contains(&token));
    }

    #[tokio::test]
    async fn malformed_path_and_query_values_return_the_error_envelope() {
        let app = app();
        let token = register(app.clone()).await;
        for (method, uri, credential) in [
            ("DELETE", "/v1/clients/%FF", ADMIN_TOKEN),
            ("GET", "/v1/peer?country=CH&country=DE", token.as_str()),
        ] {
            let response = call(app.clone(), method, uri, Some(credential), None).await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(response.body["code"], "VALIDATION_ERROR", "{uri}");
            assert!(response.body["requestId"].is_string(), "{uri}");
        }
    }

    #[tokio::test]
    async fn rejects_invalid_registrations() {
        let body = json!({ "name": "Router!", "publicKey": KEY });
        let response = call(app(), "POST", "/v1/clients", Some(ADMIN_TOKEN), Some(body)).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response.body["field"], "name");
    }
}
