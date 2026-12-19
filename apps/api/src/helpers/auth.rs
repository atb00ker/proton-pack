//! Tokens: one administrator token for managing clients and the tunnel, one token per client.
//! A token comes as `Bearer <token>`, or as the password of HTTP Basic authentication for
//! clients such as OpenWrt's `uclient-fetch` that cannot set headers (the user name is ignored).

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use proton_pack_contracts::ErrorResponse;
use proton_pack_core::{Client, DomainError, hash_token};
use proton_pack_middleware::HttpError;

use crate::config::AppState;

/// The challenge on every 401. Basic first: `uclient-fetch` only answers a challenge that
/// starts with it, and sends its credentials only after one.
pub const CHALLENGE: &str = "Basic realm=\"proton-pack\"";

fn bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = if let Some(token) = value.strip_prefix("Bearer ") {
        token.trim().to_owned()
    } else {
        let encoded = value.strip_prefix("Basic ")?;
        let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
        decoded.split_once(':')?.1.to_owned()
    };
    (!token.is_empty()).then_some(token)
}

/// Adds the Basic challenge to 401 answers.
pub async fn challenge(mut response: Response) -> Response {
    if response.status() == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(CHALLENGE),
        );
    }
    response
}

/// A missing or unknown bearer token; handlers turn it into a 401 with `?`.
#[derive(Debug, Clone, Copy)]
pub struct Unauthorized;

impl From<Unauthorized> for HttpError {
    fn from(_: Unauthorized) -> Self {
        Self::Status {
            status: StatusCode::UNAUTHORIZED,
            body: Box::new(ErrorResponse::new(
                "A valid token is required.",
                "UNAUTHORIZED",
            )),
        }
    }
}

/// The client that owns the request's bearer token.
pub fn client(state: &AppState, headers: &HeaderMap) -> Result<Client, Unauthorized> {
    bearer(headers)
        .and_then(|token| state.vpn.authenticate(&token))
        .ok_or(Unauthorized)
}

/// Succeeds when the request carries the administrator token.
pub fn admin(state: &AppState, headers: &HeaderMap) -> Result<(), Unauthorized> {
    let token = bearer(headers).ok_or(Unauthorized)?;
    let given = hash_token(&token);
    let expected = state.admin_token_hash.as_bytes();
    let same = given.len() == expected.len()
        && given
            .bytes()
            .zip(expected)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0;
    if same { Ok(()) } else { Err(Unauthorized) }
}

/// A new random client token: 32 bytes, base64url.
pub fn new_token() -> Result<String, DomainError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|error| DomainError::internal("api.token.random.failed", error.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
