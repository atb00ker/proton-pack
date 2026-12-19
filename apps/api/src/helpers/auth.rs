//! Bearer tokens: one administrator token for managing clients, one token per client.

use axum::http::{HeaderMap, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use proton_pack_contracts::ErrorResponse;
use proton_pack_core::{Client, DomainError, hash_token};
use proton_pack_middleware::HttpError;

use crate::config::AppState;

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

/// A missing or unknown bearer token; handlers turn it into a 401 with `?`.
#[derive(Debug, Clone, Copy)]
pub struct Unauthorized;

impl From<Unauthorized> for HttpError {
    fn from(_: Unauthorized) -> Self {
        Self::Status {
            status: StatusCode::UNAUTHORIZED,
            body: Box::new(ErrorResponse::new(
                "A valid bearer token is required.",
                "UNAUTHORIZED",
            )),
        }
    }
}

/// The client that owns the request's bearer token.
pub fn client(state: &AppState, headers: &HeaderMap) -> Result<Client, Unauthorized> {
    bearer(headers)
        .and_then(|token| state.vpn.authenticate(token))
        .ok_or(Unauthorized)
}

/// Succeeds when the request carries the administrator token.
pub fn admin(state: &AppState, headers: &HeaderMap) -> Result<(), Unauthorized> {
    let token = bearer(headers).ok_or(Unauthorized)?;
    let given = hash_token(token);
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
