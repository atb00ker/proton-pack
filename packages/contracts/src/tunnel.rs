//! The container's own tunnel (`/v1/tunnel`).

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// `PUT /v1/tunnel` body.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TunnelCountryRequest {
    /// ISO 3166-1 alpha-2 country code; `null` for the best server anywhere.
    pub country: Option<String>,
}

/// `GET` and `PUT /v1/tunnel`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TunnelResponse {
    /// `connecting`, `up` or `down`.
    pub state: String,
    /// The chosen country; `null` for the best server anywhere.
    pub country: Option<String>,
    pub server: Option<String>,
    pub server_country: Option<String>,
    /// `ip:port`
    pub endpoint: Option<String>,
    /// Unix seconds when the current server was set.
    pub connected_at: Option<i64>,
    /// Unix seconds of the last WireGuard handshake.
    pub last_handshake_at: Option<i64>,
    pub received_bytes: u64,
    pub sent_bytes: u64,
    /// Why the last attempt failed.
    pub error: Option<String>,
}
