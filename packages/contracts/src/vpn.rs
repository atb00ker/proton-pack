//! Router API (`/v1`): client registration, peers, countries and status.

use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

/// `POST /v1/clients` body.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterClientRequest {
    /// 1 to 32 lowercase letters, digits or hyphens.
    pub name: String,
    /// The client's WireGuard public key, base64. The private key stays on the client.
    pub public_key: String,
}

/// `POST /v1/clients` result. The token is shown once; only its hash is stored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredClient {
    pub name: String,
    pub token: String,
}

/// `GET /v1/peer` query.
#[derive(Clone, Debug, Default, Deserialize, Eq, IntoParams, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PeerQuery {
    /// A fresh challenge of exactly 32 lowercase hexadecimal characters.
    #[param(min_length = 32, max_length = 32, pattern = "^[0-9a-f]{32}$")]
    pub nonce: String,
    /// ISO 3166-1 alpha-2 country code; omit it or use `any` for the best server anywhere.
    pub country: Option<String>,
    /// Server name to move away from, for rotation (for example `CH#12`).
    pub avoid: Option<String>,
}

/// `GET /v1/peer`: what the client writes into its WireGuard peer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeerResponse {
    pub server_name: String,
    pub country: String,
    /// `ip:port`
    pub endpoint: String,
    pub server_public_key: String,
    /// The client's tunnel address (`10.2.0.2/32`).
    pub address: String,
    pub dns: String,
}

/// The exact payload signed by the broker for one peer request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignedPeerPayload {
    pub nonce: String,
    pub client: String,
    pub requested_country: Option<String>,
    /// The WireGuard public key registered with this broker for the client.
    pub client_public_key: String,
    /// Unix seconds at which the Proton certificate used for this grant expires.
    pub certificate_expires_at: i64,
    pub data: PeerResponse,
}

/// `GET /v1/peer`: use the peer from the verified signed payload.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignedPeerResponse {
    pub data: PeerResponse,
    /// Exact signed UTF-8 JSON of a `SignedPeerPayload`. Verify before decoding.
    pub signed_payload: String,
    /// Standard base64 of the usign signature with the Ed25519 algorithm and broker key ID.
    pub signature: String,
}

/// `GET /v1/countries` item.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CountryResponse {
    pub code: String,
    pub servers: u64,
}

/// `GET /v1/status`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatusResponse {
    /// `active`, `expired` or `logged-out`.
    pub session: String,
    pub servers: u64,
    /// Unix seconds of the last server list refresh.
    pub refreshed_at: Option<i64>,
    /// Unix seconds when this client's certificate expires.
    pub certificate_expires_at: Option<i64>,
    /// Code of the last failed certificate request for this client, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_error: Option<String>,
}
