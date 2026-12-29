//! Transport contracts: request and response DTOs of the API.
//!
//! The API serializes these types and documents them in OpenAPI (`utoipa::ToSchema`). JSON fields
//! are camelCase on the wire. This crate must not depend on core or HTTP framework crates.

pub mod envelopes;
pub mod error;
pub mod health;
pub mod tunnel;
pub mod vpn;

pub use crate::envelopes::{DetailsResponse, ListResponse};
pub use crate::error::ErrorResponse;
pub use crate::health::{HealthResponse, RootResponse};
pub use crate::tunnel::{TunnelCountryRequest, TunnelResponse};
pub use crate::vpn::{
    CountryResponse, PeerQuery, PeerResponse, RegisterClientRequest, RegisteredClient,
    SignedPeerPayload, SignedPeerResponse, StatusResponse,
};
