//! Domain layer: entities, services, repository ports, and shared errors.
//!
//! Add business domains under `src/domains/<name>/` and re-export them here.
//! See `docs/adr/001-domain-driven-design.md` for the layout and workflow.
//!
//! This crate must not depend on HTTP, storage, or logging implementations.

pub mod domains;
pub mod ports;
pub mod shared;

// Domains
pub use crate::domains::tunnel::{
    FIRST_HANDSHAKE_SECONDS, HANDSHAKE_STALE_SECONDS, TUNNEL_DEVICE_NAME, Traffic, TunnelDriver,
    TunnelKey, TunnelKeyStore, TunnelService, TunnelState, TunnelStatus,
};
pub use crate::domains::vpn::{
    CERTIFICATE_RENEWAL_SECONDS, Catalog, Client, ClientStore, Country, Endpoint, Peer, PeerGrant,
    Server, SessionState, Status, TUNNEL_ADDRESS, TUNNEL_DNS, TUNNEL_KEEPALIVE_SECONDS, TUNNEL_MTU,
    VpnProvider, VpnService, hash_token,
};
// Ports (interfaces implemented by adapters in other crates)
pub use crate::ports::logger::LogLevel;
// Shared errors and types
pub use crate::shared::errors::{BoxError, Context, DomainError, DomainResult};
pub use crate::shared::types::Environment;
pub use crate::shared::{constant_time_eq, unix_time};
