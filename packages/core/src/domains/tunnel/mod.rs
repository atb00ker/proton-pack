//! Tunnel domain: the container's own WireGuard connection, which other containers join.

pub mod entities;
pub mod ports;
pub mod service;

pub use crate::domains::tunnel::entities::{
    FIRST_HANDSHAKE_SECONDS, HANDSHAKE_STALE_SECONDS, TUNNEL_DEVICE_NAME, Traffic, TunnelKey,
    TunnelState, TunnelStatus,
};
pub use crate::domains::tunnel::ports::{TunnelDriver, TunnelKeyStore};
pub use crate::domains::tunnel::service::TunnelService;
