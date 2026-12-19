//! Ports the tunnel domain needs from adapters.

use crate::domains::tunnel::entities::{Traffic, TunnelKey};
use crate::domains::vpn::entities::Peer;
use crate::shared::errors::DomainResult;

/// The WireGuard interface of the container.
pub trait TunnelDriver: Send + Sync {
    /// A new key pair, base64: `(private, public)`.
    fn generate_key(&self) -> DomainResult<(String, String)>;

    /// Points the tunnel at `peer`. The first call creates the interface and sends all of the
    /// container's traffic through it; later calls only swap the peer, so nothing leaks around
    /// the tunnel while it switches servers.
    fn connect(&self, private_key: &str, peer: &Peer) -> DomainResult<()>;

    /// Counters of the current peer; the default when nothing is connected.
    fn traffic(&self) -> DomainResult<Traffic>;
}

/// Durable storage of the container's key pair.
pub trait TunnelKeyStore: Send + Sync {
    fn load(&self) -> DomainResult<Option<TunnelKey>>;
    fn save(&self, key: &TunnelKey) -> DomainResult<()>;
}
