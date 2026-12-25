//! Ports the VPN domain needs from adapters.

use async_trait::async_trait;

use crate::domains::vpn::entities::{Catalog, Client, SessionState};
use crate::shared::errors::DomainResult;

/// Proton's server list and certificates, behind the account session.
#[async_trait]
pub trait VpnProvider: Send + Sync {
    fn session(&self) -> SessionState;

    /// Identifies the login that issued the current certificates. Token refresh keeps it.
    fn certificate_session(&self) -> DomainResult<Option<String>> {
        Ok(None)
    }

    /// Validates that a WireGuard public key can be used to request a certificate.
    fn validate_public_key(&self, public_key: &str) -> DomainResult<()>;

    /// The current server list and the account's highest server tier.
    async fn catalog(&self) -> DomainResult<Catalog>;

    /// Registers a persistent certificate for a WireGuard public key and returns its expiry in
    /// Unix seconds.
    async fn certify(&self, public_key: &str, device_name: &str) -> DomainResult<i64>;
}

/// Durable storage of registered clients.
pub trait ClientStore: Send + Sync {
    fn load(&self) -> DomainResult<Vec<Client>>;
    fn save(&self, clients: &[Client]) -> DomainResult<()>;
}
