//! Use cases of the router API: register clients, hand out peers, keep certificates fresh.

mod certificates;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use crate::domains::vpn::entities::{
    Catalog, Client, Country, Peer, PeerGrant, Status, expired_certificate,
};
use crate::domains::vpn::ports::{ClientStore, VpnProvider};
use crate::shared::errors::{DomainError, DomainResult};

pub(crate) use self::certificates::certificate_valid;
pub use self::certificates::{CERTIFICATE_RENEWAL_SECONDS, certificate_due};

const CLIENT_AVOID_SECONDS: i64 = 15 * 60;

type ClientAvoidHistory = HashMap<String, HashMap<String, i64>>;

struct Snapshot {
    catalog: Catalog,
    refreshed_at: i64,
    session: Option<String>,
}

pub struct VpnService {
    provider: Arc<dyn VpnProvider>,
    store: Arc<dyn ClientStore>,
    clients: Mutex<Vec<Client>>,
    snapshot: RwLock<Option<Snapshot>>,
    client_avoids: Mutex<ClientAvoidHistory>,
}

impl VpnService {
    pub fn new(provider: Arc<dyn VpnProvider>, store: Arc<dyn ClientStore>) -> DomainResult<Self> {
        let clients = store.load()?;
        Ok(Self {
            provider,
            store,
            clients: Mutex::new(clients),
            snapshot: RwLock::new(None),
            client_avoids: Mutex::new(HashMap::new()),
        })
    }

    /// Registers a client under `token`. Each name and each key is used once.
    pub fn register(&self, name: &str, public_key: &str, token: &str) -> DomainResult<Client> {
        let client = Client::new(name, public_key, token)?;
        self.provider.validate_public_key(public_key)?;
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        if clients
            .iter()
            .any(|known| known.name == client.name || known.public_key == client.public_key)
        {
            return Err(DomainError::business_rule(
                "A client with this name or public key is already registered.",
                "CLIENT_EXISTS",
            ));
        }
        let mut updated = clients.clone();
        updated.push(client.clone());
        self.store.save(&updated)?;
        *clients = updated;
        Ok(client)
    }

    pub fn remove(&self, name: &str) -> DomainResult<()> {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let mut updated = clients.clone();
        let removed = clients
            .iter()
            .find(|client| client.name == name)
            .ok_or_else(|| DomainError::not_found("Client", name))?;
        updated.retain(|client| client.name != name);
        self.store.save(&updated)?;
        self.client_avoids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&removed.token_hash);
        *clients = updated;
        Ok(())
    }

    /// The client that owns `token`, if any.
    pub fn authenticate(&self, token: &str) -> Option<Client> {
        self.clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|client| client.matches(token))
            .cloned()
    }

    /// Fetches the server list from Proton and keeps it for peers and countries.
    pub async fn refresh(&self, now: i64) -> DomainResult<usize> {
        self.require_session()?;
        let session = self.certificate_session()?;
        let catalog = self.provider.catalog().await?;
        self.verify_session(&session)?;
        let count = catalog.servers.len();
        if count == 0 {
            return Err(DomainError::business_rule(
                "Proton sent an empty server list. Try again later.",
                "PROTON_UNREACHABLE",
            ));
        }
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Snapshot {
            catalog,
            refreshed_at: now,
            session,
        });
        Ok(count)
    }

    /// A peer for `client` in `country` (or the best server anywhere), avoiding `avoid`.
    /// Registers or renews the client's certificate first when needed.
    pub async fn peer(
        &self,
        client: &Client,
        country: Option<&str>,
        avoid: Option<&str>,
        now: i64,
    ) -> DomainResult<PeerGrant> {
        let current = self.registered_client(client)?;
        let session = self.certificate_session()?;
        if session != current.certificate_session
            || !certificate_valid(current.certificate_expires_at, now)
            || !self.has_snapshot(&session)
        {
            self.ensure_certificate(client, now).await?;
        }
        if !self.has_snapshot(&session) {
            self.refresh(now).await?;
        }
        let peer = self.read_snapshot(&session, |catalog| {
            let clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
            if !clients
                .iter()
                .any(|known| known.token_hash == current.token_hash)
            {
                return Err(DomainError::not_found("Client", &current.name));
            }
            let mut histories = self
                .client_avoids
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let history = histories.entry(current.token_hash.clone()).or_default();
            history.retain(|_, seen| now.saturating_sub(*seen) < CLIENT_AVOID_SECONDS);
            if let Some(server) = avoid
                && catalog.servers.iter().any(|known| known.name == server)
            {
                history
                    .entry(server.to_owned())
                    .and_modify(|seen| *seen = now.max(*seen))
                    .or_insert(now);
            }
            catalog.pick_for_client(country, avoid, history)
        })?;
        let current = self.registered_client(client)?;
        self.verify_session(&session)?;
        let certificate_expires_at = current
            .certificate_expires_at
            .filter(|_| current.certificate_session == session)
            .ok_or_else(expired_certificate)?;
        let grant = PeerGrant {
            peer,
            client_public_key: current.public_key,
            certificate_expires_at,
        };
        grant.ensure_unexpired(now)?;
        Ok(grant)
    }

    pub(crate) async fn pick_tunnel(
        &self,
        country: Option<&str>,
        tried: &[String],
        now: i64,
        cached_allowed: bool,
    ) -> DomainResult<Peer> {
        if !cached_allowed {
            self.require_session()?;
        }
        let session = self.certificate_session()?;
        if !self.has_snapshot(&session) {
            self.refresh(now).await?;
        }
        self.read_snapshot(&session, |catalog| catalog.pick_excluding(country, tried))
    }

    pub fn countries(&self) -> DomainResult<Vec<Country>> {
        self.require_session()?;
        self.read_snapshot(&self.certificate_session()?, |catalog| {
            Ok(catalog.countries())
        })
    }

    pub fn status(&self, client: &Client) -> Status {
        let session = self.certificate_session().ok();
        let snapshot = self.snapshot.read().unwrap_or_else(PoisonError::into_inner);
        let snapshot = snapshot
            .as_ref()
            .filter(|snapshot| Some(&snapshot.session) == session.as_ref());
        let (certificate_expires_at, certificate_error) = self
            .clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|known| known.token_hash == client.token_hash)
            .map(|client| {
                let expiry = client
                    .certificate_expires_at
                    .filter(|_| Some(&client.certificate_session) == session.as_ref());
                (expiry, client.certificate_error.clone())
            })
            .unwrap_or_default();
        Status {
            session: self.provider.session(),
            servers: snapshot
                .as_ref()
                .map_or(0, |snapshot| snapshot.catalog.servers.len()),
            refreshed_at: snapshot.as_ref().map(|snapshot| snapshot.refreshed_at),
            certificate_expires_at,
            certificate_error,
        }
    }

    fn registered_client(&self, requested: &Client) -> DomainResult<Client> {
        self.clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|client| client.token_hash == requested.token_hash)
            .cloned()
            .ok_or_else(|| DomainError::not_found("Client", &requested.name))
    }

    fn has_snapshot(&self, session: &Option<String>) -> bool {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|snapshot| snapshot.session == *session)
    }

    fn read_snapshot<T>(
        &self,
        session: &Option<String>,
        read: impl FnOnce(&Catalog) -> DomainResult<T>,
    ) -> DomainResult<T> {
        self.verify_session(session)?;
        let snapshot = self.snapshot.read().unwrap_or_else(PoisonError::into_inner);
        match snapshot
            .as_ref()
            .filter(|snapshot| snapshot.session == *session)
        {
            Some(snapshot) => read(&snapshot.catalog),
            None => Err(DomainError::business_rule(
                "The server list has not been loaded yet.",
                "NO_SERVER_AVAILABLE",
            )),
        }
    }
}

#[cfg(test)]
mod tests;
