//! Use cases of the router API: register clients, hand out peers, keep certificates fresh.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use crate::domains::vpn::entities::{
    Catalog, Client, Country, Peer, PeerGrant, SessionState, Status, expired_certificate,
};
use crate::domains::vpn::ports::{ClientStore, VpnProvider};
use crate::shared::errors::{DomainError, DomainResult};

/// Certificates are renewed when they expire within this many seconds (30 days).
pub const CERTIFICATE_RENEWAL_SECONDS: i64 = 30 * 24 * 60 * 60;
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

    /// Registers a certificate for a key that is not a registered client (the container's own
    /// tunnel) and returns its expiry and the session that issued it.
    pub(crate) async fn certify(
        &self,
        public_key: &str,
        device_name: &str,
    ) -> DomainResult<(i64, Option<String>)> {
        self.require_session()?;
        let session = self.certificate_session()?;
        let result = self.provider.certify(public_key, device_name).await;
        self.verify_session(&session)?;
        Ok((result?, session))
    }

    pub(crate) fn certificate_session(&self) -> DomainResult<Option<String>> {
        self.provider.certificate_session()
    }

    pub(crate) fn verify_session(&self, session: &Option<String>) -> DomainResult<()> {
        if self.certificate_session()? == *session {
            return Ok(());
        }
        Err(DomainError::business_rule(
            "The Proton login changed while the request was in progress. Try again.",
            "PROTON_SESSION_CHANGED",
        ))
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

    /// Renews every certificate that expires within [`CERTIFICATE_RENEWAL_SECONDS`]. Returns
    /// how many were renewed, reporting client-specific failures and continuing past them.
    pub async fn renew(
        &self,
        now: i64,
        mut report_failure: impl FnMut(&str, &DomainError),
    ) -> DomainResult<usize> {
        self.require_session()?;
        let session = self.certificate_session()?;
        let due: Vec<Client> = self
            .clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|client| needs_certificate(client, &session, now))
            .cloned()
            .collect();
        let mut renewed = 0;
        for client in &due {
            match self.ensure_certificate(client, now).await {
                Ok(changed) => renewed += usize::from(changed),
                Err(error) if provider_unavailable(&error) => return Err(error),
                Err(error) => report_failure(&client.name, &error),
            }
        }
        Ok(renewed)
    }

    async fn ensure_certificate(&self, requested: &Client, now: i64) -> DomainResult<bool> {
        self.require_session()?;
        let client = self.registered_client(requested)?;
        if !needs_certificate(&client, &self.certificate_session()?, now) {
            return Ok(false);
        }
        let outcome = self
            .certify(&client.public_key, &client.name)
            .await
            .and_then(|(expires_at, session)| {
                if expires_at <= now {
                    return Err(expired_certificate());
                }
                Ok((expires_at, session))
            });
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let index = clients
            .iter()
            .position(|stored| stored.token_hash == client.token_hash)
            .ok_or_else(|| DomainError::not_found("Client", &client.name))?;
        let (expires_at, session) = match outcome {
            Ok(certificate) => certificate,
            Err(error) => {
                if !provider_unavailable(&error) {
                    clients[index].certificate_error = Some(error.code().to_owned());
                }
                return Err(error);
            }
        };
        self.verify_session(&session)?;
        let mut updated = clients.clone();
        updated[index].certificate_expires_at = Some(expires_at);
        updated[index].certificate_session = session;
        updated[index].certificate_error = None;
        self.store.save(&updated)?;
        *clients = updated;
        Ok(true)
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

    fn require_session(&self) -> DomainResult<()> {
        match self.provider.session() {
            SessionState::Active => Ok(()),
            SessionState::LoggedOut => Err(DomainError::business_rule(
                "The container is not logged in to Proton. Run the login command.",
                "NOT_LOGGED_IN",
            )),
            SessionState::Expired => Err(DomainError::business_rule(
                "The Proton session expired. Run the login command again.",
                "SESSION_EXPIRED",
            )),
        }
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

fn provider_unavailable(error: &DomainError) -> bool {
    matches!(
        error.code(),
        "PROTON_UNREACHABLE" | "SESSION_EXPIRED" | "NOT_LOGGED_IN" | "PROTON_SESSION_CHANGED"
    )
}

fn needs_certificate(client: &Client, session: &Option<String>, now: i64) -> bool {
    client.certificate_session != *session || certificate_due(client.certificate_expires_at, now)
}

/// True when a key has no certificate yet or its certificate expires within
/// [`CERTIFICATE_RENEWAL_SECONDS`].
pub fn certificate_due(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_none_or(|expires_at| expires_at - now < CERTIFICATE_RENEWAL_SECONDS)
}

pub(crate) fn certificate_valid(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_some_and(|expires_at| expires_at > now)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};

    use async_trait::async_trait;

    use super::*;
    use crate::domains::vpn::entities::{Endpoint, Server};

    const KEY: &str = "q0Bm0tYQ1z0eAyVnZ3c8v3Yq0Bm0tYQ1z0eAyVnZ3c8=";
    const OTHER_KEY: &str = "Yq0Bm0tYQ1z0eAyVnZ3c8v3q0Bm0tYQ1z0eAyVnZ3c8=";
    const YEAR: i64 = 365 * 24 * 60 * 60;

    type CatalogHook = Box<dyn FnOnce() + Send>;

    struct FakeProvider {
        before_catalog: Mutex<Option<CatalogHook>>,
        empty_catalog: AtomicBool,
        expires_at: AtomicI64,
        certificate_session: Mutex<Option<String>>,
        session: SessionState,
        expired: AtomicBool,
        certified: AtomicUsize,
    }

    #[async_trait]
    impl VpnProvider for FakeProvider {
        fn session(&self) -> SessionState {
            if self.expired.load(Ordering::SeqCst) {
                SessionState::Expired
            } else {
                self.session
            }
        }

        fn certificate_session(&self) -> DomainResult<Option<String>> {
            Ok(self.certificate_session.lock().expect("lock").clone())
        }

        fn validate_public_key(&self, _public_key: &str) -> DomainResult<()> {
            Ok(())
        }

        async fn catalog(&self) -> DomainResult<Catalog> {
            let hook = self.before_catalog.lock().expect("lock").take();
            if let Some(hook) = hook {
                hook();
            }
            if self.empty_catalog.load(Ordering::SeqCst) {
                return Ok(Catalog {
                    max_tier: 2,
                    servers: Vec::new(),
                });
            }
            Ok(Catalog {
                max_tier: 2,
                servers: vec![Server {
                    name: self
                        .certificate_session
                        .lock()
                        .expect("lock")
                        .clone()
                        .unwrap_or_else(|| "CH#1".to_owned()),
                    country: "CH".to_owned(),
                    tier: 2,
                    features: 0,
                    online: true,
                    load: 10,
                    score: 1.0,
                    endpoints: vec![Endpoint {
                        ip: "192.0.2.1".to_owned(),
                        public_key: KEY.to_owned(),
                    }],
                }],
            })
        }

        async fn certify(&self, _public_key: &str, device_name: &str) -> DomainResult<i64> {
            if device_name == "broken" {
                return Err(DomainError::validation(
                    "The stored test key cannot be certified.",
                ));
            }
            self.certified.fetch_add(1, Ordering::SeqCst);
            Ok(self.expires_at.load(Ordering::SeqCst))
        }
    }

    #[derive(Default)]
    struct MemoryStore {
        clients: Mutex<Vec<Client>>,
        full: AtomicBool,
    }

    impl ClientStore for MemoryStore {
        fn load(&self) -> DomainResult<Vec<Client>> {
            Ok(self.clients.lock().expect("lock").clone())
        }

        fn save(&self, clients: &[Client]) -> DomainResult<()> {
            if self.full.load(Ordering::SeqCst) {
                return Err(DomainError::internal("test.store.full", "disk full"));
            }
            *self.clients.lock().expect("lock") = clients.to_vec();
            Ok(())
        }
    }

    fn setup(session: SessionState) -> (VpnService, Arc<FakeProvider>, Arc<MemoryStore>) {
        let provider = Arc::new(FakeProvider {
            before_catalog: Mutex::new(None),
            empty_catalog: AtomicBool::new(false),
            expires_at: AtomicI64::new(YEAR),
            certificate_session: Mutex::new(None),
            session,
            expired: AtomicBool::new(false),
            certified: AtomicUsize::new(0),
        });
        let store = Arc::new(MemoryStore::default());
        let service = VpnService::new(provider.clone(), store.clone()).expect("service");
        (service, provider, store)
    }

    #[tokio::test]
    async fn hands_out_a_peer_and_certifies_once() {
        let (service, provider, store) = setup(SessionState::Active);
        let client = service
            .register("router", KEY, "token")
            .expect("registered");
        let peer = service.peer(&client, None, None, 0).await.expect("peer");
        assert_eq!(peer.peer.server_name, "CH#1");
        assert_eq!(peer.client_public_key, KEY);
        assert_eq!(peer.certificate_expires_at, YEAR);
        peer.ensure_unexpired(YEAR - 1).expect("still current");
        assert_eq!(
            peer.ensure_unexpired(YEAR).expect_err("expired").code(),
            "CERTIFICATE_EXPIRED"
        );
        service
            .peer(&client, Some("ch"), None, 1)
            .await
            .expect("peer");
        assert_eq!(provider.certified.load(Ordering::SeqCst), 1);
        assert_eq!(
            store.load().expect("load")[0].certificate_expires_at,
            Some(YEAR)
        );
    }

    #[tokio::test]
    async fn remembers_two_failed_servers_for_one_client_and_then_expires_them() {
        let (service, _, _) = setup(SessionState::Active);
        let client = service.register("router", KEY, "token").expect("client");
        let other = service
            .register("other", OTHER_KEY, "different")
            .expect("other client");
        service.refresh(0).await.expect("refresh");
        {
            let mut snapshot = service.snapshot.write().expect("snapshot lock");
            let servers = &mut snapshot.as_mut().expect("snapshot").catalog.servers;
            for index in 2..=3 {
                let mut server = servers[0].clone();
                server.name = format!("CH#{index}");
                server.score = f64::from(index);
                servers.push(server);
            }
        }
        for (requester, avoid, now, expected) in [
            (&client, Some("CH#1"), 1, "CH#2"),
            (&client, Some("CH#2"), 2, "CH#3"),
            (&other, Some("CH#2"), 2, "CH#1"),
            (&client, Some("CH#3"), 3, "CH#1"),
            (&client, None, CLIENT_AVOID_SECONDS + 1, "CH#1"),
        ] {
            let peer = service
                .peer(requester, Some("CH"), avoid, now)
                .await
                .expect("peer");
            assert_eq!(peer.peer.server_name, expected);
        }
    }

    #[tokio::test]
    async fn keeps_the_last_good_catalog_when_proton_sends_an_empty_list() {
        let (service, provider, _) = setup(SessionState::Active);
        assert_eq!(service.refresh(0).await.expect("populated list"), 1);
        provider.empty_catalog.store(true, Ordering::SeqCst);
        assert_eq!(
            service.refresh(1).await.expect_err("empty list").code(),
            "PROTON_UNREACHABLE"
        );
        assert_eq!(service.countries().expect("cached countries").len(), 1);
    }

    #[tokio::test]
    async fn a_new_login_invalidates_the_cached_peer_and_client_certificate() {
        let (service, provider, store) = setup(SessionState::Active);
        *provider.certificate_session.lock().expect("lock") = Some("CH#1".to_owned());
        let client = service
            .register("router", KEY, "token")
            .expect("registered");
        assert_eq!(
            service
                .peer(&client, None, None, 0)
                .await
                .expect("peer")
                .peer
                .server_name,
            "CH#1"
        );
        assert_eq!(service.status(&client).certificate_expires_at, Some(YEAR));

        *provider.certificate_session.lock().expect("lock") = Some("CH#2".to_owned());
        let status = service.status(&client);
        assert_eq!(status.servers, 0);
        assert_eq!(status.certificate_expires_at, None);
        assert_eq!(
            service
                .peer(&client, None, None, 1)
                .await
                .expect("new peer")
                .peer
                .server_name,
            "CH#2"
        );
        assert_eq!(
            store.load().expect("load")[0]
                .certificate_session
                .as_deref(),
            Some("CH#2")
        );
        assert_eq!(provider.certified.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn never_returns_a_peer_grant_with_an_expired_certificate() {
        let (service, _, _) = setup(SessionState::Active);
        let client = service
            .register("router", KEY, "token")
            .expect("registered");
        let failure = service
            .peer(&client, None, None, YEAR)
            .await
            .expect_err("expired upstream certificate must not become a signed grant");
        assert_eq!(failure.code(), "CERTIFICATE_EXPIRED");
    }

    #[tokio::test]
    async fn cached_peers_only_need_a_session_after_the_client_certificate_expires() {
        let (service, provider, _) = setup(SessionState::Active);
        let client = service
            .register("router", KEY, "token")
            .expect("registered");
        service
            .peer(&client, None, None, 0)
            .await
            .expect("initial peer");
        provider.expired.store(true, Ordering::SeqCst);
        service
            .peer(&client, None, None, YEAR - 1)
            .await
            .expect("cached peer");
        let error = service
            .peer(&client, None, None, YEAR)
            .await
            .expect_err("certificate expired");
        assert_eq!(error.code(), "SESSION_EXPIRED");
        assert_eq!(provider.certified.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn renews_certificates_close_to_expiry() {
        let (service, provider, _) = setup(SessionState::Active);
        let client = service
            .register("router", KEY, "token")
            .expect("registered");
        service.peer(&client, None, None, 0).await.expect("peer");
        assert_eq!(service.renew(0, |_, _| {}).await.expect("nothing due"), 0);
        let due = YEAR - CERTIFICATE_RENEWAL_SECONDS + 1;
        assert_eq!(service.renew(due, |_, _| {}).await.expect("renewed"), 1);
        assert_eq!(provider.certified.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn invalid_renewal_keeps_the_previous_certificate_until_it_expires() {
        let (service, provider, _) = setup(SessionState::Active);
        let client = service
            .register("router", KEY, "token")
            .expect("registered");
        service
            .peer(&client, None, None, 0)
            .await
            .expect("initial peer");

        let due = YEAR - CERTIFICATE_RENEWAL_SECONDS + 1;
        provider.expires_at.store(due, Ordering::SeqCst);
        let mut reported = None;
        let renewed = service
            .renew(due, |_, error| reported = Some(error.code().to_owned()))
            .await
            .expect("client-specific failure");
        assert_eq!(renewed, 0);
        assert_eq!(reported.as_deref(), Some("CERTIFICATE_EXPIRED"));
        let peer = service
            .peer(&client, None, None, due)
            .await
            .expect("cached peer");
        assert_eq!(peer.certificate_expires_at, YEAR);

        let new_expiry = YEAR + due;
        provider.expires_at.store(new_expiry, Ordering::SeqCst);
        assert_eq!(service.renew(due, |_, _| {}).await.expect("renewed"), 1);
        let peer = service
            .peer(&client, None, None, due)
            .await
            .expect("cached peer");
        assert_eq!(peer.certificate_expires_at, new_expiry);
    }

    #[tokio::test]
    async fn removal_during_catalog_load_prevents_a_peer_grant() {
        let (service, provider, _) = setup(SessionState::Active);
        let service = Arc::new(service);
        let client = service
            .register("router", KEY, "token")
            .expect("registered");
        let concurrent_service = Arc::clone(&service);
        *provider.before_catalog.lock().expect("lock") = Some(Box::new(move || {
            concurrent_service.remove("router").expect("removed");
        }));
        let error = service
            .peer(&client, None, None, 0)
            .await
            .expect_err("removed before selection completed");
        assert_eq!(error.code(), "ENTITY_NOT_FOUND");
    }

    #[tokio::test]
    async fn login_change_during_catalog_load_prevents_a_peer_grant() {
        let (service, provider, _) = setup(SessionState::Active);
        let client = service
            .register("router", KEY, "token")
            .expect("registered");
        let concurrent_provider = Arc::clone(&provider);
        *provider.before_catalog.lock().expect("lock") = Some(Box::new(move || {
            *concurrent_provider
                .certificate_session
                .lock()
                .expect("lock") = Some("new".to_owned());
        }));
        let error = service
            .peer(&client, None, None, 0)
            .await
            .expect_err("login changed before selection completed");
        assert_eq!(error.code(), "PROTON_SESSION_CHANGED");
    }

    #[tokio::test]
    async fn one_bad_certificate_does_not_stop_the_rest() {
        let (service, _, _) = setup(SessionState::Active);
        let first = service
            .register("first", KEY, "token-1")
            .expect("first client");
        let broken = service
            .register("broken", OTHER_KEY, "token-2")
            .expect("stored client");
        let last = service
            .register(
                "last",
                "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=",
                "token-3",
            )
            .expect("last client");

        let mut failures = Vec::new();
        let renewed = service
            .renew(0, |name, error| {
                failures.push((name.to_owned(), error.code().to_owned()));
            })
            .await
            .expect("round completed");

        assert_eq!(renewed, 2);
        assert_eq!(
            failures,
            [("broken".to_owned(), "VALIDATION_ERROR".to_owned())]
        );
        assert_eq!(service.status(&first).certificate_expires_at, Some(YEAR));
        assert_eq!(service.status(&last).certificate_expires_at, Some(YEAR));
        assert_eq!(service.status(&broken).certificate_expires_at, None);
        assert_eq!(
            service.status(&broken).certificate_error.as_deref(),
            Some("VALIDATION_ERROR")
        );
    }

    #[tokio::test]
    async fn reports_the_session_state() {
        let (service, _, _) = setup(SessionState::Expired);
        let client = service
            .register("router", KEY, "token")
            .expect("registered");
        let error = service
            .peer(&client, None, None, 0)
            .await
            .expect_err("expired");
        assert_eq!(error.code(), "SESSION_EXPIRED");
        let (service, _, _) = setup(SessionState::LoggedOut);
        assert_eq!(
            service.countries().expect_err("logged out").code(),
            "NOT_LOGGED_IN"
        );
    }

    #[test]
    fn authenticates_and_removes_clients() {
        let (service, _, _) = setup(SessionState::Active);
        service
            .register("router", KEY, "token")
            .expect("registered");
        assert!(service.authenticate("token").is_some());
        assert!(service.authenticate("wrong").is_none());
        let duplicate = service.register("other", KEY, "t2").expect_err("same key");
        assert_eq!(duplicate.code(), "CLIENT_EXISTS");
        service.register("other", OTHER_KEY, "t2").expect("second");
        service.remove("router").expect("removed");
        assert!(service.authenticate("token").is_none());
        assert!(service.remove("router").is_err());
    }

    #[test]
    fn a_failed_save_changes_nothing() {
        let (service, _, store) = setup(SessionState::Active);
        store.full.store(true, Ordering::SeqCst);
        assert!(service.register("router", KEY, "token").is_err());
        assert!(service.authenticate("token").is_none());

        store.full.store(false, Ordering::SeqCst);
        service
            .register("router", KEY, "token")
            .expect("registered");
        store.full.store(true, Ordering::SeqCst);
        assert!(service.remove("router").is_err());

        store.full.store(false, Ordering::SeqCst);
        service.remove("router").expect("removed on the next try");
        assert!(service.authenticate("token").is_none());
    }
}
