use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};

use async_trait::async_trait;

use crate::domains::vpn::entities::SessionState;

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
