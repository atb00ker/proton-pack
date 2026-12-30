//! Use cases of the tunnel: connect to the chosen country, switch countries, and move to
//! another server when handshakes stop.

use std::sync::{Arc, Mutex, PoisonError};

use crate::domains::tunnel::entities::{
    FIRST_HANDSHAKE_SECONDS, TUNNEL_DEVICE_NAME, Traffic, TunnelKey, TunnelState, TunnelStatus,
};
use crate::domains::tunnel::ports::{TunnelDriver, TunnelKeyStore};
use crate::domains::vpn::entities::Peer;
use crate::domains::vpn::service::{VpnService, certificate_due, certificate_valid};
use crate::shared::errors::{DomainError, DomainResult};

struct Connection {
    peer: Peer,
    connected_at: i64,
    session: Option<String>,
}

struct Inner {
    key: TunnelKey,
    country: Option<String>,
    connection: Option<Connection>,
    error: Option<String>,
    failed: Vec<(String, i64)>,
}

/// Retry an old failed server once its exclusion expires.
const FAILURE_WINDOW: i64 = 15 * 60;

pub struct TunnelService {
    vpn: Arc<VpnService>,
    driver: Arc<dyn TunnelDriver>,
    keys: Arc<dyn TunnelKeyStore>,
    inner: Mutex<Inner>,
}

impl TunnelService {
    /// Loads the container's key, or makes and stores one on first start. `country` is the
    /// startup choice; `None` means the best server anywhere.
    pub fn new(
        vpn: Arc<VpnService>,
        driver: Arc<dyn TunnelDriver>,
        keys: Arc<dyn TunnelKeyStore>,
        country: Option<&str>,
    ) -> DomainResult<Self> {
        let key = match keys.load()? {
            Some(key) => key,
            None => {
                let (private_key, public_key) = driver.generate_key()?;
                let key = TunnelKey {
                    private_key,
                    public_key,
                    certificate_expires_at: None,
                    certificate_session: None,
                };
                keys.save(&key)?;
                key
            }
        };
        Ok(Self {
            vpn,
            driver,
            keys,
            inner: Mutex::new(Inner {
                key,
                country: country.map(str::to_ascii_uppercase),
                connection: None,
                error: None,
                failed: Vec::new(),
            }),
        })
    }

    /// Connects when nothing is connected yet, and moves to another server in the same country
    /// when the current one stopped answering. Called on a short interval.
    pub async fn check(&self, now: i64) -> DomainResult<()> {
        let session = self.vpn.certificate_session()?;
        let traffic = self.traffic();
        let (country, tried) = {
            let mut inner = self.lock();
            inner
                .failed
                .retain(|(_, failed_at)| now.saturating_sub(*failed_at) < FAILURE_WINDOW);
            if inner
                .connection
                .as_ref()
                .is_some_and(|connection| connection.session != session)
            {
                inner.failed.clear();
            } else if let Some(connection) = &inner.connection {
                if now - connection.connected_at < FIRST_HANDSHAKE_SECONDS || traffic.fresh(now) {
                    return Ok(());
                }
                let failed = connection.peer.server_name.clone();
                if !inner.failed.iter().any(|(server, _)| server == &failed) {
                    inner.failed.push((failed, now));
                }
            }
            let tried: Vec<_> = inner
                .failed
                .iter()
                .map(|(server, _)| server.clone())
                .collect();
            (inner.country.clone(), tried)
        };
        self.connect(country, &tried, now).await.map(|_| ())
    }

    /// Switches to `country` (or the best server anywhere). The choice is kept only when a
    /// server there was found and the tunnel accepted it.
    pub async fn set_country(&self, country: Option<&str>, now: i64) -> DomainResult<TunnelStatus> {
        let country = country.map(str::to_ascii_uppercase);
        self.connect(country, &[], now).await?;
        Ok(self.status(now))
    }

    pub fn status(&self, now: i64) -> TunnelStatus {
        let traffic = self.traffic();
        let session = self.vpn.certificate_session().ok();
        let inner = self.lock();
        let state = match &inner.connection {
            Some(connection) if Some(&connection.session) != session.as_ref() => TunnelState::Down,
            None if inner.error.is_some() => TunnelState::Down,
            None => TunnelState::Connecting,
            Some(_) if traffic.fresh(now) => TunnelState::Up,
            Some(connection) if now - connection.connected_at < FIRST_HANDSHAKE_SECONDS => {
                TunnelState::Connecting
            }
            Some(_) => TunnelState::Down,
        };
        let peer = inner.connection.as_ref().map(|connection| &connection.peer);
        let error = if state == TunnelState::Up {
            None
        } else {
            inner.error.clone()
        };
        TunnelStatus {
            state,
            country: inner.country.clone(),
            server: peer.map(|peer| peer.server_name.clone()),
            server_country: peer.map(|peer| peer.country.clone()),
            endpoint: peer.map(|peer| peer.endpoint.clone()),
            connected_at: inner
                .connection
                .as_ref()
                .map(|connection| connection.connected_at),
            traffic,
            error,
        }
    }

    /// True when traffic flows through Proton.
    pub fn ready(&self, now: i64) -> bool {
        self.status(now).state == TunnelState::Up
    }

    /// Renew while the tunnel can carry requests to Proton.
    pub async fn renew_connected(&self, now: i64) -> DomainResult<()> {
        if self.ready(now) {
            self.certified_key(now).await?;
        }
        Ok(())
    }

    async fn connect(
        &self,
        country: Option<String>,
        tried: &[String],
        now: i64,
    ) -> DomainResult<Peer> {
        let result = self.try_connect(country.as_deref(), tried, now).await;
        let mut inner = self.lock();
        match &result {
            Ok((peer, session)) => {
                inner.country = country;
                inner.connection = Some(Connection {
                    peer: peer.clone(),
                    connected_at: now,
                    session: session.clone(),
                });
                inner.error = None;
            }
            Err(DomainError::Internal { .. }) => {
                inner.error = Some(
                    "The tunnel could not connect. Check the broker log for details.".to_owned(),
                );
            }
            Err(error) => inner.error = Some(error.to_string()),
        }
        result.map(|(peer, _)| peer)
    }

    async fn try_connect(
        &self,
        country: Option<&str>,
        tried: &[String],
        now: i64,
    ) -> DomainResult<(Peer, Option<String>)> {
        let key = self.lock().key.clone();
        let valid = key.certificate_session == self.vpn.certificate_session()?
            && certificate_valid(key.certificate_expires_at, now);
        let key = if valid {
            key
        } else {
            self.certified_key(now).await?
        };
        let peer = self.vpn.pick_tunnel(country, tried, now, valid).await?;
        self.vpn.verify_session(&key.certificate_session)?;
        self.driver.connect(&key.private_key, &peer)?;
        Ok((peer, key.certificate_session))
    }

    /// The key, after registering or renewing its certificate when due.
    async fn certified_key(&self, now: i64) -> DomainResult<TunnelKey> {
        let key = self.lock().key.clone();
        if key.certificate_session == self.vpn.certificate_session()?
            && !certificate_due(key.certificate_expires_at, now)
        {
            return Ok(key);
        }
        let (expires_at, session) = self
            .vpn
            .certify(&key.public_key, TUNNEL_DEVICE_NAME)
            .await?;
        let key = TunnelKey {
            certificate_expires_at: Some(expires_at),
            certificate_session: session,
            ..key
        };
        let mut inner = self.lock();
        self.vpn.verify_session(&key.certificate_session)?;
        self.keys.save(&key)?;
        inner.key = key.clone();
        Ok(key)
    }

    /// Interface counters; a read failure counts as no handshake, so the tunnel is retried.
    fn traffic(&self) -> Traffic {
        self.driver.traffic().unwrap_or_default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;

    use super::*;
    use crate::domains::vpn::entities::{Catalog, Client, Endpoint, Server, SessionState};
    use crate::domains::vpn::ports::{ClientStore, VpnProvider};
    use crate::shared::errors::DomainError;

    const YEAR: i64 = 365 * 24 * 60 * 60;
    const NOW: i64 = 1_000_000;

    struct FakeProvider {
        certificate_session: Mutex<Option<String>>,
        certified: AtomicUsize,
        expired: AtomicBool,
        unreachable: AtomicBool,
    }

    fn server(name: &str, country: &str, score: f64) -> Server {
        Server {
            name: name.to_owned(),
            country: country.to_owned(),
            tier: 2,
            features: 0,
            online: true,
            load: 10,
            score,
            endpoints: vec![Endpoint {
                ip: "192.0.2.1".to_owned(),
                public_key: "server-key".to_owned(),
            }],
        }
    }

    #[async_trait]
    impl VpnProvider for FakeProvider {
        fn session(&self) -> SessionState {
            if self.expired.load(Ordering::SeqCst) {
                SessionState::Expired
            } else {
                SessionState::Active
            }
        }

        fn certificate_session(&self) -> DomainResult<Option<String>> {
            Ok(self.certificate_session.lock().expect("lock").clone())
        }

        fn validate_public_key(&self, _public_key: &str) -> DomainResult<()> {
            Ok(())
        }

        async fn catalog(&self) -> DomainResult<Catalog> {
            Ok(Catalog {
                max_tier: 2,
                servers: vec![
                    server("CH#1", "CH", 1.0),
                    server("CH#2", "CH", 2.0),
                    server("CH#3", "CH", 3.0),
                    server("DE#1", "DE", 0.5),
                ],
            })
        }

        async fn certify(&self, _public_key: &str, device_name: &str) -> DomainResult<i64> {
            assert_eq!(device_name, TUNNEL_DEVICE_NAME);
            if self.unreachable.load(Ordering::SeqCst) {
                return Err(DomainError::business_rule(
                    "Test provider is unreachable.",
                    "PROTON_UNREACHABLE",
                ));
            }
            self.certified.fetch_add(1, Ordering::SeqCst);
            Ok(NOW + YEAR)
        }
    }

    struct NoClients;

    impl ClientStore for NoClients {
        fn load(&self) -> DomainResult<Vec<Client>> {
            Ok(Vec::new())
        }

        fn save(&self, _clients: &[Client]) -> DomainResult<()> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeDriver {
        connected: Mutex<Vec<String>>,
        traffic: Mutex<Traffic>,
        refuse: Mutex<bool>,
    }

    impl TunnelDriver for FakeDriver {
        fn generate_key(&self) -> DomainResult<(String, String)> {
            Ok(("private".to_owned(), "public".to_owned()))
        }

        fn connect(&self, private_key: &str, peer: &Peer) -> DomainResult<()> {
            assert_eq!(private_key, "private");
            if *self.refuse.lock().expect("lock") {
                return Err(DomainError::internal("test.wireguard", "no module"));
            }
            self.connected
                .lock()
                .expect("lock")
                .push(peer.server_name.clone());
            Ok(())
        }

        fn traffic(&self) -> DomainResult<Traffic> {
            Ok(*self.traffic.lock().expect("lock"))
        }
    }

    #[derive(Default)]
    struct MemoryKeys(Mutex<Option<TunnelKey>>);

    impl TunnelKeyStore for MemoryKeys {
        fn load(&self) -> DomainResult<Option<TunnelKey>> {
            Ok(self.0.lock().expect("lock").clone())
        }

        fn save(&self, key: &TunnelKey) -> DomainResult<()> {
            *self.0.lock().expect("lock") = Some(key.clone());
            Ok(())
        }
    }

    struct Setup {
        tunnel: TunnelService,
        provider: Arc<FakeProvider>,
        driver: Arc<FakeDriver>,
        keys: Arc<MemoryKeys>,
    }

    fn setup(country: Option<&str>) -> Setup {
        let provider = Arc::new(FakeProvider {
            certificate_session: Mutex::new(None),
            certified: AtomicUsize::new(0),
            expired: AtomicBool::new(false),
            unreachable: AtomicBool::new(false),
        });
        let vpn = Arc::new(VpnService::new(provider.clone(), Arc::new(NoClients)).expect("vpn"));
        let driver = Arc::new(FakeDriver::default());
        let keys = Arc::new(MemoryKeys::default());
        let tunnel =
            TunnelService::new(vpn, driver.clone(), keys.clone(), country).expect("tunnel");
        Setup {
            tunnel,
            provider,
            driver,
            keys,
        }
    }

    fn handshake(driver: &FakeDriver, at: i64) {
        driver.traffic.lock().expect("lock").last_handshake = Some(at);
    }

    #[tokio::test]
    async fn first_check_certifies_the_key_and_connects_to_the_chosen_country() {
        let setup = setup(Some("ch"));
        assert_eq!(setup.tunnel.status(NOW).state, TunnelState::Connecting);
        setup.tunnel.check(NOW).await.expect("connect");
        assert_eq!(*setup.driver.connected.lock().expect("lock"), ["CH#1"]);
        assert_eq!(setup.provider.certified.load(Ordering::SeqCst), 1);
        let stored = setup.keys.load().expect("load").expect("key");
        assert_eq!(stored.certificate_expires_at, Some(NOW + YEAR));

        let status = setup.tunnel.status(NOW);
        assert_eq!(status.state, TunnelState::Connecting);
        assert_eq!(status.country.as_deref(), Some("CH"));
        handshake(&setup.driver, NOW + 5);
        assert!(setup.tunnel.ready(NOW + 10));
    }

    #[tokio::test]
    async fn a_new_login_renews_a_live_tunnel_certificate() {
        let setup = setup(None);
        let session = &setup.provider.certificate_session;
        *session.lock().expect("lock") = Some("first".to_owned());
        setup.tunnel.check(NOW).await.expect("connect");
        handshake(&setup.driver, NOW + 5);
        assert!(setup.tunnel.ready(NOW + 10));

        *session.lock().expect("lock") = Some("second".to_owned());
        assert!(!setup.tunnel.ready(NOW + 10));
        setup.tunnel.check(NOW + 10).await.expect("reconnect");
        assert!(setup.tunnel.ready(NOW + 10));
        assert_eq!(setup.provider.certified.load(Ordering::SeqCst), 2);
        let stored = setup.keys.load().expect("load").expect("key");
        assert_eq!(stored.certificate_session.as_deref(), Some("second"));
    }

    #[tokio::test]
    async fn a_live_tunnel_is_left_alone() {
        let setup = setup(None);
        setup.tunnel.check(NOW).await.expect("connect");
        handshake(&setup.driver, NOW + 100);
        setup.tunnel.check(NOW + 200).await.expect("check");
        assert_eq!(*setup.driver.connected.lock().expect("lock"), ["DE#1"]);
        assert_eq!(setup.provider.certified.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stale_handshakes_move_to_another_server_in_the_same_country() {
        let setup = setup(Some("CH"));
        setup.tunnel.check(NOW).await.expect("connect");
        handshake(&setup.driver, NOW + 5);
        assert_eq!(setup.tunnel.status(NOW + 400).state, TunnelState::Down);
        setup.tunnel.check(NOW + 400).await.expect("reconnect");
        assert_eq!(
            *setup.driver.connected.lock().expect("lock"),
            ["CH#1", "CH#2"]
        );
    }

    #[tokio::test]
    async fn uses_cached_servers_until_the_valid_certificate_can_be_renewed() {
        let setup = setup(Some("CH"));
        setup.tunnel.check(NOW).await.expect("first peer");

        let day_340 = NOW + 340 * 24 * 60 * 60;
        setup.provider.unreachable.store(true, Ordering::SeqCst);
        setup
            .tunnel
            .check(day_340)
            .await
            .expect("cached peer during outage");
        setup.provider.expired.store(true, Ordering::SeqCst);
        setup
            .tunnel
            .check(day_340 + FIRST_HANDSHAKE_SECONDS)
            .await
            .expect("third cached peer");
        assert_eq!(
            *setup.driver.connected.lock().expect("lock"),
            ["CH#1", "CH#2", "CH#3"]
        );
        assert_eq!(setup.provider.certified.load(Ordering::SeqCst), 1);

        setup.provider.expired.store(false, Ordering::SeqCst);
        setup.provider.unreachable.store(false, Ordering::SeqCst);
        let restored = day_340 + FIRST_HANDSHAKE_SECONDS + 1;
        handshake(&setup.driver, restored);
        setup
            .tunnel
            .renew_connected(restored)
            .await
            .expect("renewed over live peer");
        assert_eq!(setup.provider.certified.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_missing_first_handshake_waits_before_switching() {
        let setup = setup(Some("CH"));
        setup.tunnel.check(NOW).await.expect("connect");
        setup.tunnel.check(NOW + 10).await.expect("wait");
        assert_eq!(setup.driver.connected.lock().expect("lock").len(), 1);
        setup
            .tunnel
            .check(NOW + FIRST_HANDSHAKE_SECONDS)
            .await
            .expect("switch");
        assert_eq!(
            *setup.driver.connected.lock().expect("lock"),
            ["CH#1", "CH#2"]
        );
    }

    #[tokio::test]
    async fn changing_country_keeps_the_old_choice_when_it_fails() {
        let setup = setup(Some("CH"));
        setup.tunnel.check(NOW).await.expect("connect");
        let error = setup
            .tunnel
            .set_country(Some("xx"), NOW)
            .await
            .expect_err("unknown");
        assert_eq!(error.code(), "UNKNOWN_COUNTRY");
        assert_eq!(setup.tunnel.status(NOW).country.as_deref(), Some("CH"));

        let status = setup
            .tunnel
            .set_country(Some("de"), NOW)
            .await
            .expect("switch");
        assert_eq!(status.country.as_deref(), Some("DE"));
        assert_eq!(status.server.as_deref(), Some("DE#1"));
        let status = setup.tunnel.set_country(None, NOW).await.expect("any");
        assert_eq!(status.country, None);
    }

    #[tokio::test]
    async fn a_driver_failure_is_reported_as_down() {
        let setup = setup(None);
        *setup.driver.refuse.lock().expect("lock") = true;
        setup.tunnel.check(NOW).await.expect_err("refused");
        let status = setup.tunnel.status(NOW);
        assert_eq!(status.state, TunnelState::Down);
        assert_eq!(
            status.error.as_deref(),
            Some("The tunnel could not connect. Check the broker log for details.")
        );
    }

    #[tokio::test]
    async fn the_key_is_made_once_and_kept() {
        let setup = setup(None);
        let key = setup.keys.load().expect("load").expect("key");
        assert_eq!(key.public_key, "public");
        assert!(format!("{key:?}").contains("<redacted>"));
        assert!(!format!("{key:?}").contains("\"private\""));

        let vpn =
            Arc::new(VpnService::new(setup.provider.clone(), Arc::new(NoClients)).expect("vpn"));
        let driver = Arc::new(FakeDriver::default());
        TunnelService::new(vpn, driver, setup.keys.clone(), None).expect("restart");
        assert_eq!(setup.keys.load().expect("load"), Some(key));
    }
}
