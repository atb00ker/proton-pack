//! [`VpnProvider`] on Proton's API: the server list and persistent certificates, with the
//! session refreshed (and optionally signed in again) when Proton stops accepting it.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use proton_pack_core::{
    Catalog, DomainError, DomainResult, Endpoint, Server, SessionState, VpnProvider, hash_token,
};
use reqwest::Method;
use serde::Deserialize;
use serde::de::{DeserializeOwned, SeqAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::sync::OwnedMutexGuard;

use crate::api::{Credentials, ProtonApi};
use crate::error::ProtonError;
use crate::keys::ed25519_pem;
use crate::login::{refresh, revoke, sign_in, submit_code};
use crate::session::Session;
use crate::totp;

/// Persistent certificates last up to a year.
const CERTIFICATE_DURATION: &str = "525600 min";

/// Account material for signing in again without a person, off unless all three are supplied.
pub struct Relogin {
    pub username: String,
    pub password: String,
    pub totp_secret: String,
}

#[derive(Clone)]
pub struct ProtonProvider {
    api: Arc<ProtonApi>,
    path: PathBuf,
    session: Arc<tokio::sync::Mutex<SessionCache>>,
    state: Arc<Mutex<SessionState>>,
    relogin: Option<Arc<Relogin>>,
    stopping: Arc<AtomicBool>,
}

struct SessionCache {
    stored: Option<Session>,
    active: Option<Session>,
    displaced: Vec<Session>,
}

impl ProtonProvider {
    /// Loads the session stored at `path`, if any.
    pub fn new(
        api: ProtonApi,
        path: PathBuf,
        relogin: Option<Relogin>,
    ) -> Result<Self, ProtonError> {
        let session = Session::load(&path)?;
        let state = if session.is_some() {
            SessionState::Active
        } else {
            SessionState::LoggedOut
        };
        Ok(Self {
            api: Arc::new(api),
            path,
            session: Arc::new(tokio::sync::Mutex::new(SessionCache {
                stored: session.clone(),
                active: session,
                displaced: Vec::new(),
            })),
            state: Arc::new(Mutex::new(state)),
            relogin: relogin.map(Arc::new),
            stopping: Arc::new(AtomicBool::new(false)),
        })
    }

    fn set_state(&self, state: SessionState) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }

    fn reload(&self, cache: &mut SessionCache) -> Result<(), ProtonError> {
        // The atomic rename makes ordinary reads consistent. Retain the in-memory token if
        // a refresh succeeded but the state file could not be updated.
        let stored = Session::load(&self.path)?;
        if stored != cache.stored {
            if cache.active != cache.stored
                && let Some(previous) = cache.active.take()
                && stored
                    .as_ref()
                    .is_none_or(|current| current.uid != previous.uid)
            {
                cache.displaced.push(previous);
            }
            cache.active = stored.clone();
            cache.stored = stored;
            self.set_state(if cache.active.is_some() {
                SessionState::Active
            } else {
                SessionState::LoggedOut
            });
        }
        Ok(())
    }

    /// Sends an authenticated request, refreshing or signing in again once on `401`.
    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, ProtonError> {
        let mut guard = self.session.clone().lock_owned().await;
        if self.stopping.load(Ordering::Acquire) {
            return Err(ProtonError::Stopping);
        }
        self.reload(&mut guard)?;
        self.persist_pending(&mut guard).await?;
        self.revoke_displaced(&mut guard).await;
        let Some(session) = guard.active.clone() else {
            return Err(ProtonError::Unauthorized);
        };
        match self.send(&session, method.clone(), path, body).await {
            Err(ProtonError::Unauthorized) => {}
            other => return other,
        }

        // The task keeps the session lock until the rotated tokens are retained, even if the
        // caller disconnects or its request times out while Proton is handling the refresh.
        let provider = self.clone();
        let guard = tokio::spawn(async move { provider.renew_and_save(guard, session).await })
            .await
            .map_err(ProtonError::RefreshTask)??;
        let current = guard.active.as_ref().ok_or(ProtonError::Unauthorized)?;
        self.send(current, method, path, body).await
    }

    async fn renew_and_save(
        &self,
        mut guard: OwnedMutexGuard<SessionCache>,
        session: Session,
    ) -> Result<OwnedMutexGuard<SessionCache>, ProtonError> {
        match self.renew(&session).await {
            Ok(renewed) => {
                guard.active = Some(renewed);
                self.set_state(SessionState::Active);
                self.persist_pending(&mut guard).await?;
                self.revoke_displaced(&mut guard).await;
            }
            Err(error) => {
                self.reload(&mut guard)?;
                if guard
                    .active
                    .as_ref()
                    .is_none_or(|current| *current == session)
                {
                    return Err(error);
                }
            }
        }
        Ok(guard)
    }

    async fn persist_pending(&self, cache: &mut SessionCache) -> Result<(), ProtonError> {
        let Some(renewed) = cache
            .active
            .clone()
            .filter(|active| Some(active) != cache.stored.as_ref())
        else {
            return Ok(());
        };
        match renewed.save_if(&self.path, cache.stored.as_ref()) {
            Ok(true) => {
                cache.stored = Some(renewed);
                tracing::info!("proton.session.renewed");
            }
            Ok(false) => self.reload(cache)?,
            Err(error) => {
                tracing::warn!(reason = %error, "proton.session.save.pending");
                // The public certificate identity comes from disk. Never serve a different
                // Proton identity until its session has been committed there.
                if cache
                    .stored
                    .as_ref()
                    .is_none_or(|stored| stored.uid != renewed.uid)
                {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    async fn revoke_displaced(&self, cache: &mut SessionCache) {
        for index in (0..cache.displaced.len()).rev() {
            match revoke(&self.api, &cache.displaced[index]).await {
                Ok(()) => {
                    cache.displaced.swap_remove(index);
                }
                Err(error) => {
                    tracing::warn!(reason = %error, "proton.session.revoke.failed");
                    if !error.is_temporary() {
                        cache.displaced.swap_remove(index);
                    }
                }
            }
        }
    }

    /// Stops admitting calls and waits for an in-flight refresh and its final save attempt.
    pub async fn shutdown(&self) {
        self.stopping.store(true, Ordering::Release);
        let mut cache = self.session.lock().await;
        if let Err(error) = self.reload(&mut cache) {
            tracing::warn!(reason = %error, "proton.session.shutdown.reload.failed");
        } else if let Err(error) = self.persist_pending(&mut cache).await {
            tracing::warn!(reason = %error, "proton.session.shutdown.save.failed");
        }
        self.revoke_displaced(&mut cache).await;
    }

    /// New tokens from the refresh token, or from signing in again when that is configured. The
    /// session expires only when Proton refuses it, not when Proton cannot be reached.
    async fn renew(&self, session: &Session) -> Result<Session, ProtonError> {
        let error = match refresh(&self.api, session).await {
            Ok(renewed) => return Ok(renewed),
            Err(error) => error,
        };
        tracing::warn!(reason = %error, "proton.session.refresh.failed");
        if error.is_temporary() {
            return Err(error);
        }
        self.sign_in_again().await.map_err(|error| {
            if error.is_temporary() {
                return error;
            }
            self.set_state(SessionState::Expired);
            tracing::warn!(reason = %error, "proton.session.expired");
            ProtonError::Unauthorized
        })
    }

    async fn send<T: DeserializeOwned>(
        &self,
        session: &Session,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, ProtonError> {
        let credentials = Credentials {
            uid: &session.uid,
            access_token: Some(&session.access_token),
        };
        self.api.send(method, path, Some(credentials), body).await
    }

    async fn sign_in_again(&self) -> Result<Session, ProtonError> {
        let Some(relogin) = &self.relogin else {
            return Err(ProtonError::Unauthorized);
        };
        let pending = sign_in(&self.api, &relogin.username, &relogin.password).await?;
        if pending.needs_code {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs());
            let code = totp::code(&relogin.totp_secret, now)?;
            submit_code(&self.api, &pending.session, &code).await?;
        }
        tracing::info!("proton.session.signed-in-again");
        Ok(pending.session)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Account {
    #[serde(rename = "VPN")]
    vpn: AccountVpn,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AccountVpn {
    #[serde(default)]
    max_tier: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Logicals {
    #[serde(deserialize_with = "read_logical_servers")]
    logical_servers: Vec<Logical>,
}

fn read_logical_servers<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Vec<Logical>, D::Error> {
    struct LogicalServers;

    impl<'de> Visitor<'de> for LogicalServers {
        type Value = Vec<Logical>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a list of Proton servers")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
            let mut servers = Vec::new();
            let mut skipped = 0;
            while let Some(entry) = input.next_element::<&RawValue>()? {
                match serde_json::from_str(entry.get()) {
                    Ok(server) => servers.push(server),
                    Err(_) => skipped += 1,
                }
            }
            if skipped != 0 {
                tracing::warn!(skipped, "proton.catalog.entries.invalid");
            }
            Ok(servers)
        }
    }

    input.deserialize_seq(LogicalServers)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Logical {
    name: String,
    exit_country: String,
    #[serde(default)]
    tier: u8,
    #[serde(default)]
    features: u32,
    #[serde(default)]
    status: u8,
    #[serde(default)]
    load: u8,
    #[serde(default)]
    score: f64,
    #[serde(default)]
    servers: Vec<Physical>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Physical {
    #[serde(rename = "EntryIP")]
    entry_ip: String,
    #[serde(rename = "X25519PublicKey", default)]
    public_key: Option<String>,
    #[serde(default)]
    status: u8,
}

impl From<Logical> for Server {
    fn from(logical: Logical) -> Self {
        Self {
            name: logical.name,
            country: logical.exit_country.to_ascii_uppercase(),
            tier: logical.tier,
            features: logical.features,
            online: logical.status == 1,
            load: logical.load,
            score: logical.score,
            endpoints: logical
                .servers
                .into_iter()
                .filter(|physical| physical.status == 1)
                .filter_map(|physical| {
                    physical.public_key.map(|public_key| Endpoint {
                        ip: physical.entry_ip,
                        public_key,
                    })
                })
                .collect(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Certificate {
    expiration_time: i64,
}

fn certificate_public_key(public_key: &str) -> DomainResult<String> {
    ed25519_pem(public_key).ok_or_else(|| {
        DomainError::validation("The public key is not a usable WireGuard key.")
            .with_field("publicKey")
    })
}

#[async_trait]
impl VpnProvider for ProtonProvider {
    fn session(&self) -> SessionState {
        if let Ok(mut guard) = self.session.try_lock() {
            _ = self.reload(&mut guard);
        }
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn certificate_session(&self) -> DomainResult<Option<String>> {
        Ok(Session::load(&self.path)?.map(|session| hash_token(&session.uid)))
    }

    fn validate_public_key(&self, public_key: &str) -> DomainResult<()> {
        certificate_public_key(public_key).map(|_| ())
    }

    async fn catalog(&self) -> DomainResult<Catalog> {
        let account: Account = self.call(Method::GET, "/vpn/v2", None).await?;
        let logicals: Logicals = self
            .call(Method::GET, "/vpn/v1/logicals?WithState=true", None)
            .await?;
        Ok(Catalog {
            max_tier: account.vpn.max_tier,
            servers: logicals
                .logical_servers
                .into_iter()
                .map(Server::from)
                .collect(),
        })
    }

    async fn certify(&self, public_key: &str, device_name: &str) -> DomainResult<i64> {
        let pem = certificate_public_key(public_key)?;
        let body = json!({
            "ClientPublicKey": pem,
            "Mode": "persistent",
            "DeviceName": device_name,
            "Duration": CERTIFICATE_DURATION,
            "Features": {
                "NetShieldLevel": 0,
                "RandomNAT": true,
                "PortForwarding": false,
                "SplitTCP": true,
            },
        });
        let certificate: Certificate = self
            .call(Method::POST, "/vpn/v1/certificate", Some(&body))
            .await?;
        tracing::info!(
            device = device_name,
            expires_at = certificate.expiration_time,
            "proton.certificate.registered"
        );
        Ok(certificate.expiration_time)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};

    use super::*;
    use crate::api::ApiConfig;

    /// Answers one request per entry with that status and body, then stops listening.
    fn proton(answers: Vec<(&'static str, &'static str)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            for (status, body) in answers {
                let (mut stream, _) = listener.accept().expect("connection");
                let mut request = [0u8; 8192];
                let _ = stream.read(&mut request).expect("request");
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .expect("response");
            }
        });
        format!("http://{address}")
    }

    fn provider(name: &str, base_url: String) -> ProtonProvider {
        let path = std::env::temp_dir().join(format!("proton-pack-{name}-{}", std::process::id()));
        Session {
            uid: "uid".to_owned(),
            access_token: "access".to_owned(),
            refresh_token: "refresh".to_owned(),
        }
        .save(&path)
        .expect("saved");
        let api = ProtonApi::new(ApiConfig {
            base_url,
            app_version: "test".to_owned(),
            user_agent: "test".to_owned(),
        })
        .expect("client");
        ProtonProvider::new(api, path, None).expect("provider")
    }

    fn fixture_cleanup(provider: &ProtonProvider) {
        std::fs::remove_file(&provider.path).expect("remove session");
        std::fs::remove_file(provider.path.with_extension("lock")).expect("remove lock");
    }

    fn request(mut stream: &TcpStream) -> String {
        let mut reader = BufReader::new(&mut stream);
        let mut headers = String::new();
        loop {
            let before = headers.len();
            if reader.read_line(&mut headers).expect("header") == 0 || &headers[before..] == "\r\n"
            {
                return headers.to_ascii_lowercase();
            }
        }
    }

    fn respond(mut stream: &TcpStream, status: &str, body: &str) {
        write!(
            stream,
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("response");
    }

    fn replacement() -> Session {
        Session {
            uid: "new-uid".to_owned(),
            access_token: "new-access".to_owned(),
            refresh_token: "new-refresh".to_owned(),
        }
    }

    #[tokio::test]
    async fn logout_retries_revocation_with_fresh_credentials() {
        let provider = provider(
            "logout-refresh",
            proton(vec![
                ("401 Unauthorized", r#"{"Code":401}"#),
                (
                    "200 OK",
                    r#"{"Code":1000,"AccessToken":"renewed","RefreshToken":"next"}"#,
                ),
                ("503 Service Unavailable", r#"{"Code":503}"#),
                ("200 OK", r#"{"Code":1000}"#),
            ]),
        );
        let session = Session::load(&provider.path)
            .expect("load")
            .expect("session");
        assert!(
            crate::end_session(&provider.api, &session, Some(&provider.path))
                .await
                .is_err()
        );
        let saved = Session::load(&provider.path)
            .expect("load")
            .expect("renewed session");
        assert_eq!(saved.access_token, "renewed");
        assert!(
            crate::end_session(&provider.api, &saved, Some(&provider.path))
                .await
                .expect("logout")
        );
        assert!(!provider.path.exists());
        std::fs::remove_file(provider.path.with_extension("lock")).expect("remove lock");
    }

    #[tokio::test]
    async fn logout_uses_the_refresh_result_even_if_it_cannot_be_saved() {
        let provider = provider(
            "logout-save-failed",
            proton(vec![
                ("401 Unauthorized", r#"{"Code":401}"#),
                (
                    "200 OK",
                    r#"{"Code":1000,"AccessToken":"renewed","RefreshToken":"next"}"#,
                ),
                ("200 OK", r#"{"Code":1000}"#),
            ]),
        );
        let session = Session::load(&provider.path)
            .expect("load")
            .expect("session");
        let temporary = provider.path.with_extension("tmp");
        std::fs::create_dir(&temporary).expect("prevent atomic save");
        assert!(
            crate::end_session(&provider.api, &session, Some(&provider.path))
                .await
                .expect("signed out")
        );
        assert!(!provider.path.exists());
        std::fs::remove_dir(&temporary).expect("remove temporary directory");
        std::fs::remove_file(provider.path.with_extension("lock")).expect("remove lock");
    }

    #[tokio::test]
    async fn a_definitively_expired_session_can_be_removed_or_replaced() {
        let provider = provider(
            "logout-expired",
            proton(vec![
                ("401 Unauthorized", r#"{"Code":401}"#),
                ("422 Unprocessable Entity", r#"{"Code":10013}"#),
                ("401 Unauthorized", r#"{"Code":401}"#),
                ("422 Unprocessable Entity", r#"{"Code":10013}"#),
            ]),
        );
        let session = Session::load(&provider.path)
            .expect("load")
            .expect("session");
        assert!(
            crate::end_session(&provider.api, &session, Some(&provider.path))
                .await
                .expect("expired logout")
        );
        assert!(!provider.path.exists());
        let replacement = replacement();
        replacement.save(&provider.path).expect("new sign-in");
        assert!(
            crate::end_session(&provider.api, &session, None)
                .await
                .expect("expired previous sign-in")
        );
        assert_eq!(
            Session::load(&provider.path).expect("saved"),
            Some(replacement)
        );
        fixture_cleanup(&provider);
    }

    #[tokio::test]
    async fn shutdown_waits_for_a_refresh_after_its_caller_leaves() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let provider = provider(
            "refresh-drain",
            format!("http://{}", listener.local_addr().expect("address")),
        );
        let (refreshing, started) = tokio::sync::oneshot::channel();
        let (respond_now, resume) = std::sync::mpsc::channel();
        let upstream = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("expired request");
            assert!(request(&socket).starts_with("get /vpn/v2 "));
            respond(&socket, "401 Unauthorized", r#"{"Code":401}"#);
            let (socket, _) = listener.accept().expect("refresh request");
            assert!(request(&socket).starts_with("post /auth/refresh "));
            refreshing.send(()).expect("notify caller");
            resume.recv().expect("finish refresh");
            respond(
                &socket,
                "200 OK",
                r#"{"Code":1000,"AccessToken":"renewed","RefreshToken":"next"}"#,
            );
        });
        let client = provider.clone();
        let request =
            tokio::spawn(async move { client.call::<Value>(Method::GET, "/vpn/v2", None).await });
        started.await.expect("refresh reached upstream");
        request.abort();
        assert!(request.await.expect_err("cancelled").is_cancelled());

        let mut shutdown = std::pin::pin!(provider.shutdown());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(25), &mut shutdown)
                .await
                .is_err()
        );
        respond_now.send(()).expect("release refresh response");
        shutdown.await;
        let stored = Session::load(&provider.path)
            .expect("load")
            .expect("session");
        assert_eq!(stored.refresh_token, "next");
        upstream.join().expect("stand-in");
        fixture_cleanup(&provider);
    }

    #[tokio::test]
    async fn shutdown_revokes_an_unsaved_refresh_displaced_by_logout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let provider = provider(
            "refresh-displaced",
            format!("http://{}", listener.local_addr().expect("address")),
        );
        let temporary = provider.path.with_extension("tmp");
        std::fs::create_dir(&temporary).expect("prevent atomic save");
        let (revoking, revoke_started) = tokio::sync::oneshot::channel();
        let (finish_first, first_cancelled) = std::sync::mpsc::channel();
        let upstream = std::thread::spawn(move || {
            for (method, status, body) in [
                ("get /vpn/v2", "401 Unauthorized", r#"{"Code":401}"#),
                (
                    "post /auth/refresh",
                    "200 OK",
                    r#"{"Code":1000,"AccessToken":"renewed","RefreshToken":"next"}"#,
                ),
                ("get /vpn/v2", "200 OK", r#"{"Code":1000}"#),
            ] {
                let (socket, _) = listener.accept().expect("connection");
                let headers = request(&socket);
                assert!(headers.starts_with(method));
                respond(&socket, status, body);
            }
            let (socket, _) = listener.accept().expect("first revoke");
            assert!(request(&socket).starts_with("delete /auth "));
            revoking.send(()).expect("notify caller");
            first_cancelled.recv().expect("finish first revoke");
            drop(socket);
            let (socket, _) = listener.accept().expect("shutdown retries revoke");
            let headers = request(&socket);
            assert!(headers.starts_with("delete /auth "));
            assert!(headers.contains("authorization: bearer renewed\r\n"));
            respond(&socket, "200 OK", r#"{"Code":1000}"#);
        });
        provider
            .call::<Value>(Method::GET, "/vpn/v2", None)
            .await
            .expect("uses in-memory credentials");
        std::fs::remove_file(&provider.path).expect("external logout removes stale session");
        assert_eq!(provider.session(), SessionState::LoggedOut);
        let caller = provider.clone();
        let request =
            tokio::spawn(async move { caller.call::<Value>(Method::GET, "/vpn/v2", None).await });
        revoke_started.await.expect("first revoke in flight");
        request.abort();
        assert!(request.await.expect_err("cancelled call").is_cancelled());
        finish_first.send(()).expect("release first revoke");
        provider.shutdown().await;
        assert!(!provider.path.exists());
        upstream.join().expect("stand-in");
        std::fs::remove_dir(&temporary).expect("remove temporary directory");
        std::fs::remove_file(provider.path.with_extension("lock")).expect("remove lock");
    }

    #[tokio::test]
    async fn retrying_a_failed_save_does_not_consume_another_refresh_token() {
        let provider = provider(
            "refresh-save",
            proton(vec![
                ("401 Unauthorized", r#"{"Code":401}"#),
                (
                    "200 OK",
                    r#"{"Code":1000,"AccessToken":"renewed","RefreshToken":"next"}"#,
                ),
                ("200 OK", r#"{"Code":1000}"#),
                ("200 OK", r#"{"Code":1000}"#),
            ]),
        );
        let temporary = provider.path.with_extension("tmp");
        std::fs::create_dir(&temporary).expect("prevent atomic save");
        provider
            .call::<Value>(Method::GET, "/vpn/v2", None)
            .await
            .expect("uses in-memory credentials");
        assert_eq!(
            Session::load(&provider.path)
                .expect("load")
                .expect("previous session")
                .refresh_token,
            "refresh"
        );
        std::fs::remove_dir(&temporary).expect("allow atomic save again");
        provider
            .call::<Value>(Method::GET, "/vpn/v2", None)
            .await
            .expect("persisted during the next request");
        assert_eq!(
            Session::load(&provider.path)
                .expect("load")
                .expect("renewed session")
                .refresh_token,
            "next"
        );
        fixture_cleanup(&provider);
    }

    #[test]
    fn ignores_an_invalid_entry_in_the_proton_catalog() {
        let catalog: Logicals = serde_json::from_str(
            r#"{"LogicalServers":[
            {"Name":"CH#1","ExitCountry":"CH"},
            {"Name":23,"ExitCountry":"DE"},
            {"Name":"DE#1","ExitCountry":"DE"}
        ]}"#,
        )
        .expect("valid entries");
        assert_eq!(
            catalog
                .logical_servers
                .iter()
                .map(|server| server.name.as_str())
                .collect::<Vec<_>>(),
            ["CH#1", "DE#1"]
        );
    }

    #[tokio::test]
    async fn uses_an_interactive_sign_in_on_the_next_request() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let provider = provider(
            "replacement",
            format!("http://{}", listener.local_addr().expect("address")),
        );
        replacement().replace(&provider.path).expect("replace");
        let upstream = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("connection");
            let headers = request(&socket);
            assert!(headers.contains("authorization: bearer new-access\r\n"));
            respond(&socket, "200 OK", r#"{"Code":1000}"#);
        });
        provider
            .call::<Value>(Method::GET, "/vpn/v2", None)
            .await
            .expect("new session used");
        upstream.join().expect("stand-in");
        fixture_cleanup(&provider);
    }

    #[tokio::test]
    async fn a_refresh_in_flight_cannot_overwrite_an_interactive_sign_in() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let provider = provider(
            "refresh-race",
            format!("http://{}", listener.local_addr().expect("address")),
        );
        let path = provider.path.clone();
        let upstream = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("connection");
            assert!(request(&socket).contains("authorization: bearer access\r\n"));
            respond(&socket, "401 Unauthorized", "{}");
            let (socket, _) = listener.accept().expect("refresh");
            assert!(request(&socket).starts_with("post /auth/refresh "));
            replacement().replace(&path).expect("interactive sign-in");
            respond(
                &socket,
                "200 OK",
                r#"{"Code":1000,"AccessToken":"old-updated","RefreshToken":"old-refresh"}"#,
            );

            let (socket, _) = listener.accept().expect("end old session");
            let headers = request(&socket);
            assert!(headers.starts_with("delete /auth "));
            assert!(headers.contains("authorization: bearer old-updated\r\n"));
            respond(&socket, "200 OK", r#"{"Code":1000}"#);

            let (socket, _) = listener.accept().expect("retry");
            assert!(request(&socket).contains("authorization: bearer new-access\r\n"));
            respond(&socket, "200 OK", r#"{"Code":1000}"#);
        });

        provider
            .call::<Value>(Method::GET, "/vpn/v2", None)
            .await
            .expect("retried with new session");
        upstream.join().expect("stand-in");
        assert_eq!(
            Session::load(&provider.path).expect("read"),
            Some(replacement())
        );
        fixture_cleanup(&provider);
    }

    #[tokio::test]
    async fn keeps_the_session_when_proton_is_down_during_a_refresh() {
        let provider = provider(
            "down",
            proton(vec![
                ("401 Unauthorized", "{}"),
                ("503 Service Unavailable", "{}"),
            ]),
        );
        let error = provider.catalog().await.expect_err("refresh fails");
        assert!(!error.to_string().contains("no longer accepts"), "{error}");
        assert_eq!(provider.session(), SessionState::Active);
        fixture_cleanup(&provider);
    }

    #[tokio::test]
    async fn expires_the_session_when_proton_refuses_the_refresh_token() {
        let provider = provider(
            "refused",
            proton(vec![
                ("401 Unauthorized", "{}"),
                (
                    "422 Unprocessable Entity",
                    r#"{"Code":10013,"Error":"Invalid refresh token"}"#,
                ),
            ]),
        );
        provider.catalog().await.expect_err("refresh refused");
        assert_eq!(provider.session(), SessionState::Expired);
        fixture_cleanup(&provider);
    }

    #[test]
    fn maps_logical_servers() {
        let logical: Logical = serde_json::from_value(json!({
            "Name": "CH#10",
            "ExitCountry": "ch",
            "Tier": 2,
            "Features": 4,
            "Status": 1,
            "Load": 23,
            "Score": 1.25,
            "Servers": [
                { "EntryIP": "192.0.2.10", "X25519PublicKey": "key=", "Status": 1 },
                { "EntryIP": "192.0.2.11", "X25519PublicKey": "other=", "Status": 0 },
                { "EntryIP": "192.0.2.12", "Status": 1 }
            ]
        }))
        .expect("logical");
        let server = Server::from(logical);
        assert_eq!(server.country, "CH");
        assert!(server.online);
        assert_eq!(
            server.endpoints,
            vec![Endpoint {
                ip: "192.0.2.10".to_owned(),
                public_key: "key=".to_owned(),
            }]
        );
    }
}
