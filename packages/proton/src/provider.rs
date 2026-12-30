//! [`VpnProvider`] on Proton's API: the server list and persistent certificates, with the
//! session refreshed (and optionally signed in again) when Proton stops accepting it.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use proton_pack_core::{
    Catalog, DomainError, DomainResult, Endpoint, Server, SessionState, VpnProvider, hash_token,
};
use reqwest::Method;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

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

pub struct ProtonProvider {
    api: ProtonApi,
    path: PathBuf,
    session: tokio::sync::Mutex<SessionCache>,
    state: Mutex<SessionState>,
    relogin: Option<Relogin>,
}

struct SessionCache {
    stored: Option<Session>,
    active: Option<Session>,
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
            api,
            path,
            session: tokio::sync::Mutex::new(SessionCache {
                stored: session.clone(),
                active: session,
            }),
            state: Mutex::new(state),
            relogin,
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
        let mut guard = self.session.lock().await;
        self.reload(&mut guard)?;
        let Some(session) = guard.active.clone() else {
            return Err(ProtonError::Unauthorized);
        };
        match self.send(&session, method.clone(), path, body).await {
            Err(ProtonError::Unauthorized) => {}
            other => return other,
        }

        let renewed = match self.renew(&session).await {
            Ok(renewed) => renewed,
            Err(error) => {
                self.reload(&mut guard)?;
                return match guard.active.as_ref().filter(|current| *current != &session) {
                    Some(current) => self.send(current, method, path, body).await,
                    None => Err(error),
                };
            }
        };
        // Proton accepts a refresh token once, so keep the new one even when saving fails.
        guard.active = Some(renewed.clone());
        self.set_state(SessionState::Active);
        if renewed.save_if(&self.path, guard.stored.as_ref())? {
            guard.stored = Some(renewed.clone());
            tracing::info!("proton.session.renewed");
            return self.send(&renewed, method, path, body).await;
        }

        self.reload(&mut guard)?;
        if guard
            .active
            .as_ref()
            .is_none_or(|current| current.uid != renewed.uid)
            && let Err(error) = revoke(&self.api, &renewed).await
        {
            tracing::warn!(reason = %error, "proton.session.revoke.failed");
        }
        let current = guard.active.as_ref().ok_or(ProtonError::Unauthorized)?;
        self.send(current, method, path, body).await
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
    logical_servers: Vec<Logical>,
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
