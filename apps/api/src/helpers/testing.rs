//! Helpers for colocated route tests.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use proton_pack_core::{
    Catalog, Client, ClientStore, DomainResult, Endpoint, Environment, LogLevel, Peer, Server,
    SessionState, Traffic, TunnelDriver, TunnelKey, TunnelKeyStore, TunnelService, VpnProvider,
    VpnService,
};
use serde_json::Value;
use tower::ServiceExt;

use crate::config::AppConfig;
use crate::helpers::signing::PeerSigner;
use crate::helpers::tunnel::TunnelController;
use crate::{AppDependencies, create_app};

pub const ADMIN_TOKEN: &str = "admin-token";
pub const KEY: &str = "q0Bm0tYQ1z0eAyVnZ3c8v3Yq0Bm0tYQ1z0eAyVnZ3c8=";

/// Local config for route tests.
pub fn config() -> AppConfig {
    AppConfig {
        environment: Environment::Local,
        host: "127.0.0.1".to_owned(),
        port: 3000,
        log_level: LogLevel::Error,
        server: true,
        tunnel: None,
        state_dir: PathBuf::from("/nonexistent"),
        admin_token_file: None,
        proton_api_url: "http://127.0.0.1:1".to_owned(),
        proton_app_version: "test".to_owned(),
        proton_user_agent: "test".to_owned(),
        refresh_interval: Duration::from_secs(60),
        relogin: None,
    }
}

/// One Swiss and one German server; certificates last a year.
pub struct FakeProvider(pub SessionState);

#[async_trait]
impl VpnProvider for FakeProvider {
    fn session(&self) -> SessionState {
        self.0
    }

    fn validate_public_key(&self, _public_key: &str) -> DomainResult<()> {
        Ok(())
    }

    async fn catalog(&self) -> DomainResult<Catalog> {
        let server = |name: &str, country: &str, score: f64| Server {
            name: name.to_owned(),
            country: country.to_owned(),
            tier: 2,
            features: 0,
            online: true,
            load: 10,
            score,
            endpoints: vec![Endpoint {
                ip: "192.0.2.1".to_owned(),
                public_key: KEY.to_owned(),
            }],
        };
        Ok(Catalog {
            max_tier: 2,
            servers: vec![server("CH#1", "CH", 1.0), server("DE#1", "DE", 2.0)],
        })
    }

    async fn certify(&self, _public_key: &str, _device_name: &str) -> DomainResult<i64> {
        Ok(4_102_444_800)
    }
}

#[derive(Default)]
pub struct MemoryStore(Mutex<Vec<Client>>);

impl ClientStore for MemoryStore {
    fn load(&self) -> DomainResult<Vec<Client>> {
        Ok(self.0.lock().expect("lock").clone())
    }

    fn save(&self, clients: &[Client]) -> DomainResult<()> {
        *self.0.lock().expect("lock") = clients.to_vec();
        Ok(())
    }
}

pub fn app_with(session: SessionState) -> Router {
    signed_app(session).0
}

pub fn signed_app(session: SessionState) -> (Router, Arc<PeerSigner>) {
    let signer = Arc::new(PeerSigner::generate().expect("signer"));
    let app = create_app(AppDependencies {
        config: config(),
        vpn: vpn(session),
        peer_signer: Some(signer.clone()),
        tunnel: None,
        admin_token: ADMIN_TOKEN.to_owned(),
    });
    (app, signer)
}

fn vpn(session: SessionState) -> Arc<VpnService> {
    Arc::new(
        VpnService::new(
            Arc::new(FakeProvider(session)),
            Arc::new(MemoryStore::default()),
        )
        .expect("service"),
    )
}

/// A WireGuard interface that records the servers it was pointed at.
#[derive(Default)]
pub struct FakeDriver {
    pub servers: Mutex<Vec<String>>,
    pub traffic: Mutex<Traffic>,
}

impl TunnelDriver for FakeDriver {
    fn generate_key(&self) -> DomainResult<(String, String)> {
        Ok(("private".to_owned(), KEY.to_owned()))
    }

    fn connect(&self, _private_key: &str, peer: &Peer) -> DomainResult<()> {
        self.servers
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

/// An app with the tunnel on (best server anywhere) and the router API on or off.
pub fn tunnel_app(server: bool) -> (Router, Arc<FakeDriver>) {
    let (app, driver, _) = tunnel_app_with(server, Arc::new(FakeProvider(SessionState::Active)));
    (app, driver)
}

pub fn tunnel_app_with(
    server: bool,
    provider: Arc<dyn VpnProvider>,
) -> (Router, Arc<FakeDriver>, Arc<TunnelController>) {
    let vpn =
        Arc::new(VpnService::new(provider, Arc::new(MemoryStore::default())).expect("service"));
    let driver = Arc::new(FakeDriver::default());
    let tunnel = TunnelService::new(
        vpn.clone(),
        driver.clone(),
        Arc::new(MemoryKeys::default()),
        None,
    )
    .expect("tunnel");
    let tunnel = Arc::new(TunnelController::new(tunnel));
    let app = create_app(AppDependencies {
        config: AppConfig { server, ..config() },
        vpn,
        peer_signer: server.then(|| Arc::new(PeerSigner::generate().expect("signer"))),
        tunnel: Some(tunnel.clone()),
        admin_token: ADMIN_TOKEN.to_owned(),
    });
    (app, driver, tunnel)
}

pub fn app() -> Router {
    app_with(SessionState::Active)
}

pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

pub async fn send(app: Router, request: Request<Body>) -> TestResponse {
    let response = app.oneshot(request).await.expect("infallible router");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    TestResponse {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

pub async fn get(app: Router, uri: &str) -> TestResponse {
    let request = Request::builder()
        .uri(uri)
        .body(Body::empty())
        .expect("request");
    send(app, request).await
}

/// Sends `method uri` with an optional bearer token and JSON body.
pub async fn call(
    app: Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> TestResponse {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = match body {
        Some(body) => request
            .header("content-type", "application/json")
            .body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    };
    send(app, request.expect("request")).await
}
