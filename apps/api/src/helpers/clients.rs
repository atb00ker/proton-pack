//! Local registration over the running broker's Unix socket.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::Router;
use proton_pack_contracts::{
    DetailsResponse, ErrorResponse, RegisterClientRequest, RegisteredClient,
};
use proton_pack_core::BoxError;
use tokio::net::UnixListener;

use crate::config::{AppConfig, Env};
use crate::helpers::bootstrap::read_secret;
use crate::helpers::probe::bind_private_socket;

const SOCKET: &str = "clients.sock";

pub struct ClientListener {
    listener: UnixListener,
    cleanup: SocketPath,
}

impl ClientListener {
    /// Called only after taking the state volume's server lock via the health listener.
    pub fn bind(state_dir: &Path) -> io::Result<Self> {
        let path = state_dir.join(SOCKET);
        let listener = bind_private_socket(&path)?;
        Ok(Self {
            listener,
            cleanup: SocketPath(path),
        })
    }

    pub async fn serve(self, app: Router) -> io::Result<()> {
        let Self { listener, cleanup } = self;
        let _cleanup = cleanup;
        axum::serve(listener, app).await
    }
}

struct SocketPath(PathBuf);

impl Drop for SocketPath {
    fn drop(&mut self) {
        _ = fs::remove_file(&self.0);
    }
}

/// Prints the newly registered client's token once.
pub async fn add(name: &str, public_key: &str) -> Result<(), BoxError> {
    let config = AppConfig::parse(&Env::load())?;
    let path = config
        .admin_token_file
        .ok_or("api.config.env.invalid PROTONPACK_ADMIN_TOKEN_FILE")?;
    let token = read_secret(&path, "api.admin-token.unreadable")?;
    let request = RegisterClientRequest {
        name: name.to_owned(),
        public_key: public_key.to_owned(),
    };
    let registered = register(&config.state_dir, &token, &request).await?;
    writeln!(io::stdout().lock(), "{}", registered.token)?;
    Ok(())
}

async fn register(
    state_dir: &Path,
    token: &str,
    request: &RegisterClientRequest,
) -> Result<RegisteredClient, BoxError> {
    let client = reqwest::Client::builder()
        .unix_socket(state_dir.join(SOCKET))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;
    let response = client
        .post("http://localhost/v1/clients")
        .bearer_auth(token)
        .json(request)
        .send()
        .await
        .map_err(|_| "Could not reach the Proton Pack broker. Is the server running?")?;
    if !response.status().is_success() {
        let failure = response.json::<ErrorResponse>().await;
        return Err(failure
            .map_or_else(
                |_| "The Proton Pack broker rejected registration.".to_owned(),
                |body| body.error,
            )
            .into());
    }
    let response: DetailsResponse<RegisteredClient> = response
        .json()
        .await
        .map_err(|_| "The Proton Pack broker returned an unreadable registration response.")?;
    Ok(response.data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    use axum::http::StatusCode;

    use crate::helpers::testing::{ADMIN_TOKEN, KEY, app, call};

    #[tokio::test]
    async fn registers_through_the_running_broker_with_its_admin_token() {
        let dir = std::env::temp_dir().join(format!("proton-pack-clients-{}", std::process::id()));
        fs::create_dir(&dir).expect("test directory");
        let listener = ClientListener::bind(&dir).expect("bind");
        let mode = fs::metadata(dir.join(SOCKET))
            .expect("socket metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let broker = app();
        let server = tokio::spawn(listener.serve(broker.clone()));
        let request = RegisterClientRequest {
            name: "router".to_owned(),
            public_key: KEY.to_owned(),
        };
        assert!(register(&dir, "wrong", &request).await.is_err());
        let registered = register(&dir, ADMIN_TOKEN, &request)
            .await
            .expect("registered");
        let duplicate = register(&dir, ADMIN_TOKEN, &request)
            .await
            .expect_err("duplicate");
        assert_eq!(
            duplicate.to_string(),
            "A client with this name or public key is already registered."
        );
        let status = call(broker, "GET", "/v1/status", Some(&registered.token), None).await;
        assert_eq!(status.status, StatusCode::OK);
        server.abort();
        let _ = server.await;
        assert!(!dir.join(SOCKET).exists());
        let stopped = register(&dir, ADMIN_TOKEN, &request)
            .await
            .expect_err("stopped broker");
        assert_eq!(
            stopped.to_string(),
            "Could not reach the Proton Pack broker. Is the server running?"
        );
        fs::remove_dir(dir).expect("cleanup");
    }
}
