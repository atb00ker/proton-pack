//! Local health check with its own listener and capacity, independent of the public API.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::config::Env;
use crate::helpers::tunnel::{TunnelController, tunnel_ready};

const TIMEOUT: Duration = Duration::from_secs(3);
const SOCKET: &str = "health.sock";

pub async fn run() -> ExitCode {
    let env = Env::load();
    let state_dir = env.get("STATE_DIR").unwrap_or("/var/lib/proton-pack");
    let tunnel = match std::env::var("PROTONPACK_TUNNEL").as_deref().map(str::trim) {
        Ok("true") => "on",
        Ok("false") | Err(&std::env::VarError::NotPresent) => "off",
        _ => {
            _ = writeln!(
                std::io::stderr().lock(),
                "api.config.env.invalid PROTONPACK_TUNNEL"
            );
            return ExitCode::FAILURE;
        }
    };
    _ = writeln!(std::io::stdout().lock(), "Tunnel configured: {tunnel}");
    match tokio::time::timeout(TIMEOUT, ready(Path::new(state_dir))).await {
        Ok(Ok(true)) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

pub struct HealthListener {
    listener: UnixListener,
    path: PathBuf,
    _lock: File,
}

impl HealthListener {
    pub fn bind(state_dir: &Path) -> io::Result<Self> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(state_dir.join(".health.lock"))?;
        lock.try_lock().map_err(io::Error::other)?;

        let path = state_dir.join(SOCKET);
        let listener = bind_private_socket(&path)?;
        Ok(Self {
            listener,
            path,
            _lock: lock,
        })
    }

    pub async fn serve(self, tunnel: Option<Arc<TunnelController>>) -> io::Result<()> {
        loop {
            let (mut stream, _) = self.listener.accept().await?;
            let ready = u8::from(tunnel_ready(tunnel.as_deref()));
            // Write immediately. Even a client that sends nothing cannot hold this listener open.
            _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&[ready])).await;
        }
    }
}

impl Drop for HealthListener {
    fn drop(&mut self) {
        _ = std::fs::remove_file(&self.path);
    }
}

pub(crate) fn bind_private_socket(path: &Path) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "local endpoint path is not a socket",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(path)?;
    if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(listener)
}

pub(crate) async fn ready(state_dir: &Path) -> io::Result<bool> {
    let mut stream = UnixStream::connect(state_dir.join(SOCKET)).await?;
    Ok(stream.read_u8().await? == 1)
}
