//! The state volume: files only the container user can read, written atomically.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use proton_pack_core::{Client, ClientStore, DomainError, DomainResult, TunnelKey, TunnelKeyStore};
use serde::{Deserialize, Serialize};

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// Opens a lock file in private state. The caller chooses whether to wait for the lock.
pub fn open_lock_file(path: &Path) -> std::io::Result<File> {
    create_private_directory(parent_directory(path))?;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

/// Writes `bytes` to `path` with mode `0600` (parent directory `0700`) through a temporary file
/// and a rename, so readers never see a partial file.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = parent_directory(path);
    create_private_directory(parent)?;
    let directory = File::open(parent)?;
    let temporary = path.with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    // Rename already published the new data. Report a durability failure without telling
    // callers to keep obsolete in-memory authorization or credential state.
    if let Err(error) = directory.sync_all() {
        tracing::error!(reason = %error, "state.directory.sync.failed");
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredClient {
    name: String,
    public_key: String,
    token_hash: String,
    certificate_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_session: Option<String>,
}

/// Registered clients as JSON in one file.
pub struct FileClientStore {
    path: PathBuf,
}

impl FileClientStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl ClientStore for FileClientStore {
    fn load(&self) -> DomainResult<Vec<Client>> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(DomainError::internal("state.clients.read.failed", error)),
        };
        let stored: Vec<StoredClient> = serde_json::from_slice(&bytes)
            .map_err(|error| DomainError::internal("state.clients.parse.failed", error))?;
        Ok(stored
            .into_iter()
            .map(|client| Client {
                name: client.name,
                public_key: client.public_key,
                token_hash: client.token_hash,
                certificate_expires_at: client.certificate_expires_at,
                certificate_session: client.certificate_session,
                certificate_error: None,
            })
            .collect())
    }

    fn save(&self, clients: &[Client]) -> DomainResult<()> {
        let stored: Vec<StoredClient> = clients
            .iter()
            .map(|client| StoredClient {
                name: client.name.clone(),
                public_key: client.public_key.clone(),
                token_hash: client.token_hash.clone(),
                certificate_expires_at: client.certificate_expires_at,
                certificate_session: client.certificate_session.clone(),
            })
            .collect();
        let bytes = serde_json::to_vec_pretty(&stored)
            .map_err(|error| DomainError::internal("state.clients.encode.failed", error))?;
        write_private(&self.path, &bytes)
            .map_err(|error| DomainError::internal("state.clients.write.failed", error))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredKey {
    private_key: String,
    public_key: String,
    certificate_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_session: Option<String>,
}

/// The tunnel's key pair as JSON in one file.
pub struct FileTunnelKeyStore {
    path: PathBuf,
}

impl FileTunnelKeyStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl TunnelKeyStore for FileTunnelKeyStore {
    fn load(&self) -> DomainResult<Option<TunnelKey>> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(DomainError::internal("state.tunnel.read.failed", error)),
        };
        let stored: StoredKey = serde_json::from_slice(&bytes)
            .map_err(|error| DomainError::internal("state.tunnel.parse.failed", error))?;
        Ok(Some(TunnelKey {
            private_key: stored.private_key,
            public_key: stored.public_key,
            certificate_expires_at: stored.certificate_expires_at,
            certificate_session: stored.certificate_session,
        }))
    }

    fn save(&self, key: &TunnelKey) -> DomainResult<()> {
        let stored = StoredKey {
            private_key: key.private_key.clone(),
            public_key: key.public_key.clone(),
            certificate_expires_at: key.certificate_expires_at,
            certificate_session: key.certificate_session.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&stored)
            .map_err(|error| DomainError::internal("state.tunnel.encode.failed", error))?;
        write_private(&self.path, &bytes)
            .map_err(|error| DomainError::internal("state.tunnel.write.failed", error))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn stores_clients_privately() {
        let dir = std::env::temp_dir().join(format!("proton-pack-state-{}", std::process::id()));
        let store = FileClientStore::new(dir.join("clients.json"));
        assert!(store.load().expect("empty").is_empty());
        let token = "fixture-client-token";
        let mut client = Client::new(
            "router",
            "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=",
            token,
        )
        .expect("registration");
        client.certificate_expires_at = Some(42);
        client.certificate_session = Some("session".to_owned());
        store.save(std::slice::from_ref(&client)).expect("saved");
        let saved = fs::read_to_string(dir.join("clients.json")).expect("serialized file");
        assert!(!saved.contains(token));
        assert!(saved.contains(&proton_pack_core::hash_token(token)));
        assert_eq!(store.load().expect("loaded"), vec![client]);
        let mode = fs::metadata(dir.join("clients.json"))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn stores_the_tunnel_key_privately() {
        let dir = std::env::temp_dir().join(format!("proton-pack-tunnel-{}", std::process::id()));
        let store = FileTunnelKeyStore::new(dir.join("tunnel.json"));
        assert_eq!(store.load().expect("empty"), None);
        let key = TunnelKey {
            private_key: "private".to_owned(),
            public_key: "public".to_owned(),
            certificate_expires_at: Some(42),
            certificate_session: Some("session".into()),
        };
        store.save(&key).expect("saved");
        assert_eq!(store.load().expect("loaded"), Some(key));
        let mode = fs::metadata(dir.join("tunnel.json"))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::remove_dir_all(dir).expect("cleanup");
    }
}
