//! Persistent broker identity and usign-compatible peer signatures.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use proton_pack_contracts::{PeerResponse, SignedPeerResponse};
use proton_pack_core::{BoxError, DomainError, DomainResult};
use proton_pack_state::write_private;
use serde::Serialize;

use crate::config::{AppConfig, Env};

const FILE: &str = "peer-signing.key";
const ALGORITHM: &[u8; 2] = b"Ed";
const HEADER_SIZE: usize = 10;
const KEY_SIZE: usize = 40;

pub struct PeerSigner {
    key: SigningKey,
    fingerprint: [u8; 8],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignedPeer<'a> {
    nonce: &'a str,
    client: &'a str,
    requested_country: Option<&'a str>,
    data: &'a PeerResponse,
}

impl PeerSigner {
    pub(crate) fn load_or_create(state_dir: &Path) -> DomainResult<Self> {
        Self::open_identity(state_dir)
            .map_err(|error| DomainError::internal("api.peer-signing.open.failed", error))
    }

    fn open_identity(state_dir: &Path) -> Result<Self, BoxError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(state_dir.join(".peer-signing.lock"))?;
        lock.lock()?;
        let path = state_dir.join(FILE);
        match Self::read(&path) {
            Ok(signer) => Ok(signer),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let bytes = Self::random_identity()?;
                write_private(&path, &bytes)?;
                File::open(state_dir)?.sync_all()?;
                Ok(Self::from_bytes(&bytes))
            }
            Err(error) => Err(error.into()),
        }
    }

    fn read(path: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file()
            || metadata.permissions().mode() & 0o777 != 0o600
            || metadata.len() != KEY_SIZE as u64
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid peer signing key file or permissions.",
            ));
        }
        let mut bytes = [0; KEY_SIZE];
        File::open(path)?.read_exact(&mut bytes)?;
        Ok(Self::from_bytes(&bytes))
    }

    fn random_identity() -> DomainResult<[u8; KEY_SIZE]> {
        // usign uses an eight-byte random fingerprint as its key identifier.
        let mut bytes = [0; KEY_SIZE];
        getrandom::fill(&mut bytes).map_err(|error| {
            DomainError::internal("api.peer-signing.random.failed", error.to_string())
        })?;
        Ok(bytes)
    }

    fn from_bytes(bytes: &[u8; KEY_SIZE]) -> Self {
        let seed = bytes.first_chunk::<32>().expect("signing seed");
        let fingerprint = *bytes.last_chunk::<8>().expect("usign fingerprint");
        Self {
            key: SigningKey::from_bytes(seed),
            fingerprint,
        }
    }

    #[cfg(test)]
    pub(crate) fn generate() -> DomainResult<Self> {
        Self::random_identity().map(|bytes| Self::from_bytes(&bytes))
    }

    pub(crate) fn public_key(&self) -> String {
        self.usign_value(self.key.verifying_key().as_bytes())
    }

    pub(crate) fn sign(
        &self,
        nonce: &str,
        client: &str,
        requested_country: Option<&str>,
        data: PeerResponse,
    ) -> DomainResult<SignedPeerResponse> {
        let payload = serde_json::to_string(&SignedPeer {
            nonce,
            client,
            requested_country,
            data: &data,
        })
        .map_err(|error| DomainError::internal("api.peer-signing.encode.failed", error))?;
        let signature = self.key.sign(payload.as_bytes());
        Ok(SignedPeerResponse {
            data,
            signed_payload: payload,
            signature: self.usign_value(&signature.to_bytes()),
        })
    }

    fn usign_value(&self, bytes: &[u8]) -> String {
        let mut wire = Vec::with_capacity(HEADER_SIZE + bytes.len());
        wire.extend_from_slice(ALGORITHM);
        wire.extend_from_slice(&self.fingerprint);
        wire.extend_from_slice(bytes);
        STANDARD.encode(wire)
    }
}

/// Prints the broker's existing usign public key in one base64 line.
pub fn print_key() -> Result<(), BoxError> {
    let config = AppConfig::parse(&Env::load())?;
    let signer = PeerSigner::read(&config.state_dir.join(FILE))
        .map_err(|error| DomainError::internal("api.peer-signing.read.failed", error))?;
    writeln!(io::stdout().lock(), "{}", signer.public_key())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn concurrent_startup_keeps_the_same_private_identity() {
        let path = std::env::temp_dir().join(format!("proton-pack-signing-{}", std::process::id()));
        let barrier = Barrier::new(2);
        let (first, second) = std::thread::scope(|scope| {
            let start = || {
                barrier.wait();
                PeerSigner::load_or_create(&path).expect("key").public_key()
            };
            let first = scope.spawn(start);
            let second = start();
            (first.join().expect("parallel startup"), second)
        });
        assert_eq!(first, second);
        let persisted = PeerSigner::load_or_create(&path).expect("persisted key");
        assert_eq!(first, persisted.public_key());
        let key = path.join(FILE);
        let mode = fs::metadata(&key)
            .expect("key metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        // A broken identity needs recovery. Silently rotating it strands pinned routers.
        fs::write(&key, b"corrupt").expect("corrupt key");
        assert!(PeerSigner::load_or_create(&path).is_err());
        assert_eq!(fs::read(&key).expect("preserved file"), b"corrupt");
        fs::remove_dir_all(path).expect("cleanup");
    }

    #[test]
    #[ignore = "requires an OpenWrt usign binary in PATH"]
    fn signatures_verify_with_usign() {
        let signer = PeerSigner::generate().expect("signer");
        let signed = signer
            .sign(
                "0123456789abcdef0123456789abcdef",
                "router",
                Some("CH"),
                PeerResponse {
                    server_name: "CH#1".to_owned(),
                    country: "CH".to_owned(),
                    endpoint: "192.0.2.1:51820".to_owned(),
                    server_public_key: crate::helpers::testing::KEY.to_owned(),
                    address: "10.2.0.2/32".to_owned(),
                    dns: "10.2.0.1".to_owned(),
                },
            )
            .expect("signed peer");
        let dir = std::env::temp_dir().join(format!("proton-pack-usign-{}", std::process::id()));
        fs::create_dir(&dir).expect("test directory");
        fs::write(
            dir.join("broker.pub"),
            format!("untrusted comment: broker key\n{}\n", signer.public_key()),
        )
        .expect("public key file");
        fs::write(
            dir.join("peer.sig"),
            format!("untrusted comment: signed peer\n{}\n", signed.signature),
        )
        .expect("signature file");
        fs::write(dir.join("peer.json"), signed.signed_payload).expect("message file");
        let verified = std::process::Command::new("usign")
            .current_dir(&dir)
            .args([
                "-V",
                "-p",
                "broker.pub",
                "-x",
                "peer.sig",
                "-m",
                "peer.json",
            ])
            .status()
            .expect("usign verification");
        fs::remove_dir_all(dir).expect("cleanup");
        assert!(verified.success());
    }
}
