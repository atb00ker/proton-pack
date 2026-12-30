//! The stored Proton session: a file in the state volume, readable by the container user only.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ProtonError;

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("uid", &self.uid)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The stored session, or `None` when there is no file yet.
    pub fn load(path: &Path) -> Result<Option<Self>, ProtonError> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(ProtonError::Json),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(ProtonError::File(error)),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), ProtonError> {
        self.replace(path).map(|_| ())
    }

    /// Publishes an interactive sign-in and returns the session it replaced.
    pub fn replace(&self, path: &Path) -> Result<Option<Self>, ProtonError> {
        let _lock = lock(path)?;
        let previous = match Self::load(path) {
            Err(ProtonError::Json(_)) => {
                tracing::warn!("proton.session.file.replaced-invalid");
                None
            }
            other => other?,
        };
        self.write(path)?;
        Ok(previous)
    }

    /// Saves refreshed credentials only if no other process changed the stored session.
    pub(crate) fn save_if(
        &self,
        path: &Path,
        expected: Option<&Self>,
    ) -> Result<bool, ProtonError> {
        let _lock = lock(path)?;
        if Self::load(path)?.as_ref() != expected {
            return Ok(false);
        }
        self.write(path)?;
        Ok(true)
    }

    /// A concurrent sign-in wins over a logout for the previous session.
    pub fn remove(&self, path: &Path) -> Result<bool, ProtonError> {
        let _lock = lock(path)?;
        let Some(current) = Self::load(path)? else {
            return Ok(true);
        };
        if current.uid != self.uid {
            return Ok(false);
        }
        std::fs::remove_file(path).map_err(ProtonError::File)?;
        Ok(true)
    }

    pub(crate) fn remove_if_unchanged(&self, path: &Path) -> Result<bool, ProtonError> {
        let _lock = lock(path)?;
        match Self::load(path)? {
            None => Ok(true),
            Some(current) if &current != self => Ok(false),
            Some(_) => {
                std::fs::remove_file(path).map_err(ProtonError::File)?;
                Ok(true)
            }
        }
    }

    fn write(&self, path: &Path) -> Result<(), ProtonError> {
        let bytes = serde_json::to_vec(self).map_err(ProtonError::Json)?;
        proton_pack_state::write_private(path, &bytes).map_err(ProtonError::File)
    }
}

fn lock(path: &Path) -> Result<File, ProtonError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(ProtonError::File)?;
    }
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path.with_extension("lock"))
        .map_err(ProtonError::File)?;
    file.lock().map_err(ProtonError::File)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_sign_in_can_replace_damaged_state() {
        let path =
            std::env::temp_dir().join(format!("proton-pack-session-repair-{}", std::process::id()));
        std::fs::write(&path, "invalid JSON").expect("damaged state");
        let session = Session {
            uid: "fixture".to_owned(),
            access_token: "test-access".to_owned(),
            refresh_token: "test-refresh".to_owned(),
        };
        assert_eq!(session.replace(&path).expect("verified sign-in"), None);
        assert_eq!(Session::load(&path).expect("repaired state"), Some(session));
        std::fs::remove_file(&path).expect("clean state");
        std::fs::remove_file(path.with_extension("lock")).expect("clean lock");
    }

    #[test]
    fn round_trips_and_hides_tokens_from_debug() {
        let dir = std::env::temp_dir().join(format!("proton-pack-session-{}", std::process::id()));
        let path = dir.join("session.json");
        assert!(Session::load(&path).expect("missing is fine").is_none());
        let session = Session {
            uid: "uid".to_owned(),
            access_token: "access".to_owned(),
            refresh_token: "refresh".to_owned(),
        };
        session.save(&path).expect("saved");
        let loaded = Session::load(&path).expect("read").expect("present");
        assert_eq!(loaded.refresh_token, "refresh");
        assert!(!format!("{loaded:?}").contains("access"));
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}
