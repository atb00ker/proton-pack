//! The stored Proton session: a file in the state volume, readable by the container user only.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::ProtonError;

#[derive(Clone, Deserialize, Serialize)]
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
        let bytes = serde_json::to_vec(self).map_err(ProtonError::Json)?;
        proton_pack_state::write_private(path, &bytes).map_err(ProtonError::File)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
