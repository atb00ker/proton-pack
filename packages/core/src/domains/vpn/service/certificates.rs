//! Register and renew Proton certificates under the active login.

use std::sync::PoisonError;

use crate::domains::vpn::entities::{Client, SessionState, expired_certificate};
use crate::shared::errors::{DomainError, DomainResult};

use crate::domains::vpn::service::VpnService;

/// Certificates are renewed when they expire within this many seconds (30 days).
pub const CERTIFICATE_RENEWAL_SECONDS: i64 = 30 * 24 * 60 * 60;

impl VpnService {
    /// Registers a certificate for a key that is not a registered client (the container's own
    /// tunnel) and returns its expiry and the session that issued it.
    pub(crate) async fn certify(
        &self,
        public_key: &str,
        device_name: &str,
    ) -> DomainResult<(i64, Option<String>)> {
        self.require_session()?;
        let session = self.certificate_session()?;
        let result = self.provider.certify(public_key, device_name).await;
        self.verify_session(&session)?;
        Ok((result?, session))
    }

    pub(crate) fn certificate_session(&self) -> DomainResult<Option<String>> {
        self.provider.certificate_session()
    }

    pub(crate) fn verify_session(&self, session: &Option<String>) -> DomainResult<()> {
        if self.certificate_session()? == *session {
            return Ok(());
        }
        Err(DomainError::business_rule(
            "The Proton login changed while the request was in progress. Try again.",
            "PROTON_SESSION_CHANGED",
        ))
    }

    /// Renews every certificate that expires within [`CERTIFICATE_RENEWAL_SECONDS`]. Returns
    /// how many were renewed, reporting client-specific failures and continuing past them.
    pub async fn renew(
        &self,
        now: i64,
        mut report_failure: impl FnMut(&str, &DomainError),
    ) -> DomainResult<usize> {
        self.require_session()?;
        let session = self.certificate_session()?;
        let due: Vec<Client> = self
            .clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|client| needs_certificate(client, &session, now))
            .cloned()
            .collect();
        let mut renewed = 0;
        for client in &due {
            match self.ensure_certificate(client, now).await {
                Ok(changed) => renewed += usize::from(changed),
                Err(error) if provider_unavailable(&error) => return Err(error),
                Err(error) => report_failure(&client.name, &error),
            }
        }
        Ok(renewed)
    }

    pub(super) async fn ensure_certificate(
        &self,
        requested: &Client,
        now: i64,
    ) -> DomainResult<bool> {
        self.require_session()?;
        let client = self.registered_client(requested)?;
        if !needs_certificate(&client, &self.certificate_session()?, now) {
            return Ok(false);
        }
        let outcome = self
            .certify(&client.public_key, &client.name)
            .await
            .and_then(|(expires_at, session)| {
                if expires_at <= now {
                    return Err(expired_certificate());
                }
                Ok((expires_at, session))
            });
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let index = clients
            .iter()
            .position(|stored| stored.token_hash == client.token_hash)
            .ok_or_else(|| DomainError::not_found("Client", &client.name))?;
        let (expires_at, session) = match outcome {
            Ok(certificate) => certificate,
            Err(error) => {
                if !provider_unavailable(&error) {
                    clients[index].certificate_error = Some(error.code().to_owned());
                }
                return Err(error);
            }
        };
        self.verify_session(&session)?;
        let mut updated = clients.clone();
        updated[index].certificate_expires_at = Some(expires_at);
        updated[index].certificate_session = session;
        updated[index].certificate_error = None;
        self.store.save(&updated)?;
        *clients = updated;
        Ok(true)
    }

    pub(super) fn require_session(&self) -> DomainResult<()> {
        match self.provider.session() {
            SessionState::Active => Ok(()),
            SessionState::LoggedOut => Err(DomainError::business_rule(
                "The container is not logged in to Proton. Run the login command.",
                "NOT_LOGGED_IN",
            )),
            SessionState::Expired => Err(DomainError::business_rule(
                "The Proton session expired. Run the login command again.",
                "SESSION_EXPIRED",
            )),
        }
    }
}

fn provider_unavailable(error: &DomainError) -> bool {
    matches!(
        error.code(),
        "PROTON_UNREACHABLE" | "SESSION_EXPIRED" | "NOT_LOGGED_IN" | "PROTON_SESSION_CHANGED"
    )
}

fn needs_certificate(client: &Client, session: &Option<String>, now: i64) -> bool {
    client.certificate_session != *session || certificate_due(client.certificate_expires_at, now)
}

/// True when a key has no certificate yet or its certificate expires within
/// [`CERTIFICATE_RENEWAL_SECONDS`].
pub fn certificate_due(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_none_or(|expires_at| expires_at - now < CERTIFICATE_RENEWAL_SECONDS)
}

pub(crate) fn certificate_valid(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_some_and(|expires_at| expires_at > now)
}
