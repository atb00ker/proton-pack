//! Failures talking to Proton.

use proton_pack_core::DomainError;

#[derive(Debug, thiserror::Error)]
pub enum ProtonError {
    /// The SRP exchange could not be computed or verified.
    #[error("proton.srp.failed {0}")]
    Srp(&'static str),
    /// Proton answered with an API error code.
    #[error("proton.api.rejected {status} {code}")]
    Api {
        status: u16,
        code: i64,
        message: String,
    },
    /// The access token is no longer valid.
    #[error("proton.api.unauthorized")]
    Unauthorized,
    #[error("proton.api.rate-limited")]
    RateLimited { retry_after_seconds: Option<u64> },
    #[error("proton.http.failed")]
    Http(#[source] reqwest::Error),
    #[error("proton.control.request.failed")]
    Marked(#[source] std::io::Error),
    #[error("proton.control.endpoint.invalid")]
    ControlEndpoint,
    #[error("proton.session.refresh.task.failed")]
    RefreshTask(#[source] tokio::task::JoinError),
    #[error("proton.session.stopping")]
    Stopping,
    #[error("proton.api.response.invalid")]
    Response(#[source] serde_json::Error),
    #[error("proton.api.response.too-large")]
    ResponseTooLarge,
    #[error("proton.session.file.failed")]
    File(#[source] std::io::Error),
    #[error("proton.session.file.invalid")]
    Json(#[source] serde_json::Error),
    #[error("proton.totp.invalid-secret")]
    TotpSecret,
}

/// Human verification (CAPTCHA) required.
pub const HUMAN_VERIFICATION: i64 = 9001;
/// The certificate endpoint needs a session that passed the second factor.
pub const SECOND_FACTOR_REQUIRED: i64 = 9100;
pub const WRONG_PASSWORD: i64 = 8002;

impl ProtonError {
    /// True when the same request may work later: no answer, an unreadable one, a server error
    /// or a rate limit.
    pub fn is_temporary(&self) -> bool {
        match self {
            Self::Http(_)
            | Self::Marked(_)
            | Self::Response(_)
            | Self::ResponseTooLarge
            | Self::RateLimited { .. }
            | Self::Stopping
            | Self::RefreshTask(_) => true,
            Self::Api { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }

    /// A sentence an operator can act on, without secrets.
    pub fn explain(&self) -> String {
        match self {
            Self::Api {
                code: HUMAN_VERIFICATION,
                ..
            } => "Proton asks for human verification (CAPTCHA). Log in from a network Proton \
                  trusts, such as a home connection, and try again later."
                .to_owned(),
            Self::Api {
                code: WRONG_PASSWORD,
                ..
            } => "Proton rejected the username or password.".to_owned(),
            Self::Api {
                code: SECOND_FACTOR_REQUIRED,
                ..
            } => "Proton needs a session that passed two-factor authentication. Log in again \
                  with a TOTP code."
                .to_owned(),
            Self::Api { message, code, .. } => {
                format!("Proton refused the request ({code}): {message}")
            }
            Self::Srp(reason) => format!("The Proton sign-in exchange failed: {reason}."),
            Self::Unauthorized => "Proton no longer accepts the stored session.".to_owned(),
            Self::Http(_) | Self::Marked(_) => "Proton could not be reached.".to_owned(),
            Self::Stopping => "The broker is shutting down.".to_owned(),
            Self::RefreshTask(_) => "The broker could not refresh the Proton session.".to_owned(),
            Self::ResponseTooLarge => {
                "Proton sent a response larger than the broker accepts.".to_owned()
            }
            Self::Response(_) => "Proton sent an unreadable response.".to_owned(),
            Self::ControlEndpoint => {
                "Tunnel mode needs a Proton HTTPS endpoint on port 443.".to_owned()
            }
            Self::RateLimited { .. } => "Proton asked the broker to retry later.".to_owned(),
            Self::File(_) | Self::Json(_) => {
                "The stored session could not be read or written.".to_owned()
            }
            Self::TotpSecret => "The TOTP secret is not valid base32.".to_owned(),
        }
    }
}

impl From<ProtonError> for DomainError {
    fn from(error: ProtonError) -> Self {
        match &error {
            ProtonError::Api { status, .. } if *status >= 500 => DomainError::business_rule(
                "Proton is temporarily unavailable.",
                "PROTON_UNREACHABLE",
            ),
            ProtonError::RateLimited {
                retry_after_seconds,
            } => {
                let error = DomainError::business_rule(error.explain(), "PROTON_UNREACHABLE");
                match retry_after_seconds {
                    Some(seconds) => error.with_context("retryAfterSeconds", *seconds),
                    None => error,
                }
            }
            ProtonError::Api { .. } | ProtonError::Srp(_) => {
                DomainError::business_rule(error.explain(), "PROTON_REFUSED")
            }
            ProtonError::Unauthorized => {
                DomainError::business_rule(error.explain(), "SESSION_EXPIRED")
            }
            ProtonError::Http(_)
            | ProtonError::Marked(_)
            | ProtonError::Response(_)
            | ProtonError::ResponseTooLarge
            | ProtonError::Stopping
            | ProtonError::RefreshTask(_) => {
                DomainError::business_rule(error.explain(), "PROTON_UNREACHABLE")
            }
            ProtonError::File(_)
            | ProtonError::Json(_)
            | ProtonError::TotpSecret
            | ProtonError::ControlEndpoint => {
                let key = error.to_string();
                DomainError::internal(key, error)
            }
        }
    }
}
