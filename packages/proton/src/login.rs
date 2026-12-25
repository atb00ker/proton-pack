//! Password sign-in: `/auth/info`, `/auth` with SRP proofs, then `/auth/2fa` when the account
//! has TOTP enabled.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;

use crate::api::{Credentials, ProtonApi};
use crate::error::ProtonError;
use crate::session::Session;
use crate::srp::{Challenge, prove};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Info {
    version: u8,
    modulus: String,
    server_ephemeral: String,
    salt: String,
    #[serde(rename = "SRPSession")]
    srp_session: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Authenticated {
    #[serde(rename = "UID")]
    uid: String,
    access_token: String,
    refresh_token: String,
    server_proof: String,
    #[serde(default)]
    password_mode: u8,
    #[serde(rename = "2FA", default)]
    two_factor: TwoFactor,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TwoFactor {
    #[serde(rename = "TOTP", default)]
    totp: u8,
}

/// A signed-in session, and whether it still needs a TOTP code.
pub struct Pending {
    pub session: Session,
    pub needs_code: bool,
}

pub async fn sign_in(
    api: &ProtonApi,
    username: &str,
    password: &str,
) -> Result<Pending, ProtonError> {
    let info: Info = api
        .send(
            Method::POST,
            "/auth/info",
            None,
            Some(&json!({ "Username": username, "Intent": "Proton" })),
        )
        .await?;
    let proofs = prove(
        &Challenge {
            version: info.version,
            salt: &info.salt,
            signed_modulus: &info.modulus,
            server_ephemeral: &info.server_ephemeral,
        },
        password.as_bytes(),
    )?;
    let authenticated: Authenticated = api
        .send(
            Method::POST,
            "/auth",
            None,
            Some(&json!({
                "Username": username,
                "ClientEphemeral": STANDARD.encode(&proofs.client_ephemeral),
                "ClientProof": STANDARD.encode(&proofs.client_proof),
                "SRPSession": info.srp_session,
            })),
        )
        .await?;
    let server_proof = STANDARD
        .decode(&authenticated.server_proof)
        .map_err(|_| ProtonError::Srp("server proof is not base64"))?;
    if server_proof != proofs.expected_server_proof {
        return Err(ProtonError::Srp("server proof does not match"));
    }
    if authenticated.password_mode == 2 {
        return Err(ProtonError::Srp("two-password mode is not supported"));
    }
    Ok(Pending {
        session: Session {
            uid: authenticated.uid,
            access_token: authenticated.access_token,
            refresh_token: authenticated.refresh_token,
        },
        needs_code: authenticated.two_factor.totp == 1,
    })
}

pub async fn submit_code(
    api: &ProtonApi,
    session: &Session,
    code: &str,
) -> Result<(), ProtonError> {
    let _: serde_json::Value = api
        .send(
            Method::POST,
            "/auth/2fa",
            Some(Credentials {
                uid: &session.uid,
                access_token: Some(&session.access_token),
            }),
            Some(&json!({ "TwoFactorCode": code })),
        )
        .await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Refreshed {
    access_token: String,
    refresh_token: String,
}

/// Exchanges the refresh token for new tokens.
pub async fn refresh(api: &ProtonApi, session: &Session) -> Result<Session, ProtonError> {
    let refreshed: Refreshed = api
        .send(
            Method::POST,
            "/auth/refresh",
            Some(Credentials {
                uid: &session.uid,
                access_token: None,
            }),
            Some(&json!({
                "ResponseType": "token",
                "GrantType": "refresh_token",
                "RefreshToken": session.refresh_token,
                "RedirectURI": "http://protonmail.ch",
            })),
        )
        .await?;
    Ok(Session {
        uid: session.uid.clone(),
        access_token: refreshed.access_token,
        refresh_token: refreshed.refresh_token,
    })
}

/// Ends one Proton session.
pub async fn revoke(api: &ProtonApi, session: &Session) -> Result<(), ProtonError> {
    let _: serde_json::Value = api
        .send(
            Method::DELETE,
            "/auth",
            Some(Credentials {
                uid: &session.uid,
                access_token: Some(&session.access_token),
            }),
            None,
        )
        .await?;
    Ok(())
}
