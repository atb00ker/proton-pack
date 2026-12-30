//! Proton adapter: password sign-in (SRP, TOTP), session refresh, the server list and persistent
//! WireGuard certificates, implementing the core [`proton_pack_core::VpnProvider`] port.
//!
//! The API is unofficial: it mirrors what Proton's own clients send and can change without notice.

pub mod api;
pub mod error;
pub mod keys;
pub mod login;
#[cfg(target_os = "linux")]
mod marked;
pub mod provider;
pub mod session;
pub mod srp;
pub mod totp;

pub use crate::api::{ApiConfig, ProtonApi};
pub use crate::error::ProtonError;
pub use crate::login::{Pending, end_session, revoke, sign_in, submit_code};
pub use crate::provider::{ProtonProvider, Relogin};
pub use crate::session::Session;
