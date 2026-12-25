//! Tunnel entities: the container's key, its traffic counters and the state shown to people.

use std::fmt;

/// The device name the tunnel's certificate is registered under at Proton.
pub const TUNNEL_DEVICE_NAME: &str = "proton-pack-tunnel";
/// A connected tunnel whose last handshake is older than this is treated as dead. WireGuard
/// rekeys every two minutes while packets flow, and the keepalive keeps them flowing.
pub const HANDSHAKE_STALE_SECONDS: i64 = 180;
/// How long a new connection may take to complete its first handshake.
pub const FIRST_HANDSHAKE_SECONDS: i64 = 30;

/// The container's own WireGuard key pair, kept in the state directory.
#[derive(Clone, Eq, PartialEq)]
pub struct TunnelKey {
    /// Base64. Never logged or returned by the API.
    pub private_key: String,
    /// Base64.
    pub public_key: String,
    /// Unix seconds when the Proton certificate for `public_key` expires, once registered.
    pub certificate_expires_at: Option<i64>,
    /// Identifies the login under which this certificate was issued.
    pub certificate_session: Option<String>,
}

impl fmt::Debug for TunnelKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TunnelKey")
            .field("private_key", &"<redacted>")
            .field("public_key", &self.public_key)
            .field("certificate_expires_at", &self.certificate_expires_at)
            .finish()
    }
}

/// Counters the WireGuard interface reports for the current peer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Traffic {
    /// Unix seconds of the last completed handshake.
    pub last_handshake: Option<i64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl Traffic {
    /// True when a handshake completed within [`HANDSHAKE_STALE_SECONDS`].
    pub fn fresh(&self, now: i64) -> bool {
        self.last_handshake
            .is_some_and(|handshake| now - handshake < HANDSHAKE_STALE_SECONDS)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunnelState {
    /// A server was chosen and the first handshake is pending, or nothing was tried yet.
    Connecting,
    /// Handshakes are fresh: traffic flows through Proton.
    Up,
    /// The last attempt failed or handshakes stopped. Traffic is held, not sent around the
    /// tunnel, once the tunnel was up.
    Down,
}

impl TunnelState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunnelStatus {
    pub state: TunnelState,
    /// The chosen country, or `None` for the best server anywhere.
    pub country: Option<String>,
    pub server: Option<String>,
    pub server_country: Option<String>,
    pub endpoint: Option<String>,
    pub connected_at: Option<i64>,
    pub traffic: Traffic,
    /// Why the last attempt failed, for people; never holds account material.
    pub error: Option<String>,
}
