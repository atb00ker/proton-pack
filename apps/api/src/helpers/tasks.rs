//! Background work: refresh the server list and renew certificates on an interval, and keep the
//! tunnel connected.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proton_pack_core::VpnService;

use crate::helpers::tunnel::TunnelController;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Runs forever; the first round starts immediately.
pub async fn maintain(
    vpn: Arc<VpnService>,
    tunnel: Option<Arc<TunnelController>>,
    interval: Duration,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if refresh(&vpn).await {
            if let Some(tunnel) = &tunnel
                && let Err(error) = tunnel.renew_connected().await
            {
                tracing::warn!(code = error.code(), "api.tunnel.certificate.renew.failed");
            }
            renew(&vpn).await;
        }
    }
}

/// Reloads the server list; false when Proton could not be reached or refused.
async fn refresh(vpn: &VpnService) -> bool {
    match vpn.refresh(now()).await {
        Ok(servers) => {
            tracing::info!(servers, "api.servers.refreshed");
            true
        }
        Err(error) => {
            tracing::warn!(code = error.code(), reason = %error, "api.servers.refresh.failed");
            false
        }
    }
}

/// Renews the certificates that expire soon.
async fn renew(vpn: &VpnService) {
    match vpn
        .renew(now(), |client, error| {
            tracing::warn!(client, code = error.code(), "api.certificate.renew.failed");
        })
        .await
    {
        Ok(0) => {}
        Ok(renewed) => tracing::info!(renewed, "api.certificates.renewed"),
        Err(error) => {
            tracing::warn!(code = error.code(), reason = %error, "api.certificates.renew.failed");
        }
    }
}

/// How often the tunnel's handshakes are checked.
pub const TUNNEL_CHECK: Duration = Duration::from_secs(15);

/// Connects the tunnel, then moves to another server whenever handshakes stop. Runs forever.
pub async fn watch(tunnel: Arc<TunnelController>) {
    let mut ticker = tokio::time::interval(TUNNEL_CHECK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failing: Option<String> = None;
    loop {
        ticker.tick().await;
        let before = tunnel.status(now()).server;
        match tunnel.check().await {
            Ok(()) => {
                failing = None;
                let status = tunnel.status(now());
                if status.server != before {
                    tracing::info!(
                        server = status.server.as_deref().unwrap_or_default(),
                        country = status.server_country.as_deref().unwrap_or_default(),
                        "api.tunnel.connected"
                    );
                }
            }
            // Logged once per kind of failure, not on every retry.
            Err(error) if failing.as_deref() != Some(error.code()) => {
                tracing::warn!(code = error.code(), reason = %error, "api.tunnel.connect.failed");
                failing = Some(error.code().to_owned());
            }
            Err(_) => {}
        }
    }
}
