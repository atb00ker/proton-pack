//! Background work: refresh the server list and renew certificates on an interval.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proton_pack_core::VpnService;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Runs forever; the first round starts immediately.
pub async fn maintain(vpn: Arc<VpnService>, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if refresh(&vpn).await {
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
    match vpn.renew(now()).await {
        Ok(0) => {}
        Ok(renewed) => tracing::info!(renewed, "api.certificates.renewed"),
        Err(error) => {
            tracing::warn!(code = error.code(), reason = %error, "api.certificates.renew.failed");
        }
    }
}
