//! Background work: refresh the server list and renew certificates on an interval, and keep the
//! tunnel connected.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proton_pack_core::{DomainError, VpnService};
use proton_pack_proton::Session;
use tokio::time::Instant;

use crate::helpers::error_chain;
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
    session_file: PathBuf,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut sign_in_poll = tokio::time::interval(SIGN_IN_CHECK);
    sign_in_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut session = session_uid(&session_file);
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = sign_in_poll.tick() => {
                let stored = session_uid(&session_file);
                let signed_in = stored.is_some() && stored != session;
                session = stored;
                if !signed_in { continue; }
                ticker.reset();
            }
        }
        if refresh(&vpn).await {
            if let Some(tunnel) = &tunnel
                && let Err(error) = tunnel.renew_connected().await
            {
                tracing::warn!(code = error.code(), reason = %error_chain(&error), "api.tunnel.certificate.renew.failed");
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
            tracing::warn!(code = error.code(), reason = %error_chain(&error), "api.servers.refresh.failed");
            false
        }
    }
}

/// Renews the certificates that expire soon.
async fn renew(vpn: &VpnService) {
    match vpn
        .renew(now(), |client, error| {
            tracing::warn!(client, code = error.code(), reason = %error_chain(error), "api.certificate.renew.failed");
        })
        .await
    {
        Ok(0) => {}
        Ok(renewed) => tracing::info!(renewed, "api.certificates.renewed"),
        Err(error) => {
            tracing::warn!(code = error.code(), reason = %error_chain(&error), "api.certificates.renew.failed");
        }
    }
}

/// How often the tunnel's handshakes are checked.
pub const TUNNEL_CHECK: Duration = Duration::from_secs(15);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
const SIGN_IN_CHECK: Duration = Duration::from_secs(1);

/// Connects the tunnel, then moves to another server whenever handshakes stop. Runs forever.
pub async fn watch(tunnel: Arc<TunnelController>, session_file: PathBuf) {
    let mut sign_in_poll = tokio::time::interval(SIGN_IN_CHECK);
    sign_in_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut session = session_uid(&session_file);
    let mut next = Instant::now();
    let mut delay = TUNNEL_CHECK;
    let mut failing: Option<String> = None;
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(next) => {}
            () = tunnel.country_changed() => delay = TUNNEL_CHECK,
            _ = sign_in_poll.tick() => {
                let stored = session_uid(&session_file);
                let signed_in = stored.is_some() && stored != session;
                session = stored;
                if !signed_in { continue; }
                delay = TUNNEL_CHECK;
            }
        }
        let before = tunnel.status(now()).server;
        match tunnel.check().await {
            Ok(()) => {
                failing = None;
                delay = TUNNEL_CHECK;
                next = Instant::now() + delay;
                let status = tunnel.status(now());
                if status.server != before {
                    tracing::info!(
                        server = status.server.as_deref().unwrap_or_default(),
                        country = status.server_country.as_deref().unwrap_or_default(),
                        "api.tunnel.connected"
                    );
                }
            }
            Err(error) => {
                next = retry_deadline(&mut delay, &error, Instant::now());
                if failing.as_deref() != Some(error.code()) {
                    tracing::warn!(code = error.code(), reason = %error_chain(&error), "api.tunnel.connect.failed");
                    failing = Some(error.code().to_owned());
                }
            }
        }
    }
}

fn session_uid(path: &Path) -> Option<String> {
    Session::load(path)
        .ok()
        .flatten()
        .map(|session| session.uid)
}

fn retry_deadline(delay: &mut Duration, error: &DomainError, now: Instant) -> Instant {
    *delay = (*delay * 2).min(MAX_BACKOFF);
    let retry_after = error
        .context()
        .get("retryAfterSeconds")
        .and_then(serde_json::Value::as_u64)
        // Bound unsolicited waits while honoring normal Retry-After values.
        .map_or(Duration::ZERO, |seconds| {
            Duration::from_secs(seconds.min(86_400))
        });
    now + (*delay).max(retry_after)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_off_from_each_failure_and_respects_the_server_deadline() {
        let error = DomainError::business_rule("Unavailable", "PROTON_UNREACHABLE");
        let mut clock = Instant::now();
        let mut delay = TUNNEL_CHECK;
        for seconds in [30, 60, 120, 240, 300, 300] {
            let next = retry_deadline(&mut delay, &error, clock);
            assert_eq!(next - clock, Duration::from_secs(seconds));
            clock = next;
        }
        let rate_limited = error.with_context("retryAfterSeconds", 480_u64);
        assert_eq!(
            retry_deadline(&mut delay, &rate_limited, clock) - clock,
            Duration::from_secs(480)
        );
    }
}
