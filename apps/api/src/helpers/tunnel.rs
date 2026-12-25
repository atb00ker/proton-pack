//! Serializes the two runtime callers that can change the container's tunnel.

use proton_pack_core::{DomainResult, TunnelService, TunnelStatus};
use tokio::sync::{Mutex, Notify};

use crate::helpers::tasks::now;

pub struct TunnelController {
    service: TunnelService,
    change: Mutex<()>,
    country_changed: Notify,
}

impl TunnelController {
    pub fn new(service: TunnelService) -> Self {
        Self {
            service,
            change: Mutex::new(()),
            country_changed: Notify::new(),
        }
    }

    pub async fn check(&self) -> DomainResult<()> {
        let _change = self.change.lock().await;
        self.service.check(now()).await
    }

    pub async fn set_country(&self, country: Option<&str>) -> DomainResult<TunnelStatus> {
        let _change = self.change.lock().await;
        let status = self.service.set_country(country, now()).await?;
        self.country_changed.notify_one();
        Ok(status)
    }

    pub async fn country_changed(&self) {
        self.country_changed.notified().await;
    }

    pub async fn renew_connected(&self) -> DomainResult<()> {
        let _change = self.change.lock().await;
        self.service.renew_connected(now()).await
    }

    pub fn status(&self, time: i64) -> TunnelStatus {
        self.service.status(time)
    }

    pub fn ready(&self, time: i64) -> bool {
        self.service.ready(time)
    }
}

pub fn tunnel_ready(tunnel: Option<&TunnelController>) -> bool {
    tunnel.is_none_or(|tunnel| tunnel.ready(now()))
}
