//! The composition root: reads the configuration, installs the logger, wires the Proton adapter,
//! the state volume and the WireGuard interface into the services, and builds the HTTP app.

use std::path::Path;
use std::sync::Arc;

use axum::Router;
use proton_pack_core::{BoxError, TunnelService, VpnService};
use proton_pack_logger::LoggerOptions;
use proton_pack_proton::{ApiConfig, ProtonApi, ProtonProvider, Relogin};
use proton_pack_state::{FileClientStore, FileTunnelKeyStore};
use proton_pack_wireguard::{CONTROL_MARK, KernelTunnel, authorize_proton_addresses};

use crate::config::{AppConfig, Env};
use crate::helpers::signing::PeerSigner;
use crate::helpers::tunnel::TunnelController;
use crate::{AppDependencies, create_app};

pub struct ApiContext {
    pub config: AppConfig,
    pub app: Router,
    pub vpn: Arc<VpnService>,
    pub provider: Arc<ProtonProvider>,
    pub tunnel: Option<Arc<TunnelController>>,
}

/// The interface the tunnel creates inside the container.
const TUNNEL_INTERFACE: &str = "proton0";

impl ApiContext {
    /// Builds the context from the process environment.
    pub fn create() -> Result<Self, BoxError> {
        let config = AppConfig::parse(&Env::load())?;
        proton_pack_logger::init(LoggerOptions {
            environment: config.environment,
            level: config.log_level,
        })?;
        let driver = config
            .tunnel
            .as_ref()
            .map(|settings| {
                KernelTunnel::new(
                    TUNNEL_INTERFACE,
                    settings.local_networks.clone(),
                    settings.resolver,
                    settings.tailscale_exit,
                )
            })
            .transpose()?;
        if driver
            .as_ref()
            .is_some_and(|driver| !driver.logs_dns_denials())
        {
            tracing::warn!("api.tunnel.firewall.dns-logging-unavailable");
        }

        let admin_token = match &config.admin_token_file {
            Some(path) => read_admin_token(path)?,
            None => return Err("api.config.env.invalid PROTONPACK_ADMIN_TOKEN_FILE".into()),
        };
        let relogin = match &config.relogin {
            Some(relogin) => Some(Relogin {
                username: relogin.username.clone(),
                password: read_secret(&relogin.password_file, "api.relogin.password.unreadable")?,
                totp_secret: read_secret(
                    &relogin.totp_secret_file,
                    "api.relogin.totp-secret.unreadable",
                )?,
            }),
            None => None,
        };
        let provider = Arc::new(ProtonProvider::new(
            proton_api(&config)?,
            config.session_file(),
            relogin,
        )?);
        let store = FileClientStore::new(config.clients_file());
        let peer_signer = config
            .server
            .then(|| PeerSigner::load_or_create(&config.state_dir, &store).map(Arc::new))
            .transpose()?;
        let vpn = Arc::new(VpnService::new(provider.clone(), Arc::new(store))?);

        let tunnel = match (driver, &config.tunnel) {
            (Some(driver), Some(settings)) => {
                Some(Arc::new(TunnelController::new(TunnelService::new(
                    vpn.clone(),
                    Arc::new(driver),
                    Arc::new(FileTunnelKeyStore::new(config.tunnel_file())),
                    settings.country.as_deref(),
                )?)))
            }
            _ => None,
        };

        let app = create_app(AppDependencies {
            config: config.clone(),
            vpn: vpn.clone(),
            peer_signer,
            tunnel: tunnel.clone(),
            admin_token,
        });

        Ok(Self {
            config,
            app,
            vpn,
            provider,
            tunnel,
        })
    }
}

pub fn proton_api(config: &AppConfig) -> Result<ProtonApi, BoxError> {
    let api = ApiConfig {
        base_url: config.proton_api_url.clone(),
        app_version: config.proton_app_version.clone(),
        user_agent: config.proton_user_agent.clone(),
    };
    match &config.tunnel {
        Some(tunnel) => Ok(ProtonApi::with_marked_control(
            api,
            CONTROL_MARK,
            tunnel.resolver,
            authorize_proton_addresses,
        )?),
        None => Ok(ProtonApi::new(api)?),
    }
}

/// Reads a secret file, trimming the trailing newline. Fails with `key` and no contents.
pub fn read_secret(path: &Path, key: &'static str) -> Result<String, BoxError> {
    let value = std::fs::read_to_string(path).map_err(|_| key)?;
    let value = value.trim().to_owned();
    if value.is_empty() {
        return Err(key.into());
    }
    Ok(value)
}

fn read_admin_token(path: &Path) -> Result<String, BoxError> {
    let token = read_secret(path, "api.admin-token.unreadable")?;
    if token.chars().count() < 32 {
        return Err(
            "api.admin-token.too-short PROTONPACK_ADMIN_TOKEN_FILE requires at least 32 characters"
                .into(),
        );
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn administrator_token_must_have_at_least_32_characters() {
        let path = std::env::temp_dir().join(format!("proton-pack-token-{}", std::process::id()));
        std::fs::write(&path, "x\n").expect("short token");
        let error = read_admin_token(&path).expect_err("refused");
        assert!(error.to_string().starts_with("api.admin-token.too-short"));
        let token = "x".repeat(32);
        std::fs::write(&path, format!("{token}\n")).expect("valid token");
        assert_eq!(read_admin_token(&path).expect("accepted"), token);
        std::fs::remove_file(path).expect("cleanup");
    }
}
