//! Configuration parsed from environment variables. See `docs/env.md`.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use proton_pack_core::{Environment, LogLevel};
use proton_pack_wireguard::Network;
use url::{Host, Url};

use crate::config::{Env, EnvError, EnvParser};

/// Files that hold account material for signing in again without a person.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReloginConfig {
    pub username: String,
    pub password_file: PathBuf,
    pub totp_secret_file: PathBuf,
}

/// The container's own tunnel, which other containers join with `network_mode: service:`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunnelConfig {
    /// ISO country code, upper case; `None` for the best server anywhere.
    pub country: Option<String>,
    /// Networks that keep reaching the container directly instead of through the tunnel.
    pub local_networks: Vec<Network>,
    /// Direct DNS for the broker's control connections.
    pub resolver: Ipv4Addr,
    pub tailscale_exit: bool,
}

/// Private networks: the LAN that reaches the published API, and Docker's own networks.
const LOCAL_NETWORKS: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
const LOCAL_RANGES: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10";

const PROTON_SETTINGS: &[&str] = &[
    "PROTONPACK_SERVER",
    "PROTONPACK_TUNNEL",
    "PROTONPACK_COUNTRY",
    "PROTONPACK_LOCAL_NETWORKS",
    "PROTONPACK_ALLOW_PUBLIC_LOCAL_NETWORKS",
    "PROTONPACK_CONTROL_DNS",
    "PROTONPACK_TAILSCALE_EXIT",
    "PROTONPACK_ADMIN_TOKEN_FILE",
    "PROTON_API_URL",
    "PROTON_APP_VERSION",
    "PROTON_USER_AGENT",
    "PROTON_USERNAME",
    "PROTON_PASSWORD_FILE",
    "PROTON_TOTP_SECRET_FILE",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppConfig {
    pub environment: Environment,
    pub host: String,
    pub port: u16,
    pub log_level: LogLevel,
    /// Serve the router API.
    pub server: bool,
    /// Run the container's own tunnel.
    pub tunnel: Option<TunnelConfig>,
    pub state_dir: PathBuf,
    pub admin_token_file: Option<PathBuf>,
    pub proton_api_url: String,
    pub proton_app_version: String,
    pub proton_user_agent: String,
    pub refresh_interval: Duration,
    pub relogin: Option<ReloginConfig>,
}

impl AppConfig {
    pub fn parse(env: &Env) -> Result<Self, EnvError> {
        let mut parser = EnvParser::new(env);
        let environment = parser.parse::<Environment>("ENVIRONMENT");
        let host = parser
            .optional("HOST")
            .unwrap_or_else(|| "127.0.0.1".to_owned());
        let port = parser.parse_or::<u16>("PORT", 3000);
        let log_level = parser.parse_or("LOG_LEVEL", LogLevel::Info);
        let server = parser.parse_or("PROTONPACK_SERVER", true);
        let tunnel = tunnel(env, &mut parser);
        let state_dir = parser
            .optional("STATE_DIR")
            .map_or_else(|| PathBuf::from("/var/lib/proton-pack"), PathBuf::from);
        let admin_token_file = parser
            .optional("PROTONPACK_ADMIN_TOKEN_FILE")
            .map(PathBuf::from);
        let proton_api_url = parser
            .optional("PROTON_API_URL")
            .unwrap_or_else(|| "https://vpn-api.proton.me".to_owned());
        let proton_app_version = parser
            .optional("PROTON_APP_VERSION")
            .unwrap_or_else(|| "linux-vpn-gui@6.3.0+x86-64".to_owned());
        let proton_user_agent = parser
            .optional("PROTON_USER_AGENT")
            .unwrap_or_else(|| "ProtonVPN/6.3.0 (Linux; ubuntu/26.04)".to_owned());
        let refresh_minutes = parser.parse_or::<u64>("REFRESH_MINUTES", 15);
        let relogin = relogin(&mut parser);

        if port == 0 {
            parser.reject("PORT");
        }
        if refresh_minutes == 0 {
            parser.reject("REFRESH_MINUTES");
        }
        if !valid_proton_url(&proton_api_url, environment) {
            parser.reject("PROTON_API_URL");
        }
        let enabled = server || tunnel.is_some();
        if enabled && admin_token_file.is_none() {
            parser.reject("PROTONPACK_ADMIN_TOKEN_FILE");
        }
        let mut unknown: Vec<_> = env
            .names()
            .filter(|name| name.starts_with("PROTONPACK_") || name.starts_with("PROTON_"))
            .filter(|name| !PROTON_SETTINGS.contains(name) && !service_link(name))
            .collect();
        unknown.sort_unstable();
        for name in unknown {
            parser.reject(name);
        }
        parser.finish("api.config.env.invalid")?;
        if !enabled {
            return Err(EnvError {
                key: "api.config.nothing-to-run",
                fields: ["PROTONPACK_SERVER", "PROTONPACK_TUNNEL"]
                    .map(str::to_owned)
                    .into(),
            });
        }

        Ok(Self {
            environment,
            host,
            port,
            log_level,
            server,
            tunnel,
            state_dir,
            admin_token_file,
            proton_api_url,
            proton_app_version,
            proton_user_agent,
            refresh_interval: Duration::from_secs(refresh_minutes * 60),
            relogin,
        })
    }

    pub fn session_file(&self) -> PathBuf {
        self.state_dir.join("session.json")
    }

    pub fn clients_file(&self) -> PathBuf {
        self.state_dir.join("clients.json")
    }

    pub fn tunnel_file(&self) -> PathBuf {
        self.state_dir.join("tunnel.json")
    }
}

fn valid_proton_url(value: &str, environment: Environment) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    let Some(host) = url.host() else {
        return false;
    };
    match url.scheme() {
        "https" => true,
        "http" => {
            matches!(environment, Environment::Local | Environment::Development)
                || matches!(host, Host::Ipv4(ip) if ip.is_loopback())
                || matches!(host, Host::Ipv6(ip) if ip.is_loopback())
        }
        _ => false,
    }
}

/// Docker and Kubernetes inject service discovery variables for a service named protonpack.
fn service_link(name: &str) -> bool {
    if matches!(
        name,
        "PROTONPACK_NAME"
            | "PROTONPACK_PORT"
            | "PROTONPACK_SERVICE_HOST"
            | "PROTONPACK_SERVICE_PORT"
    ) {
        return true;
    }
    if let Some(port_name) = name.strip_prefix("PROTONPACK_SERVICE_PORT_") {
        return !port_name.is_empty()
            && port_name
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_');
    }
    let Some(link) = name.strip_prefix("PROTONPACK_PORT_") else {
        return false;
    };
    let mut parts = link.split('_');
    let Some(port) = parts.next() else {
        return false;
    };
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port > 0)
        && matches!(parts.next(), Some("TCP" | "UDP" | "SCTP"))
        && matches!(parts.next(), None | Some("ADDR" | "PORT" | "PROTO"))
        && parts.next().is_none()
}

/// `PROTONPACK_TUNNEL` with its country and local networks; `None` while the tunnel is off.
fn tunnel(env: &Env, parser: &mut EnvParser<'_>) -> Option<TunnelConfig> {
    let enabled = parser.parse_or("PROTONPACK_TUNNEL", false);
    if env.contains("PROTONPACK_TUNNEL") && env.get("PROTONPACK_TUNNEL").is_none() {
        parser.reject("PROTONPACK_TUNNEL");
    }
    if !enabled {
        for name in [
            "PROTONPACK_COUNTRY",
            "PROTONPACK_LOCAL_NETWORKS",
            "PROTONPACK_ALLOW_PUBLIC_LOCAL_NETWORKS",
            "PROTONPACK_CONTROL_DNS",
            "PROTONPACK_TAILSCALE_EXIT",
        ] {
            if env.contains(name) {
                parser.reject(name);
            }
        }
        return None;
    }
    let allow_public = parser.parse_or("PROTONPACK_ALLOW_PUBLIC_LOCAL_NETWORKS", false);
    let tailscale_exit = parser.parse_or("PROTONPACK_TAILSCALE_EXIT", false);
    let resolver = parser.parse_or("PROTONPACK_CONTROL_DNS", Ipv4Addr::new(9, 9, 9, 9));
    if resolver.is_loopback()
        || resolver.is_unspecified()
        || resolver.is_multicast()
        || resolver.is_broadcast()
    {
        parser.reject("PROTONPACK_CONTROL_DNS");
    }
    let country = parser.optional("PROTONPACK_COUNTRY");
    let networks = parser
        .optional("PROTONPACK_LOCAL_NETWORKS")
        .unwrap_or_else(|| LOCAL_NETWORKS.to_owned());
    let country = country.map(|code| code.trim().to_ascii_uppercase());
    if country
        .as_ref()
        .is_some_and(|code| code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_uppercase()))
    {
        parser.reject("PROTONPACK_COUNTRY");
    }
    let local_networks: Option<Vec<Network>> = networks
        .split(',')
        .filter(|network| !network.trim().is_empty())
        .map(Network::parse)
        .collect();
    let Some(local_networks) = local_networks else {
        parser.reject("PROTONPACK_LOCAL_NETWORKS");
        return None;
    };
    if local_networks.iter().any(|network| network.prefix == 0)
        || (!allow_public && !local_networks.iter().all(is_local_network))
    {
        parser.reject("PROTONPACK_LOCAL_NETWORKS");
    }
    Some(TunnelConfig {
        country,
        local_networks,
        resolver,
        tailscale_exit,
    })
}

fn is_local_network(network: &Network) -> bool {
    LOCAL_RANGES
        .split(',')
        .filter_map(Network::parse)
        .any(|range| {
            let mask = u32::MAX << (32 - u32::from(range.prefix));
            network.prefix >= range.prefix
                && u32::from(network.address) & mask == u32::from(range.address)
        })
}

/// All three of `PROTON_USERNAME`, `PROTON_PASSWORD_FILE` and `PROTON_TOTP_SECRET_FILE`, or none.
fn relogin(parser: &mut EnvParser<'_>) -> Option<ReloginConfig> {
    let username = parser.optional("PROTON_USERNAME");
    let password_file = parser.optional("PROTON_PASSWORD_FILE");
    let totp_secret_file = parser.optional("PROTON_TOTP_SECRET_FILE");
    match (username, password_file, totp_secret_file) {
        (Some(username), Some(password_file), Some(totp_secret_file)) => Some(ReloginConfig {
            username,
            password_file: PathBuf::from(password_file),
            totp_secret_file: PathBuf::from(totp_secret_file),
        }),
        (None, None, None) => None,
        (username, password_file, totp_secret_file) => {
            for (name, value) in [
                ("PROTON_USERNAME", username),
                ("PROTON_PASSWORD_FILE", password_file),
                ("PROTON_TOTP_SECRET_FILE", totp_secret_file),
            ] {
                if value.is_none() {
                    parser.reject(name);
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: [(&str, &str); 2] = [
        ("ENVIRONMENT", "local"),
        ("PROTONPACK_ADMIN_TOKEN_FILE", "/run/secrets/admin"),
    ];

    fn env(extra: &[(&str, &str)]) -> Env {
        BASE.iter()
            .chain(extra)
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn applies_defaults() {
        let config = AppConfig::parse(&env(&[])).expect("valid");
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 3000);
        assert_eq!(config.log_level, LogLevel::Info);
        assert!(config.server);
        assert_eq!(
            config.session_file(),
            PathBuf::from("/var/lib/proton-pack/session.json")
        );
        assert_eq!(config.refresh_interval, Duration::from_secs(900));
        assert_eq!(config.relogin, None);
        assert_eq!(config.tunnel, None);
    }

    #[test]
    fn only_accepts_the_tailscale_exit_option_in_tunnel_mode() {
        let setting = ("PROTONPACK_TAILSCALE_EXIT", "true");
        let failure = AppConfig::parse(&env(&[setting])).expect_err("requires tunnel mode");
        assert_eq!(failure.fields, [setting.0]);

        let tunnel = AppConfig::parse(&env(&[("PROTONPACK_TUNNEL", "true"), setting]))
            .expect("opted in")
            .tunnel
            .expect("tunnel mode");
        assert!(tunnel.tailscale_exit);
    }

    #[test]
    fn reads_the_tunnel_settings() {
        let config = AppConfig::parse(&env(&[
            ("PROTONPACK_SERVER", "false"),
            ("PROTONPACK_TUNNEL", "true"),
            ("PROTONPACK_COUNTRY", "ch"),
        ]))
        .expect("tunnel only");
        assert!(!config.server);
        let tunnel = config.tunnel.expect("tunnel");
        assert_eq!(tunnel.country.as_deref(), Some("CH"));
        assert_eq!(tunnel.local_networks.len(), 3);
        assert!(!tunnel.tailscale_exit);

        let config = AppConfig::parse(&env(&[
            ("PROTONPACK_TUNNEL", "true"),
            ("PROTONPACK_LOCAL_NETWORKS", "192.168.1.0/24"),
        ]))
        .expect("both");
        assert!(config.server);
        let tunnel = config.tunnel.expect("tunnel");
        assert_eq!(tunnel.country, None);
        assert_eq!(
            tunnel.local_networks,
            [Network::parse("192.168.1.0/24").expect("network")]
        );
    }

    #[test]
    fn local_exceptions_must_fit_within_local_ranges_by_default() {
        let config = AppConfig::parse(&env(&[
            ("PROTONPACK_TUNNEL", "true"),
            (
                "PROTONPACK_LOCAL_NETWORKS",
                "192.168.0.0/16,169.254.1.0/24,100.64.1.0/24",
            ),
        ]))
        .expect("local exceptions");
        assert_eq!(config.tunnel.expect("enabled").local_networks.len(), 3);

        for local in ["0.0.0.0/1,128.0.0.0/1", "100.64.0.0/9", "192.0.2.0/24"] {
            let error = AppConfig::parse(&env(&[
                ("PROTONPACK_TUNNEL", "true"),
                ("PROTONPACK_LOCAL_NETWORKS", local),
            ]))
            .expect_err("nonlocal exception");
            assert_eq!(error.fields, ["PROTONPACK_LOCAL_NETWORKS"]);
        }
        let public = AppConfig::parse(&env(&[
            ("PROTONPACK_TUNNEL", "true"),
            ("PROTONPACK_ALLOW_PUBLIC_LOCAL_NETWORKS", "true"),
            ("PROTONPACK_LOCAL_NETWORKS", "192.0.2.0/24"),
        ]));
        assert!(public.is_ok());
    }

    #[test]
    fn requires_tls_outside_loopback_in_staging_and_production() {
        for environment in ["staging", "production"] {
            let error = AppConfig::parse(&env(&[
                ("ENVIRONMENT", environment),
                ("PROTON_API_URL", "http://vpn-api.example"),
            ]))
            .expect_err("plain HTTP");
            assert_eq!(error.fields, ["PROTON_API_URL"]);
            for url in [
                "https://vpn-api.example",
                "http://127.0.0.1:8080",
                "http://[::1]:8080",
            ] {
                assert!(
                    AppConfig::parse(&env(&[
                        ("ENVIRONMENT", environment),
                        ("PROTON_API_URL", url)
                    ]))
                    .is_ok()
                );
            }
        }
        assert!(AppConfig::parse(&env(&[("PROTON_API_URL", "http://vpn-api.example")])).is_ok());
    }

    #[test]
    fn rejects_bad_tunnel_settings() {
        let error = AppConfig::parse(&env(&[
            ("PROTONPACK_TUNNEL", "true"),
            ("PROTONPACK_COUNTRY", "Switzerland"),
            ("PROTONPACK_LOCAL_NETWORKS", "192.168.1.1/24"),
        ]))
        .expect_err("invalid");
        assert_eq!(
            error.fields,
            vec!["PROTONPACK_COUNTRY", "PROTONPACK_LOCAL_NETWORKS"]
        );
    }

    #[test]
    fn refuses_proton_setting_typos() {
        let error = AppConfig::parse(&env(&[
            ("PROTONPACK_TUNEL", "true"),
            ("PROTON_API_URl", "https://example.test"),
            ("PROTONPACK_PORT_3000_TC", "ignored"),
        ]))
        .expect_err("unknown settings");
        assert_eq!(error.key, "api.config.env.invalid");
        assert_eq!(
            error.fields,
            [
                "PROTONPACK_PORT_3000_TC",
                "PROTONPACK_TUNEL",
                "PROTON_API_URl"
            ]
        );
    }

    #[test]
    fn accepts_generated_service_link_names() {
        let config = AppConfig::parse(&env(&[
            ("PROTONPACK_PORT", "tcp://10.0.0.3:3000"),
            ("PROTONPACK_PORT_3000_TCP", "tcp://10.0.0.3:3000"),
            ("PROTONPACK_PORT_3000_TCP_ADDR", "10.0.0.3"),
            ("PROTONPACK_PORT_3000_TCP_PORT", "3000"),
            ("PROTONPACK_PORT_3000_TCP_PROTO", "tcp"),
            ("PROTONPACK_SERVICE_HOST", "10.0.0.3"),
            ("PROTONPACK_SERVICE_PORT", "3000"),
            ("PROTONPACK_SERVICE_PORT_HTTP_API", "3000"),
        ]))
        .expect("service links are not Proton settings");
        assert!(config.server);
        assert!(config.tunnel.is_none());
    }

    #[test]
    fn rejects_blank_switch_and_tunnel_settings_when_off() {
        let error = AppConfig::parse(&env(&[
            ("PROTONPACK_TUNNEL", " "),
            ("PROTONPACK_COUNTRY", ""),
            ("PROTONPACK_LOCAL_NETWORKS", "192.168.1.0/24"),
        ]))
        .expect_err("invalid tunnel settings");
        assert_eq!(
            error.fields,
            [
                "PROTONPACK_TUNNEL",
                "PROTONPACK_COUNTRY",
                "PROTONPACK_LOCAL_NETWORKS"
            ]
        );
    }

    #[test]
    fn reports_invalid_values() {
        let error = AppConfig::parse(&Env::from([
            ("ENVIRONMENT", "qa"),
            ("PORT", "http"),
            ("LOG_LEVEL", "loud"),
        ]))
        .expect_err("invalid");
        assert_eq!(error.key, "api.config.env.invalid");
        assert_eq!(
            error.fields,
            vec![
                "ENVIRONMENT",
                "PORT",
                "LOG_LEVEL",
                "PROTONPACK_ADMIN_TOKEN_FILE"
            ]
        );
    }

    #[test]
    fn refuses_to_start_with_nothing_to_run() {
        let error = AppConfig::parse(&env(&[("PROTONPACK_SERVER", "false")])).expect_err("off");
        assert_eq!(
            error.to_string(),
            "api.config.nothing-to-run PROTONPACK_SERVER, PROTONPACK_TUNNEL"
        );
    }

    #[test]
    fn needs_all_relogin_settings_or_none() {
        let error = AppConfig::parse(&env(&[("PROTON_USERNAME", "me")])).expect_err("partial");
        assert_eq!(
            error.fields,
            vec!["PROTON_PASSWORD_FILE", "PROTON_TOTP_SECRET_FILE"]
        );
        let config = AppConfig::parse(&env(&[
            ("PROTON_USERNAME", "me"),
            ("PROTON_PASSWORD_FILE", "/run/secrets/password"),
            ("PROTON_TOTP_SECRET_FILE", "/run/secrets/totp"),
        ]))
        .expect("complete");
        assert_eq!(
            config.relogin.map(|relogin| relogin.username),
            Some("me".to_owned())
        );
    }
}
