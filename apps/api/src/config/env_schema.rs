//! Configuration parsed from environment variables. See `docs/env.md`.

use std::path::PathBuf;
use std::time::Duration;

use proton_pack_core::{Environment, LogLevel};

use crate::config::{Env, EnvError, EnvParser};

/// Files that hold account material for signing in again without a person.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReloginConfig {
    pub username: String,
    pub password_file: PathBuf,
    pub totp_secret_file: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppConfig {
    pub environment: Environment,
    pub host: String,
    pub port: u16,
    pub log_level: LogLevel,
    /// Serve the router API.
    pub server: bool,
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
        if server && admin_token_file.is_none() {
            parser.reject("PROTONPACK_ADMIN_TOKEN_FILE");
        }
        parser.finish("api.config.env.invalid")?;
        if !server {
            return Err(EnvError {
                key: "api.config.nothing-to-run",
                fields: vec!["PROTONPACK_SERVER"],
            });
        }

        Ok(Self {
            environment,
            host,
            port,
            log_level,
            server,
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
            "api.config.nothing-to-run PROTONPACK_SERVER"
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
