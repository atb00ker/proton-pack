//! VPN entities: servers, countries, clients, and the peer a client connects to.

use sha2::{Digest, Sha256};

use crate::shared::errors::{DomainError, DomainResult};

/// Proton's WireGuard port.
pub const WIREGUARD_PORT: u16 = 51820;
/// Address every Proton WireGuard client uses inside the tunnel.
pub const TUNNEL_ADDRESS: &str = "10.2.0.2/32";
/// Proton's DNS resolver inside the tunnel.
pub const TUNNEL_DNS: &str = "10.2.0.1";

/// Feature bits in Proton's server list that route through extra hops; never handed out.
const SECURE_CORE: u32 = 1;
const TOR: u32 = 2;

/// One entry node of a logical server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub ip: String,
    /// The server's WireGuard public key, base64.
    pub public_key: String,
}

/// A logical server from Proton's list.
#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub name: String,
    /// ISO 3166-1 alpha-2 exit country, upper case.
    pub country: String,
    pub tier: u8,
    pub features: u32,
    pub online: bool,
    pub load: u8,
    /// Lower is better, as in Proton's own clients.
    pub score: f64,
    pub endpoints: Vec<Endpoint>,
}

impl Server {
    fn usable(&self, max_tier: u8) -> bool {
        self.online
            && self.tier <= max_tier
            && self.features & (SECURE_CORE | TOR) == 0
            && !self.endpoints.is_empty()
    }
}

/// The servers the account may use, as fetched from Proton.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Catalog {
    pub max_tier: u8,
    pub servers: Vec<Server>,
}

/// A country with at least one usable server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Country {
    pub code: String,
    pub servers: usize,
}

/// What a client needs to configure its WireGuard peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Peer {
    pub server_name: String,
    pub country: String,
    pub endpoint: String,
    pub server_public_key: String,
    pub address: String,
    pub dns: String,
}

/// A peer backed by the current certificate of a registered client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerGrant {
    pub peer: Peer,
    pub client_public_key: String,
    pub certificate_expires_at: i64,
}

impl PeerGrant {
    pub fn ensure_unexpired(&self, now: i64) -> DomainResult<()> {
        if self.certificate_expires_at <= now {
            return Err(expired_certificate());
        }
        Ok(())
    }
}

pub(crate) fn expired_certificate() -> DomainError {
    DomainError::business_rule(
        "The registered key has no unexpired certificate for the current Proton login.",
        "CERTIFICATE_EXPIRED",
    )
}

impl Catalog {
    /// The best-scored usable server, in `country` when given, avoiding `avoid` (the server the
    /// client is leaving) unless it is the only one.
    pub fn pick(&self, country: Option<&str>, avoid: Option<&str>) -> DomainResult<Peer> {
        self.pick_preferred(country, |name| Some(name) != avoid, true)
    }

    pub(crate) fn pick_for_client(
        &self,
        country: Option<&str>,
        avoid: Option<&str>,
        recent: &std::collections::HashMap<String, i64>,
    ) -> DomainResult<Peer> {
        self.pick_preferred(country, |name| !recent.contains_key(name), false)
            .or_else(|_| self.pick(country, avoid))
    }

    pub(crate) fn pick_excluding(
        &self,
        country: Option<&str>,
        tried: &[String],
    ) -> DomainResult<Peer> {
        self.pick_preferred(
            country,
            |name| !tried.iter().any(|failed| failed == name),
            false,
        )
    }

    fn pick_preferred(
        &self,
        country: Option<&str>,
        preferred: impl Fn(&str) -> bool,
        allow_fallback: bool,
    ) -> DomainResult<Peer> {
        let country = country.map(str::to_ascii_uppercase);
        if let Some(code) = &country
            && !self.servers.iter().any(|server| &server.country == code)
        {
            return Err(DomainError::business_rule(
                format!("No Proton servers are known in country '{code}'."),
                "UNKNOWN_COUNTRY",
            )
            .with_context("country", code.as_str()));
        }

        let candidates: Vec<&Server> = self
            .servers
            .iter()
            .filter(|server| server.usable(self.max_tier))
            .filter(|server| country.as_ref().is_none_or(|code| &server.country == code))
            .collect();
        let preferred = candidates
            .iter()
            .filter(|server| preferred(&server.name))
            .min_by(|left, right| left.score.total_cmp(&right.score));
        let server = preferred
            .or_else(|| candidates.first().filter(|_| allow_fallback))
            .ok_or_else(|| {
                DomainError::business_rule(
                    "No Proton server is available for this request right now.",
                    "NO_SERVER_AVAILABLE",
                )
            })?;
        let endpoint = &server.endpoints[0];
        Ok(Peer {
            server_name: server.name.clone(),
            country: server.country.clone(),
            endpoint: format!("{}:{WIREGUARD_PORT}", endpoint.ip),
            server_public_key: endpoint.public_key.clone(),
            address: TUNNEL_ADDRESS.to_owned(),
            dns: TUNNEL_DNS.to_owned(),
        })
    }

    /// Countries with usable servers, sorted by code.
    pub fn countries(&self) -> Vec<Country> {
        let mut countries: Vec<Country> = Vec::new();
        for server in self
            .servers
            .iter()
            .filter(|server| server.usable(self.max_tier))
        {
            match countries
                .iter_mut()
                .find(|country| country.code == server.country)
            {
                Some(country) => country.servers += 1,
                None => countries.push(Country {
                    code: server.country.clone(),
                    servers: 1,
                }),
            }
        }
        countries.sort_by(|left, right| left.code.cmp(&right.code));
        countries
    }
}

/// A device (router or container) registered to receive peers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Client {
    pub name: String,
    /// The client's WireGuard public key, base64. The private key never leaves the client.
    pub public_key: String,
    /// SHA-256 of the client's token, hex.
    pub token_hash: String,
    /// Unix seconds when the Proton certificate for `public_key` expires, once registered.
    pub certificate_expires_at: Option<i64>,
    /// Identifies the login under which this certificate was issued.
    pub certificate_session: Option<String>,
    /// The last client-specific certificate failure in this process.
    pub certificate_error: Option<String>,
}

impl Client {
    /// Validates the name and key and binds the client to `token`.
    pub fn new(name: &str, public_key: &str, token: &str) -> DomainResult<Self> {
        let name_ok = (1..=32).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !name_ok {
            return Err(DomainError::validation(
                "Name must be 1 to 32 lowercase letters, digits or hyphens.",
            )
            .with_field("name"));
        }
        if !is_wireguard_key(public_key) {
            return Err(DomainError::validation(
                "Public key must be a base64 WireGuard key (44 characters).",
            )
            .with_field("publicKey"));
        }
        Ok(Self {
            name: name.to_owned(),
            public_key: public_key.to_owned(),
            token_hash: hash_token(token),
            certificate_expires_at: None,
            certificate_session: None,
            certificate_error: None,
        })
    }

    pub fn matches(&self, token: &str) -> bool {
        constant_time_eq(self.token_hash.as_bytes(), hash_token(token).as_bytes())
    }
}

/// Proton account session as the provider sees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    /// No session stored: run the login command.
    LoggedOut,
    Active,
    /// Proton refused the stored session; log in again.
    Expired,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LoggedOut => "logged-out",
            Self::Active => "active",
            Self::Expired => "expired",
        }
    }
}

/// What `GET /v1/status` reports to a client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status {
    pub session: SessionState,
    pub servers: usize,
    pub refreshed_at: Option<i64>,
    pub certificate_expires_at: Option<i64>,
    pub certificate_error: Option<String>,
}

pub fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

fn is_wireguard_key(key: &str) -> bool {
    key.len() == 44
        && key.ends_with('=')
        && key[..43]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "q0Bm0tYQ1z0eAyVnZ3c8v3Yq0Bm0tYQ1z0eAyVnZ3c8=";

    fn server(name: &str, country: &str, score: f64) -> Server {
        Server {
            name: name.to_owned(),
            country: country.to_owned(),
            tier: 2,
            features: 0,
            online: true,
            load: 10,
            score,
            endpoints: vec![Endpoint {
                ip: "192.0.2.1".to_owned(),
                public_key: KEY.to_owned(),
            }],
        }
    }

    fn catalog() -> Catalog {
        let mut secure = server("CH#9", "CH", 0.1);
        secure.features = SECURE_CORE;
        let mut tor = server("CH#10", "CH", 0.01);
        tor.features = TOR;
        let mut offline = server("DE#9", "DE", 0.1);
        offline.online = false;
        let mut plus = server("NL#1", "NL", 0.1);
        plus.tier = 3;
        Catalog {
            max_tier: 2,
            servers: vec![
                server("CH#1", "CH", 2.0),
                server("CH#2", "CH", 1.0),
                server("DE#1", "DE", 3.0),
                secure,
                tor,
                offline,
                plus,
            ],
        }
    }

    #[test]
    fn picks_the_best_scored_usable_server() {
        let peer = catalog().pick(None, None).expect("peer");
        assert_eq!(peer.server_name, "CH#2");
        assert_eq!(peer.endpoint, "192.0.2.1:51820");
        assert_eq!(peer.address, TUNNEL_ADDRESS);
    }

    #[test]
    fn picks_within_a_country_case_insensitively() {
        let peer = catalog().pick(Some("de"), None).expect("peer");
        assert_eq!(peer.server_name, "DE#1");
    }

    #[test]
    fn avoids_the_server_being_left() {
        let peer = catalog().pick(Some("CH"), Some("CH#2")).expect("peer");
        assert_eq!(peer.server_name, "CH#1");
        let peer = catalog()
            .pick(Some("DE"), Some("DE#1"))
            .expect("only server");
        assert_eq!(peer.server_name, "DE#1");
    }

    #[test]
    fn tells_unknown_countries_from_unavailable_ones() {
        let unknown = catalog().pick(Some("XX"), None).expect_err("unknown");
        assert_eq!(unknown.code(), "UNKNOWN_COUNTRY");
        let unavailable = catalog().pick(Some("NL"), None).expect_err("tier too high");
        assert_eq!(unavailable.code(), "NO_SERVER_AVAILABLE");
    }

    #[test]
    fn lists_countries_with_usable_servers() {
        let countries = catalog().countries();
        let codes: Vec<(&str, usize)> = countries
            .iter()
            .map(|country| (country.code.as_str(), country.servers))
            .collect();
        assert_eq!(codes, vec![("CH", 2), ("DE", 1)]);
    }

    #[test]
    fn validates_new_clients() {
        let client = Client::new("router-1", KEY, "secret").expect("valid");
        assert!(client.matches("secret"));
        assert!(!client.matches("other"));
        assert!(Client::new("Router", KEY, "t").is_err());
        assert!(Client::new("router", "short", "t").is_err());
    }
}
