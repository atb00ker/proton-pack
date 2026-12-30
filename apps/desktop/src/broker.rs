//! A client of the broker's existing registration and signed peer protocol.

use std::error::Error as StdError;
use std::io;
use std::net::{IpAddr, SocketAddrV4};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use proton_pack_contracts::{CountryResponse, ListResponse, SignedPeerPayload, SignedPeerResponse};
use proton_pack_core::{TUNNEL_ADDRESS, TUNNEL_DNS};
use reqwest::Client;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::Url;

const HEADER_BYTES: usize = 10;
const MAX_RESPONSE: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("The broker must have an HTTPS URL without credentials, a query or a fragment.")]
    InvalidUrl,
    #[error("The pinned broker signing key is not a usign Ed25519 public key.")]
    InvalidPublicKey,
    #[error("Could not generate the broker challenge.")]
    Random,
    #[error("{reason}")]
    Unavailable {
        reason: &'static str,
        #[source]
        source: reqwest::Error,
    },
    #[error("The broker refused the request (HTTP {0}).")]
    Refused(u16),
    #[error("The broker response is too large or could not be decoded.")]
    BadResponse,
    #[error("The broker signature does not match the pinned key.")]
    BadSignature,
    #[error("The signed peer does not match this request or client key.")]
    WrongRequest,
    #[error("The broker supplied an expired certificate.")]
    Expired,
    #[error("The signed peer has invalid WireGuard settings.")]
    InvalidPeer,
}

impl Error {
    fn transport(source: reqwest::Error) -> Self {
        let reason = if source.is_dns() {
            "Could not resolve the broker hostname. Check the name and DNS settings."
        } else if source.is_timeout() {
            "The broker request timed out."
        } else if source.is_connect() {
            connection_reason(&source)
        } else if source.is_builder() {
            "Could not prepare the broker request. Check the client settings."
        } else {
            "The broker connection failed before a reply arrived."
        };
        Self::Unavailable {
            reason,
            source: source.without_url(),
        }
    }
}

fn connection_reason(mut error: &(dyn StdError + 'static)) -> &'static str {
    loop {
        if let Some(cause) = error.downcast_ref::<io::Error>() {
            match cause.kind() {
                io::ErrorKind::ConnectionRefused => {
                    return "The broker refused the connection. Check the port and service.";
                }
                io::ErrorKind::InvalidData => {
                    return "The TLS connection failed. Check the broker certificate and hostname.";
                }
                _ => {}
            }
            // hyper-rustls wraps the TLS I/O error. Error::source skips the inner I/O kind.
            if let Some(inner) = cause.get_ref() {
                error = inner;
                continue;
            }
        }
        let Some(source) = error.source() else {
            return "Could not connect to the broker. Check the network and broker address.";
        };
        error = source;
    }
}

struct PinnedKey {
    header: [u8; HEADER_BYTES],
    verifying_key: VerifyingKey,
}

impl PinnedKey {
    fn parse(value: &str) -> Result<Self, Error> {
        let bytes = STANDARD
            .decode(value)
            .map_err(|_| Error::InvalidPublicKey)?;
        let bytes: [u8; 42] = bytes.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let (header, public) = bytes.split_at(HEADER_BYTES);
        if &header[..2] != b"Ed" {
            return Err(Error::InvalidPublicKey);
        }
        let public = public.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let verifying_key =
            VerifyingKey::from_bytes(public).map_err(|_| Error::InvalidPublicKey)?;
        Ok(Self {
            header: header.try_into().map_err(|_| Error::InvalidPublicKey)?,
            verifying_key,
        })
    }

    fn verify(&self, encoded: &str, payload: &str) -> Result<(), Error> {
        let bytes = STANDARD.decode(encoded).map_err(|_| Error::BadSignature)?;
        let bytes: [u8; 74] = bytes.try_into().map_err(|_| Error::BadSignature)?;
        let (header, signature) = bytes.split_at(HEADER_BYTES);
        if header != self.header {
            return Err(Error::BadSignature);
        }
        let signature = Signature::from_slice(signature).map_err(|_| Error::BadSignature)?;
        self.verifying_key
            .verify_strict(payload.as_bytes(), &signature)
            .map_err(|_| Error::BadSignature)
    }
}

#[derive(Deserialize, Serialize)]
pub struct CachedPeer {
    nonce: String,
    response: SignedPeerResponse,
}

pub struct Broker {
    http: Client,
    url: Url,
    pin: PinnedKey,
    name: String,
    token: String,
    device_key: String,
}

pub struct BrokerConfig {
    pub url: Url,
    pub address: Option<IpAddr>,
    pub pin: String,
    pub name: String,
    pub token: String,
    pub device_key: String,
}

impl Broker {
    pub fn new(config: BrokerConfig) -> Result<Self, Error> {
        let BrokerConfig {
            mut url,
            address,
            pin,
            name,
            token,
            device_key,
        } = config;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::InvalidUrl);
        }
        let pin = PinnedKey::parse(&pin)?;
        let mut builder = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(8));
        if let (Some(address), Some(host)) = (address, url.domain()) {
            let port = url.port_or_known_default().ok_or(Error::InvalidUrl)?;
            builder = builder.resolve(host, (address, port).into());
        }
        url.path_segments_mut()
            .map_err(|()| Error::InvalidUrl)?
            .pop_if_empty();
        let http = builder.build().map_err(Error::transport)?;
        Ok(Self {
            http,
            url,
            pin,
            name,
            token,
            device_key,
        })
    }

    pub async fn countries(&self) -> Result<Vec<CountryResponse>, Error> {
        let response: ListResponse<CountryResponse> = self.get("countries", &[]).await?;
        Ok(response.items)
    }

    pub async fn peer(
        &self,
        country: Option<&str>,
        avoid: Option<&str>,
    ) -> Result<(SignedPeerPayload, CachedPeer), Error> {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(|_| Error::Random)?;
        let nonce: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut query = vec![("nonce", nonce.as_str())];
        query.extend(country.map(|country| ("country", country)));
        query.extend(avoid.map(|avoid| ("avoid", avoid)));
        let response: SignedPeerResponse = self.get("peer", &query).await?;
        let grant = self.verify_peer(&response, &nonce, country, now())?;
        Ok((grant, CachedPeer { nonce, response }))
    }

    pub fn restore(
        &self,
        cached: &CachedPeer,
        country: Option<&str>,
        current: i64,
    ) -> Result<SignedPeerPayload, Error> {
        self.verify_peer(&cached.response, &cached.nonce, country, current)
    }

    fn verify_peer(
        &self,
        response: &SignedPeerResponse,
        nonce: &str,
        country: Option<&str>,
        now: i64,
    ) -> Result<SignedPeerPayload, Error> {
        self.pin
            .verify(&response.signature, &response.signed_payload)?;
        let signed: SignedPeerPayload =
            serde_json::from_str(&response.signed_payload).map_err(|_| Error::BadResponse)?;
        if signed.nonce != nonce
            || signed.client != self.name
            || signed.client_public_key != self.device_key
            || signed.requested_country.as_deref() != country
            || country.is_some_and(|country| signed.data.country != country)
        {
            return Err(Error::WrongRequest);
        }
        if signed.certificate_expires_at <= now {
            return Err(Error::Expired);
        }
        let peer = &signed.data;
        let endpoint = peer
            .endpoint
            .parse::<SocketAddrV4>()
            .map_err(|_| Error::InvalidPeer)?;
        let public_key = STANDARD
            .decode(&peer.server_public_key)
            .map_err(|_| Error::InvalidPeer)?;
        if endpoint.port() == 0
            || endpoint.ip().is_loopback()
            || endpoint.ip().is_unspecified()
            || endpoint.ip().is_multicast()
            || endpoint.ip().is_broadcast()
            || public_key.len() != 32
            || peer.server_name.is_empty()
            || peer.server_name.chars().any(char::is_control)
            || peer.country.len() != 2
            || !peer.country.bytes().all(|byte| byte.is_ascii_uppercase())
            || peer.address != TUNNEL_ADDRESS
            || peer.dns != TUNNEL_DNS
        {
            return Err(Error::InvalidPeer);
        }
        Ok(signed)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        route: &str,
        query: &[(&str, &str)],
    ) -> Result<T, Error> {
        let mut url = self.url.clone();
        url.path_segments_mut()
            .map_err(|()| Error::InvalidUrl)?
            .extend(["v1", route]);
        url.query_pairs_mut().extend_pairs(query.iter().copied());
        let mut response = self
            .http
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(Error::transport)?;
        if !response.status().is_success() {
            return Err(Error::Refused(response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::BadResponse)? {
            if chunk.len() > MAX_RESPONSE.saturating_sub(bytes.len()) {
                return Err(Error::BadResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::BadResponse)
    }
}

pub fn now() -> i64 {
    proton_pack_core::unix_time().unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use proton_pack_contracts::PeerResponse;

    use super::*;

    fn fixture() -> (Broker, SigningKey, SignedPeerPayload) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let header = *b"Edtest-key";
        let pin = STANDARD.encode([header.as_slice(), key.verifying_key().as_bytes()].concat());
        let client = Broker::new(BrokerConfig {
            url: Url::parse("https://broker.example/").expect("URL"),
            address: None,
            pin,
            name: "desktop".to_owned(),
            token: "fixture".to_owned(),
            device_key: "device-key".to_owned(),
        })
        .expect("client");
        let grant = SignedPeerPayload {
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            client: "desktop".to_owned(),
            requested_country: Some("CH".to_owned()),
            client_public_key: "device-key".to_owned(),
            certificate_expires_at: 400,
            data: PeerResponse {
                server_name: "CH#1".to_owned(),
                country: "CH".to_owned(),
                endpoint: "192.0.2.1:51820".to_owned(),
                server_public_key: STANDARD.encode([9; 32]),
                address: TUNNEL_ADDRESS.to_owned(),
                dns: TUNNEL_DNS.to_owned(),
            },
        };
        (client, key, grant)
    }

    fn signed(key: &SigningKey, grant: &SignedPeerPayload) -> SignedPeerResponse {
        let signed_payload = serde_json::to_string(grant).expect("payload");
        let digest = key.sign(signed_payload.as_bytes()).to_bytes();
        let signature = STANDARD.encode([b"Edtest-key".as_slice(), &digest].concat());
        SignedPeerResponse {
            signed_payload,
            signature,
        }
    }

    #[test]
    fn distinguishes_certificate_failures_from_closed_ports() {
        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        let invalid = io::Error::other(io::Error::from(io::ErrorKind::InvalidData));
        assert!(connection_reason(&refused).contains("port"));
        assert!(connection_reason(&invalid).contains("certificate"));
    }

    #[tokio::test]
    async fn rechecks_saved_peers_before_reuse() {
        let (client, key, grant) = fixture();
        let mut cached = CachedPeer {
            nonce: grant.nonce.clone(),
            response: signed(&key, &grant),
        };
        assert_eq!(
            client.restore(&cached, Some("CH"), 399).expect("peer"),
            grant
        );
        assert!(matches!(
            client.restore(&cached, Some("CH"), 400),
            Err(Error::Expired)
        ));
        assert!(matches!(
            client.restore(&cached, None, 399),
            Err(Error::WrongRequest)
        ));
        cached.response.signed_payload.push(' ');
        assert!(matches!(
            client.restore(&cached, Some("CH"), 399),
            Err(Error::BadSignature)
        ));
    }

    #[tokio::test]
    async fn accepts_only_the_verified_inner_peer() {
        let (client, key, grant) = fixture();
        let mut response = signed(&key, &grant);
        let verified = client
            .verify_peer(&response, &grant.nonce, Some("CH"), 399)
            .expect("signed");
        assert_eq!(verified, grant);
        response.signed_payload.push(' ');
        assert!(matches!(
            client.verify_peer(&response, &grant.nonce, Some("CH"), 399),
            Err(Error::BadSignature)
        ));
    }

    #[tokio::test]
    async fn rejects_a_valid_signature_for_an_expired_or_different_grant() {
        let (client, key, mut grant) = fixture();
        assert!(matches!(
            client.verify_peer(&signed(&key, &grant), &grant.nonce, Some("CH"), 400),
            Err(Error::Expired)
        ));
        assert!(matches!(
            client.verify_peer(&signed(&key, &grant), &grant.nonce, Some("DE"), 399),
            Err(Error::WrongRequest)
        ));
        assert!(matches!(
            client.verify_peer(&signed(&key, &grant), "different-nonce", Some("CH"), 399),
            Err(Error::WrongRequest)
        ));
        grant.client_public_key = "different-key".to_owned();
        assert!(matches!(
            client.verify_peer(&signed(&key, &grant), &grant.nonce, Some("CH"), 399),
            Err(Error::WrongRequest)
        ));
    }
}
