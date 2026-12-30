//! HTTP calls to Proton's API.

#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::ProtonError;
#[cfg(target_os = "linux")]
use crate::marked::MarkedTransport;

pub(crate) const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Where and as whom the container talks to Proton.
#[derive(Clone, Debug)]
pub struct ApiConfig {
    pub base_url: String,
    /// Sent as `x-pm-appversion`; Proton refuses clients it does not recognize.
    pub app_version: String,
    pub user_agent: String,
}

/// The two values that authenticate a request.
#[derive(Clone, Copy, Debug)]
pub struct Credentials<'a> {
    pub uid: &'a str,
    /// Left out when refreshing, since the access token has expired by then.
    pub access_token: Option<&'a str>,
}

pub struct ProtonApi {
    http: reqwest::Client,
    #[cfg(target_os = "linux")]
    marked: Option<MarkedTransport>,
    config: ApiConfig,
}

impl ProtonApi {
    pub fn new(config: ApiConfig) -> Result<Self, ProtonError> {
        let https_only =
            reqwest::Url::parse(&config.base_url).is_ok_and(|url| url.scheme() == "https");
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .https_only(https_only)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(ProtonError::Http)?;
        Ok(Self {
            http,
            #[cfg(target_os = "linux")]
            marked: None,
            config,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn with_marked_control(
        config: ApiConfig,
        mark: u32,
        resolver: Ipv4Addr,
        authorize: impl Fn(&[Ipv4Addr]) -> io::Result<()> + Send + Sync + 'static,
    ) -> Result<Self, ProtonError> {
        let endpoint =
            reqwest::Url::parse(&config.base_url).map_err(|_| ProtonError::ControlEndpoint)?;
        let loopback = endpoint.host_str().is_some_and(|host| {
            host.trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        });
        if endpoint.scheme() == "http" && loopback {
            return Self::new(config);
        }
        if endpoint.scheme() != "https" || endpoint.port_or_known_default() != Some(443) {
            return Err(ProtonError::ControlEndpoint);
        }
        let mut api = Self::new(config)?;
        api.marked =
            Some(MarkedTransport::new(mark, resolver, authorize).map_err(ProtonError::Marked)?);
        Ok(api)
    }

    /// Sends a request and decodes a successful body (`Code` 1000 or 1001).
    pub async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        credentials: Option<Credentials<'_>>,
        body: Option<&Value>,
    ) -> Result<T, ProtonError> {
        let url = format!("{}{path}", self.config.base_url.trim_end_matches('/'));
        let mut request = self
            .http
            .request(method, url)
            .header("x-pm-appversion", &self.config.app_version)
            .header(reqwest::header::USER_AGENT, &self.config.user_agent)
            .header(
                reqwest::header::ACCEPT,
                "application/vnd.protonmail.v1+json",
            );
        if let Some(credentials) = credentials {
            request = request.header("x-pm-uid", credentials.uid);
            if let Some(token) = credentials.access_token {
                request = request.bearer_auth(token);
            }
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        #[cfg(target_os = "linux")]
        if let Some(transport) = &self.marked {
            let request = request.build().map_err(ProtonError::Http)?;
            let body = request
                .body()
                .and_then(reqwest::Body::as_bytes)
                .unwrap_or_default();
            let mut marked = hyper::Request::builder()
                .method(request.method().clone())
                .uri(request.url().as_str())
                .body(body.to_vec())
                .map_err(|error| ProtonError::Marked(io::Error::other(error)))?;
            *marked.headers_mut() = request.headers().clone();
            let response = transport.send(marked).await.map_err(ProtonError::Marked)?;
            let status = response.status();
            check_status(status, response.headers())?;
            return decode(status, response.body());
        }

        let response = request.send().await.map_err(ProtonError::Http)?;
        let status = response.status();
        check_status(status, response.headers())?;
        let bytes = read_bounded(response, MAX_RESPONSE_BYTES).await?;
        decode(status, &bytes)
    }
}

async fn read_bounded(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, ProtonError> {
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(ProtonError::ResponseTooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(ProtonError::Http)? {
        if chunk.len() > limit - body.len() {
            return Err(ProtonError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ResponseStatus<'a> {
    code: Option<i64>,
    #[serde(borrow)]
    error: Option<std::borrow::Cow<'a, str>>,
}

fn decode<T: DeserializeOwned>(status: StatusCode, bytes: &[u8]) -> Result<T, ProtonError> {
    let summary: ResponseStatus<'_> = serde_json::from_slice(bytes).map_err(invalid_response)?;
    let code = summary.code.unwrap_or(0);
    if !status.is_success() || !matches!(code, 1000 | 1001) {
        return Err(ProtonError::Api {
            status: status.as_u16(),
            code,
            message: summary
                .error
                .map_or_else(|| "no message".to_owned(), |message| message.into_owned()),
        });
    }
    serde_json::from_slice(bytes).map_err(invalid_response)
}

fn invalid_response(error: serde_json::Error) -> ProtonError {
    tracing::warn!(
        line = error.line(),
        column = error.column(),
        "proton.api.response.invalid"
    );
    ProtonError::Response(error)
}

fn check_status(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Result<(), ProtonError> {
    if status == StatusCode::UNAUTHORIZED {
        return Err(ProtonError::Unauthorized);
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        let retry_after_seconds = headers
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|header| header.to_str().ok())
            .and_then(|header| retry_after(header, SystemTime::now()));
        return Err(ProtonError::RateLimited {
            retry_after_seconds,
        });
    }
    Ok(())
}

fn retry_after(value: &str, now: SystemTime) -> Option<u64> {
    value.trim().parse::<u64>().ok().or_else(|| {
        let time = httpdate::parse_http_date(value).ok()?;
        let wait = time.duration_since(now).unwrap_or_default();
        Some(wait.as_secs() + u64::from(wait.subsec_nanos() > 0))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_response_status_before_the_payload() {
        #[derive(Deserialize)]
        struct Body {
            values: Vec<u8>,
        }
        let body: Body =
            decode(StatusCode::OK, br#"{"Code":1001,"values":[3,4]}"#).expect("success");
        assert_eq!(body.values, [3, 4]);
        assert!(matches!(
            decode::<Body>(StatusCode::OK, br#"{"Code":8002,"Error":"refused"}"#),
            Err(ProtonError::Api { code: 8002, .. })
        ));
        assert!(matches!(
            decode::<Body>(StatusCode::OK, br#"{"Code":1000,"values":false}"#),
            Err(ProtonError::Response(_))
        ));
    }

    #[tokio::test]
    async fn configured_client_returns_redirect_status() {
        let address = serve_fixture(
            "302 Found",
            "Location: /catalog\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let base_url = format!("http://{address}");
        let client = ProtonApi::new(ApiConfig {
            base_url: base_url.clone(),
            app_version: "test".into(),
            user_agent: "test".into(),
        })
        .expect("client");
        let response = client.http.get(base_url).send().await.expect("response");
        assert_eq!(response.status(), StatusCode::FOUND);
    }

    async fn serve_fixture(status: &'static str, wire: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("connection");
            let mut request = [0; 1024];
            assert_ne!(stream.read(&mut request).await.expect("request"), 0);
            stream
                .write_all(format!("HTTP/1.1 {status}\r\nConnection: close\r\n{wire}").as_bytes())
                .await
                .expect("response");
        });
        address
    }

    #[tokio::test]
    async fn bounds_fixed_and_streamed_responses() {
        for (wire, accept) in [
            ("Content-Length: 4\r\n\r\n1234", true),
            ("Content-Length: 5\r\n\r\n12345", false),
            (
                "Transfer-Encoding: chunked\r\n\r\n2\r\n12\r\n2\r\n34\r\n0\r\n\r\n",
                true,
            ),
            (
                "Transfer-Encoding: chunked\r\n\r\n2\r\n12\r\n3\r\n345\r\n0\r\n\r\n",
                false,
            ),
        ] {
            let address = serve_fixture("200 OK", wire).await;
            let response = reqwest::get(format!("http://{address}"))
                .await
                .expect("response");
            let result = read_bounded(response, 4).await;
            if accept {
                assert_eq!(result.expect("accepted"), b"1234");
            } else {
                assert!(matches!(result, Err(ProtonError::ResponseTooLarge)));
            }
        }
    }

    #[test]
    fn understands_seconds_and_dates_in_retry_after() {
        let now = httpdate::parse_http_date("Wed, 21 Oct 2015 07:25:00 GMT").expect("date");
        assert_eq!(retry_after("90", now), Some(90));
        assert_eq!(retry_after("Wed, 21 Oct 2015 07:27:00 GMT", now), Some(120));
        assert_eq!(retry_after("Wed, 21 Oct 2015 07:24:00 GMT", now), Some(0));
        assert_eq!(retry_after("unknown", now), None);
    }
}
