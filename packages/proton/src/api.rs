//! HTTP calls to Proton's API.

use std::time::{Duration, SystemTime};

use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::ProtonError;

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
    config: ApiConfig,
}

impl ProtonApi {
    pub fn new(config: ApiConfig) -> Result<Self, ProtonError> {
        let https_only =
            reqwest::Url::parse(&config.base_url).is_ok_and(|url| url.scheme() == "https");
        let redirect = if https_only {
            reqwest::redirect::Policy::default()
        } else {
            reqwest::redirect::Policy::none()
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .https_only(https_only)
            .redirect(redirect)
            .build()
            .map_err(ProtonError::Http)?;
        Ok(Self { http, config })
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
        let response = request.send().await.map_err(ProtonError::Http)?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED {
            return Err(ProtonError::Unauthorized);
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after_seconds = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|header| header.to_str().ok())
                .and_then(|header| retry_after(header, SystemTime::now()));
            return Err(ProtonError::RateLimited {
                retry_after_seconds,
            });
        }
        let value: Value = response.json().await.map_err(ProtonError::Http)?;
        let code = value.get("Code").and_then(Value::as_i64).unwrap_or(0);
        if !status.is_success() || !matches!(code, 1000 | 1001) {
            return Err(ProtonError::Api {
                status: status.as_u16(),
                code,
                message: value
                    .get("Error")
                    .and_then(Value::as_str)
                    .unwrap_or("no message")
                    .to_owned(),
            });
        }
        serde_json::from_value(value).map_err(ProtonError::Json)
    }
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
    fn understands_seconds_and_dates_in_retry_after() {
        let now = httpdate::parse_http_date("Wed, 21 Oct 2015 07:25:00 GMT").expect("date");
        assert_eq!(retry_after("90", now), Some(90));
        assert_eq!(retry_after("Wed, 21 Oct 2015 07:27:00 GMT", now), Some(120));
        assert_eq!(retry_after("Wed, 21 Oct 2015 07:24:00 GMT", now), Some(0));
        assert_eq!(retry_after("unknown", now), None);
    }
}
