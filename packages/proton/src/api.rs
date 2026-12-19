//! HTTP calls to Proton's API.

use std::time::Duration;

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
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .https_only(config.base_url.starts_with("https://"))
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
