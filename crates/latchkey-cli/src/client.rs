//! ConnectRPC HTTP/JSON client used by `latchkey` CLI subcommands (`cmd/latchkey/client.go`).

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde::Serialize;
use serde::de::DeserializeOwned;

use latchkey_proto::ConnectError;

#[derive(Clone)]
pub struct CliClient {
    base_url: String,
    bearer_token: String,
    http: reqwest::Client,
}

impl CliClient {
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, String> {
        let base_url = base_url.into().trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(
                "server URL is required (set LATCHKEY_URL or configure context)".to_string(),
            );
        }
        Ok(Self {
            base_url,
            bearer_token: bearer_token.into(),
            http: reqwest::Client::new(),
        })
    }

    pub async fn call<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        procedure: &str,
        req: &Req,
    ) -> Result<Resp, String> {
        let url = format!("{}{procedure}", self.base_url);
        let mut builder = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .json(req);
        if !self.bearer_token.is_empty() {
            builder = builder.header(AUTHORIZATION, format!("Bearer {}", self.bearer_token));
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| format!("POST {procedure}: {e}"))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("read response {procedure}: {e}"))?;
        if !status.is_success() {
            if let Ok(cerr) = serde_json::from_slice::<ConnectError>(&bytes) {
                return Err(cerr.to_string());
            }
            return Err(format!(
                "{procedure}: HTTP {}: {}",
                status,
                String::from_utf8_lossy(&bytes)
            ));
        }
        serde_json::from_slice(&bytes).map_err(|e| format!("decode {procedure}: {e}"))
    }
}
