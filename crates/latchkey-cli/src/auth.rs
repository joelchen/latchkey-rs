//! YAML credentials store (`~/.config/latchkey/credentials.yaml` or `LATCHKEY_CREDENTIALS`) and OIDC token resolution (`cmd/latchkey/auth.go`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::contexts::ContextConfig;
use crate::lockfile::atomic_write_0600;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredential {
    #[serde(default)]
    pub access_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialsFile {
    #[serde(default)]
    pub credentials: BTreeMap<String, StoredCredential>,
}

pub fn credentials_path() -> PathBuf {
    if let Ok(p) = std::env::var("LATCHKEY_CREDENTIALS") {
        let p = p.trim();
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(".config")
        });
    base.join("latchkey").join("credentials.yaml")
}

pub fn load_credentials_file(path: &Path) -> Result<CredentialsFile, String> {
    if !path.exists() {
        return Ok(CredentialsFile::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(CredentialsFile::default());
    }
    serde_yaml::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

pub fn save_credentials_file(path: &Path, creds: &CredentialsFile) -> Result<(), String> {
    let yaml = serde_yaml::to_string(creds).map_err(|e| format!("serialize yaml: {e}"))?;
    atomic_write_0600(path, yaml.as_bytes())
}

/// Generates a PKCE `(code_verifier, code_challenge)` S256 pair.
pub fn generate_pkce_pair() -> (String, String) {
    let mut verifier_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut verifier_bytes);
    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge_hash = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(challenge_hash);
    (verifier, challenge)
}

/// Decodes unverified JWT claims from a bearer token for `latchkey auth status` display.
pub fn decode_jwt_claims(token: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Resolves the bearer token for the active context:
/// 1. `LATCHKEY_TOKEN` environment variable
/// 2. Stored token in `credentials.yaml`
/// 3. Client credentials flow (`LATCHKEY_CLIENT_ID` + `LATCHKEY_CLIENT_SECRET`)
pub async fn resolve_bearer_token(
    creds_path: &Path,
    context_name: &str,
    ctx: &ContextConfig,
) -> Result<String, String> {
    if let Ok(tok) = std::env::var("LATCHKEY_TOKEN") {
        let tok = tok.trim();
        if !tok.is_empty() {
            return Ok(tok.to_string());
        }
    }

    let creds = load_credentials_file(creds_path)?;
    if let Some(stored) = creds.credentials.get(context_name)
        && !stored.access_token.is_empty()
    {
        let expired = stored
            .expires_at
            .parse::<DateTime<Utc>>()
            .is_ok_and(|exp| exp <= Utc::now());
        if !expired {
            return Ok(stored.access_token.clone());
        }
    }

    let client_id = std::env::var("LATCHKEY_CLIENT_ID")
        .unwrap_or_default()
        .trim()
        .to_string();
    let client_secret = std::env::var("LATCHKEY_CLIENT_SECRET")
        .unwrap_or_default()
        .trim()
        .to_string();
    if !client_id.is_empty() && !client_secret.is_empty() && !ctx.issuer.is_empty() {
        return exchange_client_credentials(&ctx.issuer, &client_id, &client_secret, &ctx.audience)
            .await;
    }

    Err(format!(
        "no credentials for context {context_name:?}; set LATCHKEY_TOKEN or run `latchkey auth login`"
    ))
}

#[derive(Deserialize)]
struct OidcDiscovery {
    token_endpoint: String,
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
}

async fn exchange_client_credentials(
    issuer: &str,
    client_id: &str,
    client_secret: &str,
    audience: &str,
) -> Result<String, String> {
    let http = reqwest::Client::new();
    let well_known = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let disc: OidcDiscovery = http
        .get(&well_known)
        .send()
        .await
        .map_err(|e| format!("discover oidc {well_known}: {e}"))?
        .json()
        .await
        .map_err(|e| format!("parse oidc discovery: {e}"))?;

    let mut form = vec![
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ];
    if !audience.is_empty() {
        form.push(("audience", audience));
    }
    let resp: TokenEndpointResponse = http
        .post(&disc.token_endpoint)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("token endpoint: {e}"))?
        .json()
        .await
        .map_err(|e| format!("parse token response: {e}"))?;
    Ok(resp.access_token)
}
