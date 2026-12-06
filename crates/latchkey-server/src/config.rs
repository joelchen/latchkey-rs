//! Standalone server environment configuration and authority parsing (`cmd/server/config.go`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use thiserror::Error;

use latchkey_engine::{Subject, parse_subject};

use crate::identity::oidc;
use crate::server::Authority;
use crate::ui::UiConfig;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub postgres_dsn: String,
    pub oidc: oidc::Options,
    pub ui: UiConfig,
    pub authority: Authority,
    pub domain_owners_map: BTreeMap<String, Subject>,
    pub domain_db_roles: BTreeMap<String, String>,
    pub refresh_interval: Duration,
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |k: &str| lookup(k).unwrap_or_default().trim().to_string();
        let listen_addr = {
            let v = get("LATCHKEY_LISTEN_ADDR");
            if v.is_empty() { ":8080".to_string() } else { v }
        };
        let postgres_dsn = get("LATCHKEY_POSTGRES_DSN");
        if postgres_dsn.is_empty() {
            return Err(ConfigError::Invalid(
                "LATCHKEY_POSTGRES_DSN is required".to_string(),
            ));
        }
        let issuer_url = get("LATCHKEY_OIDC_ISSUER_URL");
        if issuer_url.is_empty() {
            return Err(ConfigError::Invalid(
                "LATCHKEY_OIDC_ISSUER_URL is required".to_string(),
            ));
        }
        let audience = get("LATCHKEY_OIDC_AUDIENCE");
        if audience.is_empty() {
            return Err(ConfigError::Invalid(
                "LATCHKEY_OIDC_AUDIENCE is required".to_string(),
            ));
        }
        let tenant_claim = {
            let v = get("LATCHKEY_OIDC_TENANT_CLAIM");
            if v.is_empty() {
                "tenant".to_string()
            } else {
                v
            }
        };
        let client_id_claim = {
            let v = get("LATCHKEY_OIDC_CLIENT_ID_CLAIM");
            if v.is_empty() { "azp".to_string() } else { v }
        };
        let impersonation_claim = {
            let v = get("LATCHKEY_OIDC_IMPERSONATION_CLAIM");
            if v.is_empty() { "act".to_string() } else { v }
        };
        let service_clients =
            parse_kv_pairs("LATCHKEY_SERVICE_CLIENTS", &get("LATCHKEY_SERVICE_CLIENTS"))?;
        let domain_owners_raw =
            parse_kv_pairs("LATCHKEY_DOMAIN_OWNERS", &get("LATCHKEY_DOMAIN_OWNERS"))?;
        let mut domain_owners = HashMap::new();
        let mut domain_owners_map = BTreeMap::new();
        for (dom, subj_str) in domain_owners_raw {
            let s = parse_subject(&subj_str)
                .map_err(|e| ConfigError::Invalid(format!("LATCHKEY_DOMAIN_OWNERS {dom}: {e}")))?;
            domain_owners.insert(dom.clone(), s.clone());
            domain_owners_map.insert(dom, s);
        }
        let domain_db_roles_raw =
            parse_kv_pairs("LATCHKEY_DOMAIN_DB_ROLES", &get("LATCHKEY_DOMAIN_DB_ROLES"))?;
        let mut domain_db_roles = BTreeMap::new();
        for (dom, role) in domain_db_roles_raw {
            if !domain_owners_map.contains_key(&dom) {
                return Err(ConfigError::Invalid(format!(
                    "LATCHKEY_DOMAIN_DB_ROLES domain {dom:?} is not in LATCHKEY_DOMAIN_OWNERS"
                )));
            }
            domain_db_roles.insert(dom, role);
        }

        let directory_syncers = parse_subject_set(
            "LATCHKEY_DIRECTORY_SYNCERS",
            &get("LATCHKEY_DIRECTORY_SYNCERS"),
        )?;
        let tenant_provisioners = parse_subject_set(
            "LATCHKEY_TENANT_PROVISIONERS",
            &get("LATCHKEY_TENANT_PROVISIONERS"),
        )?;
        let instance_audit_viewers = parse_subject_set(
            "LATCHKEY_INSTANCE_AUDIT_VIEWERS",
            &get("LATCHKEY_INSTANCE_AUDIT_VIEWERS"),
        )?;

        let refresh_interval = {
            let v = get("LATCHKEY_REFRESH_INTERVAL");
            if v.is_empty() {
                Duration::from_secs(60)
            } else {
                parse_duration_str(&v).ok_or_else(|| {
                    ConfigError::Invalid(format!("invalid LATCHKEY_REFRESH_INTERVAL {v:?}"))
                })?
            }
        };

        let ui_client_id = get("LATCHKEY_UI_CLIENT_ID");
        Ok(Self {
            listen_addr,
            postgres_dsn,
            oidc: oidc::Options {
                issuer_url: issuer_url.clone(),
                audience: audience.clone(),
                tenant_claim,
                client_id_claim,
                impersonation_claim,
                service_clients: service_clients.into_iter().collect(),
            },
            ui: UiConfig {
                issuer_url,
                client_id: ui_client_id,
                audience,
            },
            authority: Authority {
                domain_owners,
                directory_syncers,
                tenant_provisioners,
                instance_audit_viewers,
            },
            domain_owners_map,
            domain_db_roles,
            refresh_interval,
        })
    }
}

pub fn parse_kv_pairs(env_name: &str, raw: &str) -> Result<BTreeMap<String, String>, ConfigError> {
    let mut out = BTreeMap::new();
    if raw.trim().is_empty() {
        return Ok(out);
    }
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((k, v)) = entry.split_once('=') else {
            return Err(ConfigError::Invalid(format!(
                "{env_name}: entry {entry:?} is not key=value"
            )));
        };
        let k = k.trim();
        let v = v.trim();
        if k.is_empty() || v.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "{env_name}: entry {entry:?} has empty key or value"
            )));
        }
        out.insert(k.to_string(), v.to_string());
    }
    Ok(out)
}

pub fn parse_subject_set(env_name: &str, raw: &str) -> Result<HashSet<Subject>, ConfigError> {
    let mut out = HashSet::new();
    if raw.trim().is_empty() {
        return Ok(out);
    }
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let s =
            parse_subject(entry).map_err(|e| ConfigError::Invalid(format!("{env_name}: {e}")))?;
        out.insert(s);
    }
    Ok(out)
}

pub fn parse_duration_str(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if let Some(sec_str) = s.strip_suffix('s') {
        if let Some(ms_str) = sec_str.strip_suffix('m') {
            let ms: u64 = ms_str.parse().ok()?;
            return Some(Duration::from_millis(ms));
        }
        let secs: u64 = sec_str.parse().ok()?;
        return Some(Duration::from_secs(secs));
    }
    if let Some(min_str) = s.strip_suffix('m') {
        let mins: u64 = min_str.parse().ok()?;
        return Some(Duration::from_secs(mins * 60));
    }
    if let Some(hr_str) = s.strip_suffix('h') {
        let hrs: u64 = hr_str.parse().ok()?;
        return Some(Duration::from_secs(hrs * 3600));
    }
    s.parse::<u64>().ok().map(Duration::from_secs)
}
