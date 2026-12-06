//! YAML context store (`~/.config/latchkey/config.yaml` or `LATCHKEY_CONFIG`) (`cmd/latchkey/contexts.go`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::lockfile::atomic_write_0600;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub audience: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextFile {
    #[serde(default)]
    pub current_context: String,
    #[serde(default)]
    pub contexts: BTreeMap<String, ContextConfig>,
}

pub fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("LATCHKEY_CONFIG") {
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
    base.join("latchkey").join("config.yaml")
}

pub fn load_context_file(path: &Path) -> Result<ContextFile, String> {
    if !path.exists() {
        return Ok(ContextFile::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(ContextFile::default());
    }
    serde_yaml::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

pub fn save_context_file(path: &Path, cfg: &ContextFile) -> Result<(), String> {
    let yaml = serde_yaml::to_string(cfg).map_err(|e| format!("serialize yaml: {e}"))?;
    atomic_write_0600(path, yaml.as_bytes())
}

/// Resolves the active context name and `ContextConfig`, merging `LATCHKEY_URL` if set.
pub fn resolve_context(
    path: &Path,
    override_name: Option<&str>,
) -> Result<(String, ContextConfig), String> {
    let file = load_context_file(path)?;
    let env_ctx = std::env::var("LATCHKEY_CONTEXT")
        .ok()
        .unwrap_or_default()
        .trim()
        .to_string();
    let chosen_name = override_name
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .or_else(|| {
            if !env_ctx.is_empty() {
                Some(env_ctx)
            } else if !file.current_context.is_empty() {
                Some(file.current_context.clone())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "default".to_string());

    let mut ctx = file.contexts.get(&chosen_name).cloned().unwrap_or_default();

    if let Ok(env_url) = std::env::var("LATCHKEY_URL") {
        let env_url = env_url.trim();
        if !env_url.is_empty() {
            ctx.url = env_url.to_string();
        }
    }
    Ok((chosen_name, ctx))
}
