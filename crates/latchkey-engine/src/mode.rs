//! Enforcement mode and `ConfigFromEnv` (`mode.go`).

use thiserror::Error;
use url::Url;

/// `Mode` is how a product enforces Latchkey's decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Mode {
    /// Checks nothing. The product behaves as it does without Latchkey.
    Off = 1,
    /// Checks every request against the service, logs each decision, and allows everything.
    Shadow = 2,
    /// Enforces the service's decisions.
    Remote = 3,
    /// Enforces the decisions of Latchkey running inside the product, with no decision cache.
    Embedded = 4,
    /// Invalid mode variant for testing unknown modes.
    Invalid(i32),
}

impl Mode {
    pub fn as_str(self) -> String {
        match self {
            Self::Off => "off".to_string(),
            Self::Shadow => "shadow".to_string(),
            Self::Remote => "remote".to_string(),
            Self::Embedded => "embedded".to_string(),
            Self::Invalid(n) => format!("Mode({n})"),
        }
    }

    pub const fn enforces(self) -> bool {
        matches!(self, Self::Remote | Self::Embedded)
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub addr: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct ConfigError(pub String);

/// Reads `LATCHKEY_MODE` and `LATCHKEY_ADDR`.
pub fn config_from_env<F>(getenv: F, identity_configured: bool) -> Result<Config, ConfigError>
where
    F: Fn(&str) -> String,
{
    let raw = getenv("LATCHKEY_MODE");
    let addr = getenv("LATCHKEY_ADDR");
    let mode = match raw.as_str() {
        "" => {
            if identity_configured {
                return Err(ConfigError(
                    "LATCHKEY_MODE: must be set while an identity provider is configured: off, shadow, remote or embedded"
                        .to_string(),
                ));
            }
            return Ok(Config {
                mode: Mode::Off,
                addr: String::new(),
            });
        }
        "off" => {
            return Ok(Config {
                mode: Mode::Off,
                addr: String::new(),
            });
        }
        "shadow" => Mode::Shadow,
        "remote" => Mode::Remote,
        "embedded" => Mode::Embedded,
        _ => {
            return Err(ConfigError(format!(
                "LATCHKEY_MODE: {raw:?} is not off, shadow, remote or embedded"
            )));
        }
    };
    if !identity_configured {
        return Err(ConfigError(format!(
            "LATCHKEY_MODE: {mode} needs an identity provider, since there is no caller to check"
        )));
    }
    if mode == Mode::Embedded {
        return Ok(Config {
            mode,
            addr: String::new(),
        });
    }
    if addr.is_empty() {
        return Err(ConfigError(format!(
            "LATCHKEY_ADDR: must be set in {mode} mode"
        )));
    }
    let valid_url = Url::parse(&addr).is_ok_and(|u| {
        (u.scheme() == "http" || u.scheme() == "https")
            && u.host_str().is_some_and(|h| !h.is_empty())
    });
    if !valid_url {
        return Err(ConfigError(format!(
            "LATCHKEY_ADDR: {addr:?} is not an http or https URL"
        )));
    }
    Ok(Config { mode, addr })
}
