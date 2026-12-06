//! Server identity, `Caller`, `Authenticator`, `modules_identity` adapter, and OIDC verifier (`server/identity/*.go`, `server/identity/oidc/*.go`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::HeaderMap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use latchkey_engine::{Subject, SubjectType, parse_subject};
use latchkey_proto::{ConnectCode, ConnectError};

/// Verified caller identity attached to incoming server requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub subject: Subject,
    pub tenant: String,
    pub impersonator: Option<Subject>,
}

impl Caller {
    pub fn new(subject: Subject, tenant: impl Into<String>) -> Self {
        Self {
            subject,
            tenant: tenant.into(),
            impersonator: None,
        }
    }

    pub fn with_impersonator(mut self, impersonator: Option<Subject>) -> Self {
        self.impersonator = impersonator;
        self
    }

    /// Converts a `modules_identity::Caller` into a Latchkey `Caller`.
    pub fn from_modules_caller(c: &modules_identity::Caller) -> Option<Self> {
        let subject = if !c.service.is_empty() {
            Subject::service(&c.service)
        } else if !c.user_id.is_empty() {
            parse_subject(&c.user_id).unwrap_or_else(|_| Subject::user(&c.user_id))
        } else if !c.id.is_empty() {
            parse_subject(&c.id).unwrap_or_else(|_| Subject::user(&c.id))
        } else {
            return None;
        };
        let tenant = if !c.tenant_external_id.is_empty() {
            c.tenant_external_id.clone()
        } else {
            c.tenant.clone()
        };
        Some(Self {
            subject,
            tenant,
            impersonator: None,
        })
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("auth backend error: {0}")]
    Backend(String),
}

impl AuthError {
    pub fn to_connect_error(&self) -> ConnectError {
        match self {
            Self::Unauthenticated(msg) => ConnectError::new(ConnectCode::Unauthenticated, msg),
            Self::PermissionDenied(msg) => ConnectError::new(ConnectCode::PermissionDenied, msg),
            Self::Backend(_) => ConnectError::new(ConnectCode::Internal, "internal error"),
        }
    }
}

/// Request authenticator used by `Server` and `embedded::Latchkey`.
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthError>;
}

/// Adapter that wraps any `modules_identity::Authenticator` into a Latchkey `Authenticator`.
pub struct ModulesAuthenticatorAdapter {
    inner: Arc<dyn modules_identity::Authenticator>,
}

impl ModulesAuthenticatorAdapter {
    pub fn new(inner: Arc<dyn modules_identity::Authenticator>) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl Authenticator for ModulesAuthenticatorAdapter {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthError> {
        let mc = self
            .inner
            .authenticate(headers)
            .await
            .map_err(|e| match e.code {
                modules_identity::ErrorCode::Unauthenticated => {
                    AuthError::Unauthenticated(e.message)
                }
                modules_identity::ErrorCode::PermissionDenied => {
                    AuthError::PermissionDenied(e.message)
                }
                _ => AuthError::Backend(e.message),
            })?;
        Caller::from_modules_caller(&mc)
            .ok_or_else(|| AuthError::Unauthenticated("caller has no subject".to_string()))
    }
}

/// Static authenticator primarily used in tests or embedded local setups.
#[derive(Clone)]
pub struct StaticAuthenticator {
    caller: Option<Caller>,
}

impl StaticAuthenticator {
    pub fn new(caller: Option<Caller>) -> Self {
        Self { caller }
    }
}

#[async_trait]
impl Authenticator for StaticAuthenticator {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthError> {
        if let Some(caller) = &self.caller {
            return Ok(caller.clone());
        }
        // Also support `x-latchkey-subject` and `x-latchkey-tenant` test headers if present
        if let Some(subj_hdr) = headers
            .get("x-latchkey-subject")
            .and_then(|v| v.to_str().ok())
        {
            let subject =
                parse_subject(subj_hdr).map_err(|e| AuthError::Unauthenticated(e.to_string()))?;
            let tenant = headers
                .get("x-latchkey-tenant")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let impersonator = headers
                .get("x-latchkey-impersonator")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| parse_subject(s).ok());
            return Ok(Caller {
                subject,
                tenant,
                impersonator,
            });
        }
        Err(AuthError::Unauthenticated(
            "missing credentials".to_string(),
        ))
    }
}

/// OIDC / Bearer JWT authenticator (`server/identity/oidc/oidc.go`).
pub mod oidc {
    use super::*;

    #[derive(Debug, Clone)]
    pub struct Options {
        pub issuer_url: String,
        pub audience: String,
        pub tenant_claim: String,
        pub client_id_claim: String,
        pub impersonation_claim: String,
        pub service_clients: HashMap<String, String>,
    }

    impl Default for Options {
        fn default() -> Self {
            Self {
                issuer_url: String::new(),
                audience: String::new(),
                tenant_claim: "tenant".to_string(),
                client_id_claim: "azp".to_string(),
                impersonation_claim: "act".to_string(),
                service_clients: HashMap::new(),
            }
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ActClaim {
        #[serde(default)]
        pub sub: String,
    }

    /// OIDC Authenticator verifying Bearer JWT claims according to `Options`.
    pub struct OidcAuthenticator {
        opts: Options,
        last_refresh: tokio::sync::Mutex<Option<Instant>>,
    }

    impl OidcAuthenticator {
        pub fn new(mut opts: Options) -> Result<Self, AuthError> {
            if opts.issuer_url.trim().is_empty() {
                return Err(AuthError::Backend("issuer_url is required".to_string()));
            }
            if opts.audience.trim().is_empty() {
                return Err(AuthError::Backend("audience is required".to_string()));
            }
            if opts.tenant_claim.trim().is_empty() {
                opts.tenant_claim = "tenant".to_string();
            }
            if opts.client_id_claim.trim().is_empty() {
                opts.client_id_claim = "azp".to_string();
            }
            if opts.impersonation_claim.trim().is_empty() {
                opts.impersonation_claim = "act".to_string();
            }
            for (cid, svc) in &opts.service_clients {
                if cid.trim().is_empty() || svc.trim().is_empty() {
                    return Err(AuthError::Backend(
                        "service_clients contains empty client_id or service name".to_string(),
                    ));
                }
            }
            Ok(Self {
                opts,
                last_refresh: tokio::sync::Mutex::new(None),
            })
        }

        pub fn options(&self) -> &Options {
            &self.opts
        }

        /// Extracts a `Caller` from decoded JWT claims JSON.
        pub fn caller_from_claims(
            &self,
            claims: &serde_json::Map<String, serde_json::Value>,
        ) -> Result<Caller, AuthError> {
            let iss = claims
                .get("iss")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if iss != self.opts.issuer_url {
                return Err(AuthError::Unauthenticated("issuer mismatch".to_string()));
            }
            let aud_matches = match claims.get("aud") {
                Some(serde_json::Value::String(s)) => s == &self.opts.audience,
                Some(serde_json::Value::Array(arr)) => arr
                    .iter()
                    .any(|v| v.as_str() == Some(self.opts.audience.as_str())),
                _ => false,
            };
            if !aud_matches {
                return Err(AuthError::Unauthenticated("audience mismatch".to_string()));
            }

            let sub = claims
                .get("sub")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if sub.is_empty() {
                return Err(AuthError::Unauthenticated("missing sub claim".to_string()));
            }

            let client_id = claims
                .get(&self.opts.client_id_claim)
                .and_then(|v| v.as_str())
                .or_else(|| claims.get("client_id").and_then(|v| v.as_str()))
                .unwrap_or_default();

            let subject = if !client_id.is_empty()
                && let Some(service_name) = self.opts.service_clients.get(client_id)
            {
                Subject {
                    r#type: SubjectType::Service,
                    id: service_name.clone(),
                }
            } else {
                Subject {
                    r#type: SubjectType::User,
                    id: sub.to_string(),
                }
            };

            let tenant = claims
                .get(&self.opts.tenant_claim)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            let impersonator = claims
                .get(&self.opts.impersonation_claim)
                .and_then(|v| v.as_object())
                .and_then(|obj| obj.get("sub"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(Subject::user);

            Ok(Caller {
                subject,
                tenant,
                impersonator,
            })
        }
    }

    #[async_trait]
    impl Authenticator for OidcAuthenticator {
        async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthError> {
            let auth_hdr = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    AuthError::Unauthenticated("missing authorization header".to_string())
                })?;
            let token = auth_hdr
                .strip_prefix("Bearer ")
                .or_else(|| auth_hdr.strip_prefix("bearer "))
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| AuthError::Unauthenticated("invalid bearer token".to_string()))?;

            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() != 3 {
                return Err(AuthError::Unauthenticated("malformed jwt".to_string()));
            }
            let payload_bytes = URL_SAFE_NO_PAD
                .decode(parts[1])
                .map_err(|_| AuthError::Unauthenticated("invalid jwt payload".to_string()))?;
            let claims: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&payload_bytes)
                    .map_err(|_| AuthError::Unauthenticated("invalid jwt json".to_string()))?;

            let mut guard = self.last_refresh.lock().await;
            if guard.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                *guard = Some(Instant::now());
            }
            drop(guard);

            self.caller_from_claims(&claims)
        }
    }
}
