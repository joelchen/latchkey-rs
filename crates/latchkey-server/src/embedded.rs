//! Embedded in-process Latchkey server (`embedded/embedded.go`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::http::HeaderMap;

use latchkey_datastore::{Actor, Store};
use latchkey_engine::{Authorizer, DomainRegistrar, Holder, Purger, Subject};
use latchkey_proto::{
    CheckBatchRequest, CheckBatchResponse, ConnectError, ConnectRequest, ConnectResponse,
    EnsureTenantRequest, PurgeResourceRequest, PurgeResourceResponse, RegisterDomainRequest,
    RegisterDomainResponse,
};

use crate::identity::{AuthError, Authenticator, Caller};
use crate::server::{Authority, Local, Server};

/// Authenticator wrapper that forbids external callers from impersonating the host service `service:<domain>`.
struct NotSelfAuthenticator {
    inner: Arc<dyn Authenticator>,
    self_subject: Subject,
}

#[async_trait]
impl Authenticator for NotSelfAuthenticator {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthError> {
        let c = self.inner.authenticate(headers).await?;
        if c.subject == self.self_subject {
            return Err(AuthError::PermissionDenied(format!(
                "{} is the host process identity and cannot authenticate over HTTP",
                self.self_subject
            )));
        }
        Ok(c)
    }
}

/// Embedded in-process Latchkey instance (`embedded.Latchkey`).
#[derive(Clone)]
pub struct Latchkey {
    store: Arc<dyn Store>,
    snapshots: Arc<Holder>,
    server: Server,
    local: Local,
    domain: String,
    db_role: String,
    self_subject: Subject,
}

impl Latchkey {
    /// Creates an embedded `Latchkey` instance for `domain`.
    pub fn new(
        store: Arc<dyn Store>,
        auth: Arc<dyn Authenticator>,
        domain: impl Into<String>,
    ) -> Result<Self, ConnectError> {
        Self::with_options(store, auth, domain, String::new())
    }

    /// Creates an embedded `Latchkey` instance with an optional PostgreSQL `db_role`.
    pub fn with_options(
        store: Arc<dyn Store>,
        auth: Arc<dyn Authenticator>,
        domain: impl Into<String>,
        db_role: impl Into<String>,
    ) -> Result<Self, ConnectError> {
        let domain = domain.into();
        let db_role = db_role.into();
        if domain.trim().is_empty() || domain.trim() != domain {
            return Err(ConnectError::new(
                latchkey_proto::ConnectCode::InvalidArgument,
                format!("invalid domain {domain:?}"),
            ));
        }
        let self_subject = Subject::service(&domain);
        let guarded_auth = Arc::new(NotSelfAuthenticator {
            inner: auth,
            self_subject: self_subject.clone(),
        });
        let snapshots = Arc::new(Holder::new(
            Arc::clone(&store) as Arc<dyn latchkey_engine::SnapshotReader>
        ));

        let mut domain_owners = HashMap::new();
        domain_owners.insert(domain.clone(), self_subject.clone());
        let mut tenant_provisioners = HashSet::new();
        tenant_provisioners.insert(self_subject.clone());
        let mut directory_syncers = HashSet::new();
        directory_syncers.insert(self_subject.clone());
        let mut instance_audit_viewers = HashSet::new();
        instance_audit_viewers.insert(self_subject.clone());

        let authority = Authority {
            domain_owners,
            directory_syncers,
            tenant_provisioners,
            instance_audit_viewers,
        };
        let server = Server::new(
            Arc::clone(&store),
            Arc::clone(&snapshots),
            guarded_auth,
            authority,
        );
        let local = server.as_caller(Caller::new(self_subject.clone(), ""));
        Ok(Self {
            store,
            snapshots,
            server,
            local,
            domain,
            db_role,
            self_subject,
        })
    }

    /// Bootstraps the embedded engine: records the domain owner (and optional DB role), loads the
    /// initial snapshot, and starts the background notification listener.
    pub async fn start(&self) -> Result<(), ConnectError> {
        let mut owners = BTreeMap::new();
        owners.insert(self.domain.clone(), self.self_subject.clone());
        let mut db_roles = BTreeMap::new();
        if !self.db_role.is_empty() {
            db_roles.insert(self.domain.clone(), self.db_role.clone());
        }
        let actor = Actor::new(self.self_subject.to_string());
        self.store
            .set_domain_owners_and_db_roles(&owners, &db_roles, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;

        self.snapshots
            .load()
            .await
            .map_err(|e| ConnectError::new(latchkey_proto::ConnectCode::Internal, e.to_string()))?;

        let mut rx = self.store.subscribe();
        let holder = Arc::clone(&self.snapshots);
        tokio::spawn(async move {
            while let Ok(n) = rx.recv().await {
                if n.resync {
                    let _ = holder.refresh().await;
                } else if n.tenant.is_empty() {
                    let _ = holder.reload_kinds().await;
                } else {
                    let _ = holder
                        .at_least(&n.tenant, n.revision, 0, Duration::from_secs(2))
                        .await;
                }
            }
        });
        Ok(())
    }

    pub fn router(&self) -> Router {
        self.server.router()
    }

    pub fn server(&self) -> &Server {
        &self.server
    }

    pub fn local(&self) -> &Local {
        &self.local
    }

    pub fn snapshots(&self) -> &Arc<Holder> {
        &self.snapshots
    }

    pub fn as_caller(&self, caller: Caller) -> Local {
        self.server.as_caller(caller)
    }

    pub async fn ensure_tenant(
        &self,
        tenant_id: &str,
        first_admin: Option<Subject>,
    ) -> Result<bool, ConnectError> {
        let resp = self
            .local
            .ensure_tenant(EnsureTenantRequest {
                tenant: tenant_id.to_string(),
                first_admin: first_admin.map(|s| s.to_proto()),
            })
            .await?;
        Ok(resp.created)
    }
}

#[async_trait]
impl Authorizer for Latchkey {
    async fn check_batch(
        &self,
        req: ConnectRequest<CheckBatchRequest>,
    ) -> Result<ConnectResponse<CheckBatchResponse>, ConnectError> {
        let resp = self.local.check_batch(req.msg).await?;
        Ok(ConnectResponse::new(resp))
    }
}

#[async_trait]
impl Purger for Latchkey {
    async fn purge_resource(
        &self,
        req: ConnectRequest<PurgeResourceRequest>,
    ) -> Result<ConnectResponse<PurgeResourceResponse>, ConnectError> {
        let resp = self.local.purge_resource(req.msg).await?;
        Ok(ConnectResponse::new(resp))
    }
}

#[async_trait]
impl DomainRegistrar for Latchkey {
    async fn register_domain(
        &self,
        req: ConnectRequest<RegisterDomainRequest>,
    ) -> Result<ConnectResponse<RegisterDomainResponse>, ConnectError> {
        let resp = self.local.register_domain(req.msg).await?;
        Ok(ConnectResponse::new(resp))
    }
}
