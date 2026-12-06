#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Test harness over in-memory SQLite (`latchkeytest/*.go`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

use latchkey_datastore::{Actor, BindingFilter, BindingSpec, Page, SqliteStore, SubjectSpec};
use latchkey_engine::{
    Authorizer, Purger, Registration, RegistrationOptions, Subject, parse_subject,
};
use latchkey_proto::{
    CheckBatchRequest, CheckBatchResponse, CheckRequest, CheckResponse, ConnectCode, ConnectError,
    ConnectRequest, ConnectResponse, PurgeResourceRequest, PurgeResourceResponse,
    ServiceDescriptor,
};
use latchkey_server::{Latchkey, StaticAuthenticator};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PurgedEntry {
    tenant: String,
    kind: String,
    resource_id: String,
}

/// In-memory Latchkey test engine (`latchkeytest.Engine`).
#[derive(Clone)]
pub struct Engine {
    store: Arc<SqliteStore>,
    embedded: Latchkey,
    purged_log: Arc<Mutex<Vec<PurgedEntry>>>,
}

impl Engine {
    /// Creates an in-memory `Engine` for `domain`, registers the supplied `ServiceDescriptor`s,
    /// and provisions `tenants`.
    pub async fn new(
        domain: &str,
        services: &[Option<ServiceDescriptor>],
        tenants: &[&str],
    ) -> Result<Self, ConnectError> {
        let store = Arc::new(
            SqliteStore::open(":memory:")
                .await
                .map_err(|e| e.to_connect_error())?,
        );
        store.migrate().await.map_err(|e| e.to_connect_error())?;

        let auth = Arc::new(StaticAuthenticator::new(None));
        let embedded = Latchkey::new(store.clone(), auth, domain)?;
        embedded.start().await?;

        if !services.is_empty() {
            let reg = Registration::new(
                domain,
                "v0.0.1-test",
                services,
                RegistrationOptions::default(),
            )
            .map_err(|e| ConnectError::new(ConnectCode::InvalidArgument, e))?;
            reg.push(&embedded).await?;
        }

        let actor = Actor::new(format!("service:{domain}"));
        let test_admin = Subject::service("latchkeytest-admin");
        for &t in tenants {
            store
                .ensure_tenant(t, Some(&test_admin), &actor)
                .await
                .map_err(|e| e.to_connect_error())?;
            let _ = embedded.snapshots().reload_tenant(t).await;
        }

        Ok(Self {
            store,
            embedded,
            purged_log: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn store(&self) -> &Arc<SqliteStore> {
        &self.store
    }

    pub fn embedded(&self) -> &Latchkey {
        &self.embedded
    }

    pub fn router(&self) -> Router {
        self.embedded.router()
    }

    pub async fn check(&self, req: CheckRequest) -> Result<CheckResponse, ConnectError> {
        self.embedded.local().check(req).await
    }

    /// Grants `role` to `subject_str` (`user:alice` or `service:ci`) in `tenant` (tenant-wide when `kind` and `resource_id` are empty).
    pub async fn grant(
        &self,
        tenant: &str,
        role: &str,
        subject_str: &str,
        kind: &str,
        resource_id: &str,
    ) -> Result<String, ConnectError> {
        let subj = parse_subject(subject_str)
            .map_err(|e| ConnectError::new(ConnectCode::InvalidArgument, e.to_string()))?;
        let actor = Actor::new("service:latchkeytest");
        let _ = self
            .store
            .ensure_tenant(
                tenant,
                Some(&Subject::service("latchkeytest-admin")),
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;

        let _ = self
            .store
            .add_subject(
                tenant,
                &SubjectSpec {
                    subject: subj.clone(),
                    display_name: String::new(),
                    email: String::new(),
                },
                &actor,
            )
            .await;

        let (binding, rev) = self
            .store
            .create_binding(
                tenant,
                &BindingSpec {
                    role: role.to_string(),
                    member_type: subj.r#type.into(),
                    member_id: subj.id,
                    kind: kind.to_string(),
                    resource_id: resource_id.to_string(),
                },
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .embedded
            .snapshots()
            .at_least(tenant, rev, 0, Duration::from_secs(2))
            .await;
        Ok(binding.binding.id)
    }

    /// Revokes `role` from `subject_str` in `tenant` at the specified scope.
    pub async fn revoke(
        &self,
        tenant: &str,
        role: &str,
        subject_str: &str,
        kind: &str,
        resource_id: &str,
    ) -> Result<(), ConnectError> {
        let subj = parse_subject(subject_str)
            .map_err(|e| ConnectError::new(ConnectCode::InvalidArgument, e.to_string()))?;
        let filter = BindingFilter {
            role: role.to_string(),
            member_type: Some(subj.r#type.into()),
            member_id: subj.id,
            tenant_scope: kind.is_empty(),
            kind: kind.to_string(),
            resource_id: resource_id.to_string(),
        };
        let (bindings, _, _) = self
            .store
            .list_bindings(
                tenant,
                &filter,
                Page {
                    offset: 0,
                    limit: 50,
                },
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let actor = Actor::new("service:latchkeytest");
        for b in bindings {
            let rev = self
                .store
                .delete_binding(tenant, &b.binding.id, &actor)
                .await
                .map_err(|e| e.to_connect_error())?;
            let _ = self
                .embedded
                .snapshots()
                .at_least(tenant, rev, 0, Duration::from_secs(2))
                .await;
        }
        Ok(())
    }

    /// Reports whether `purge_resource(tenant, kind, resource_id)` was invoked on this test engine.
    pub fn purged(&self, tenant: &str, kind: &str, resource_id: &str) -> bool {
        let Ok(guard) = self.purged_log.lock() else {
            return false;
        };
        guard
            .iter()
            .any(|e| e.tenant == tenant && e.kind == kind && e.resource_id == resource_id)
    }
}

#[async_trait]
impl Authorizer for Engine {
    async fn check_batch(
        &self,
        req: ConnectRequest<CheckBatchRequest>,
    ) -> Result<ConnectResponse<CheckBatchResponse>, ConnectError> {
        self.embedded.check_batch(req).await
    }
}

#[async_trait]
impl Purger for Engine {
    async fn purge_resource(
        &self,
        req: ConnectRequest<PurgeResourceRequest>,
    ) -> Result<ConnectResponse<PurgeResourceResponse>, ConnectError> {
        if let Ok(mut guard) = self.purged_log.lock() {
            guard.push(PurgedEntry {
                tenant: req.msg.tenant.clone(),
                kind: req.msg.kind.clone(),
                resource_id: req.msg.resource_id.clone(),
            });
        }
        self.embedded.purge_resource(req).await
    }
}

/// Probes `router` for every procedure path in `procedures` using `Content-Type: application/x-latchkeytest-probe`
/// and verifies that the router is mounted (returning `415 Unsupported Media Type` rather than `404`/`405`).
pub async fn assert_mux_covered(router: Router, procedures: &[&str]) -> Result<(), String> {
    for &proc_path in procedures {
        let req = Request::builder()
            .method("POST")
            .uri(proc_path)
            .header(header::CONTENT_TYPE, "application/x-latchkeytest-probe")
            .body(Body::empty())
            .map_err(|e| format!("{proc_path}: build request: {e}"))?;
        let resp = router
            .clone()
            .oneshot(req)
            .await
            .map_err(|e| format!("{proc_path}: oneshot: {e}"))?;
        if resp.status() != StatusCode::UNSUPPORTED_MEDIA_TYPE {
            return Err(format!(
                "procedure {proc_path} returned HTTP {} instead of 415 Unsupported Media Type",
                resp.status()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchkey_proto::{
        ALL_PROCEDURES, Action as ProtoAction, FieldDescriptor, FileDescriptor, Kind as ProtoKind,
        MessageDescriptor, MethodDescriptor, MethodOptions, Requirement, ServiceOptions,
        Subject as ProtoSubject,
    };

    fn sample_service() -> ServiceDescriptor {
        let file = FileDescriptor::new("filament/v1/pipeline.proto");
        let input = MessageDescriptor::new(
            "filament.v1.InvokePipelineRequest",
            vec![FieldDescriptor::string_field("id")],
        );
        ServiceDescriptor::new(
            "filament.v1.PipelineService",
            Some(file),
            ServiceOptions {
                kinds: vec![ProtoKind {
                    name: "filament.pipeline".to_string(),
                    actions: vec![ProtoAction::Read, ProtoAction::Invoke],
                    admin_only: false,
                    resource_scoped: true,
                    parent_kind: String::new(),
                    retired: false,
                    display_name: "Pipeline".to_string(),
                    has_unknown_fields: false,
                }],
                unknown_options: Vec::new(),
                unreadable_wire: false,
            },
            vec![MethodDescriptor::unary(
                "InvokePipeline",
                input,
                MethodOptions {
                    requires: vec![Requirement {
                        kind: "filament.pipeline".to_string(),
                        action: ProtoAction::Invoke,
                        id_field: "id".to_string(),
                        resolve_parent: String::new(),
                        if_set: String::new(),
                        unless_set: String::new(),
                        has_unknown_fields: false,
                    }],
                    public: false,
                    authenticated: false,
                    unknown_options: Vec::new(),
                    unreadable_wire: false,
                },
            )],
        )
    }

    #[tokio::test]
    async fn test_engine_grant_revoke_purged_and_mux_coverage() {
        let eng = Engine::new("filament", &[Some(sample_service())], &["acme"])
            .await
            .unwrap();

        let check_req = CheckRequest {
            tenant: "acme".to_string(),
            subject: Some(ProtoSubject::user("alice")),
            kind: "filament.pipeline".to_string(),
            action: ProtoAction::Invoke,
            resource_id: "p-1".to_string(),
            min_revision: 0,
            actor: None,
            min_instance_revision: 0,
        };
        let dec = eng.check(check_req.clone()).await.unwrap();
        assert!(!dec.allowed);

        // Grant creator role on p-1
        eng.grant("acme", "creator", "user:alice", "filament.pipeline", "p-1")
            .await
            .unwrap();
        let dec = eng.check(check_req.clone()).await.unwrap();
        assert!(dec.allowed);

        // Revoke
        eng.revoke("acme", "creator", "user:alice", "filament.pipeline", "p-1")
            .await
            .unwrap();
        let dec = eng.check(check_req).await.unwrap();
        assert!(!dec.allowed);

        // Purge tracking
        assert!(!eng.purged("acme", "filament.pipeline", "p-1"));
        eng.purge_resource(ConnectRequest::new(PurgeResourceRequest {
            tenant: "acme".to_string(),
            kind: "filament.pipeline".to_string(),
            resource_id: "p-1".to_string(),
        }))
        .await
        .unwrap();
        assert!(eng.purged("acme", "filament.pipeline", "p-1"));

        // Verify all procedures on the server router are covered!
        assert_mux_covered(eng.router(), ALL_PROCEDURES)
            .await
            .unwrap();
    }
}
