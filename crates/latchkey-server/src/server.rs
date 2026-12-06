//! ConnectRPC server, 28-procedure authorization rules table, and 9 service handlers (`server/*.go`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Serialize;
use serde::de::DeserializeOwned;

use latchkey_datastore::{
    Actor, AuditEntry as StoreAuditEntry, AuditFilter, Binding as StoreBinding, BindingFilter,
    BindingSpec, DomainSpec, Group as StoreGroup, Role as StoreRole, RoleSpec, Store,
    Subject as StoreSubject, SubjectSpec, valid_tenant_id,
};
use latchkey_engine::{
    Action, EngineError, Holder, Kind as EngineKind, MemberType, Permission,
    Request as EngineRequest, SnapshotError, Subject as EngineSubject, SubjectType,
};
use latchkey_proto::{
    ALL_PROCEDURES, AUDIT_SERVICE_LIST_AUDIT_ENTRIES_PROCEDURE,
    AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE, AUTHORIZATION_SERVICE_CHECK_PROCEDURE,
    AUTHORIZATION_SERVICE_EXPLAIN_ACCESS_PROCEDURE, AddMembersRequest, AddMembersResponse,
    AddSubjectRequest, AddSubjectResponse, ApplyDirectoryChangesRequest,
    ApplyDirectoryChangesResponse, AuditEntry as ProtoAuditEntry,
    BINDING_SERVICE_CREATE_BINDING_PROCEDURE, BINDING_SERVICE_DELETE_BINDING_PROCEDURE,
    BINDING_SERVICE_LIST_BINDINGS_PROCEDURE, BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE,
    Binding as ProtoBinding, CheckBatchRequest, CheckBatchResponse, CheckRequest, CheckResponse,
    ConnectCode, ConnectError, CreateBindingRequest, CreateBindingResponse, CreateGroupRequest,
    CreateGroupResponse, CreateRoleRequest, CreateRoleResponse,
    DIRECTORY_SERVICE_APPLY_DIRECTORY_CHANGES_PROCEDURE,
    DIRECTORY_SERVICE_REPLACE_DIRECTORY_GROUP_MEMBERS_PROCEDURE,
    DOMAIN_SERVICE_LIST_DOMAINS_PROCEDURE, DOMAIN_SERVICE_LIST_KINDS_PROCEDURE,
    DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE, DOMAIN_SERVICE_RESTORE_KIND_PROCEDURE,
    DOMAIN_SERVICE_RETIRE_KIND_PROCEDURE, DeleteBindingRequest, DeleteBindingResponse,
    DeleteGroupRequest, DeleteGroupResponse, DeleteRoleRequest, DeleteRoleResponse,
    Domain as ProtoDomain, DomainChange, EffectiveBinding as ProtoEffectiveBinding,
    EnsureTenantRequest, EnsureTenantResponse, ExplainAccessRequest, ExplainAccessResponse,
    GROUP_SERVICE_ADD_MEMBERS_PROCEDURE, GROUP_SERVICE_CREATE_GROUP_PROCEDURE,
    GROUP_SERVICE_DELETE_GROUP_PROCEDURE, GROUP_SERVICE_LIST_GROUPS_PROCEDURE,
    GROUP_SERVICE_LIST_MEMBERS_PROCEDURE, GROUP_SERVICE_REMOVE_MEMBERS_PROCEDURE,
    GROUP_SERVICE_UPDATE_GROUP_PROCEDURE, GetRoleRequest, GetRoleResponse, GetSubjectRequest,
    GetSubjectResponse, Group as ProtoGroup, Kind as ProtoKind, ListAuditEntriesRequest,
    ListAuditEntriesResponse, ListBindingsRequest, ListBindingsResponse, ListDomainsRequest,
    ListDomainsResponse, ListGroupsRequest, ListGroupsResponse, ListKindsRequest,
    ListKindsResponse, ListMembersRequest, ListMembersResponse, ListRolesRequest,
    ListRolesResponse, ListSubjectsRequest, ListSubjectsResponse, Member, MemberVariant,
    Permission as ProtoPermission, PurgeResourceRequest, PurgeResourceResponse,
    ROLE_SERVICE_CREATE_ROLE_PROCEDURE, ROLE_SERVICE_DELETE_ROLE_PROCEDURE,
    ROLE_SERVICE_GET_ROLE_PROCEDURE, ROLE_SERVICE_LIST_ROLES_PROCEDURE,
    ROLE_SERVICE_UPDATE_ROLE_PROCEDURE, RegisterDomainRequest, RegisterDomainResponse,
    RemoveMembersRequest, RemoveMembersResponse, ReplaceDirectoryGroupMembersRequest,
    ReplaceDirectoryGroupMembersResponse, RestoreKindRequest, RestoreKindResponse,
    RetireKindRequest, RetireKindResponse, Role as ProtoRole,
    SUBJECT_SERVICE_ADD_SUBJECT_PROCEDURE, SUBJECT_SERVICE_GET_SUBJECT_PROCEDURE,
    SUBJECT_SERVICE_LIST_SUBJECTS_PROCEDURE, SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE,
    SUBJECT_SERVICE_UPDATE_SUBJECT_PROCEDURE, Scope, ScopeVariant, SetSubjectActiveRequest,
    SetSubjectActiveResponse, Subject as ProtoSubject, TENANT_SERVICE_ENSURE_TENANT_PROCEDURE,
    UpdateGroupRequest, UpdateGroupResponse, UpdateRoleRequest, UpdateRoleResponse,
    UpdateSubjectRequest, UpdateSubjectResponse, normalize_procedure,
};

use crate::identity::{Authenticator, Caller};
use crate::jit::JitSaver;
use crate::pagination::{page_of, page_response, slice_page};

pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BATCH_CHECKS: usize = 1000;
const AT_LEAST_TIMEOUT: Duration = Duration::from_secs(2);

/// Configured instance-level authorities (`server/authority.go`).
#[derive(Debug, Clone, Default)]
pub struct Authority {
    pub domain_owners: HashMap<String, EngineSubject>,
    pub directory_syncers: HashSet<EngineSubject>,
    pub tenant_provisioners: HashSet<EngineSubject>,
    pub instance_audit_viewers: HashSet<EngineSubject>,
}

/// Rule category for each Latchkey RPC procedure (`server/authorize.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessLevel {
    Caller,
    Services,
    DomainOwner,
    DirectorySync,
    Provisioner,
    InstanceViewer,
    TenantMember,
    TenantAdmin,
}

/// Returns the `AccessLevel` for any canonical Latchkey procedure path.
pub fn rule_for_procedure(procedure: &str) -> Option<AccessLevel> {
    use AccessLevel::*;
    match procedure {
        AUTHORIZATION_SERVICE_CHECK_PROCEDURE | AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE => {
            Some(Services)
        }
        AUTHORIZATION_SERVICE_EXPLAIN_ACCESS_PROCEDURE
        | DOMAIN_SERVICE_LIST_DOMAINS_PROCEDURE
        | DOMAIN_SERVICE_LIST_KINDS_PROCEDURE => Some(Caller),
        BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE
        | DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE
        | DOMAIN_SERVICE_RETIRE_KIND_PROCEDURE
        | DOMAIN_SERVICE_RESTORE_KIND_PROCEDURE => Some(DomainOwner),
        TENANT_SERVICE_ENSURE_TENANT_PROCEDURE => Some(Provisioner),
        ROLE_SERVICE_LIST_ROLES_PROCEDURE
        | ROLE_SERVICE_GET_ROLE_PROCEDURE
        | BINDING_SERVICE_LIST_BINDINGS_PROCEDURE
        | GROUP_SERVICE_LIST_GROUPS_PROCEDURE
        | GROUP_SERVICE_LIST_MEMBERS_PROCEDURE
        | SUBJECT_SERVICE_LIST_SUBJECTS_PROCEDURE
        | SUBJECT_SERVICE_GET_SUBJECT_PROCEDURE => Some(TenantMember),
        ROLE_SERVICE_CREATE_ROLE_PROCEDURE
        | ROLE_SERVICE_UPDATE_ROLE_PROCEDURE
        | ROLE_SERVICE_DELETE_ROLE_PROCEDURE
        | BINDING_SERVICE_CREATE_BINDING_PROCEDURE
        | BINDING_SERVICE_DELETE_BINDING_PROCEDURE
        | GROUP_SERVICE_CREATE_GROUP_PROCEDURE
        | GROUP_SERVICE_UPDATE_GROUP_PROCEDURE
        | GROUP_SERVICE_DELETE_GROUP_PROCEDURE
        | GROUP_SERVICE_ADD_MEMBERS_PROCEDURE
        | GROUP_SERVICE_REMOVE_MEMBERS_PROCEDURE
        | SUBJECT_SERVICE_ADD_SUBJECT_PROCEDURE
        | SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE
        | SUBJECT_SERVICE_UPDATE_SUBJECT_PROCEDURE => Some(TenantAdmin),
        AUDIT_SERVICE_LIST_AUDIT_ENTRIES_PROCEDURE => Some(Caller),
        DIRECTORY_SERVICE_APPLY_DIRECTORY_CHANGES_PROCEDURE
        | DIRECTORY_SERVICE_REPLACE_DIRECTORY_GROUP_MEMBERS_PROCEDURE => Some(DirectorySync),
        _ => None,
    }
}

/// Latchkey ConnectRPC Server (`server/server.go`).
#[derive(Clone)]
pub struct Server {
    store: Arc<dyn Store>,
    snapshots: Arc<Holder>,
    auth: Arc<dyn Authenticator>,
    authority: Arc<Authority>,
    jit: JitSaver,
}

impl Server {
    pub fn new(
        store: Arc<dyn Store>,
        snapshots: Arc<Holder>,
        auth: Arc<dyn Authenticator>,
        authority: Authority,
    ) -> Self {
        let jit = JitSaver::new(Arc::clone(&store), Arc::clone(&snapshots));
        Self {
            store,
            snapshots,
            auth,
            authority: Arc::new(authority),
            jit,
        }
    }

    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    pub fn snapshots(&self) -> &Arc<Holder> {
        &self.snapshots
    }

    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Creates an in-process `Local` handle bound to a pre-verified `Caller`.
    pub fn as_caller(&self, caller: Caller) -> Local {
        Local {
            server: self.clone(),
            caller,
        }
    }

    /// Builds an `axum::Router` mounting all procedures under both their split service paths
    /// (`/latchkey.v1.<Service>/<Method>`) and unified `/latchkey.v1.LatchkeyService/<Method>` paths.
    pub fn router(&self) -> Router {
        let mut r = Router::new();
        for &proc_path in ALL_PROCEDURES {
            r = r.route(proc_path, post(handle_connect_post));
            if let Some((_, method)) = proc_path.rsplit_once('/') {
                let unified_path = format!("/latchkey.v1.LatchkeyService/{method}");
                r = r.route(&unified_path, post(handle_connect_post));
            }
        }
        r.with_state(self.clone())
    }

    // ========================================================================
    // Request Authorization & Tenant Resolution (`server/authorize.go`)
    // ========================================================================

    pub async fn authorize_procedure(
        &self,
        caller: &Caller,
        procedure: &str,
        req_tenant: &str,
        domain_target: &str,
    ) -> Result<(), ConnectError> {
        let Some(level) = rule_for_procedure(procedure) else {
            return Err(ConnectError::new(
                ConnectCode::Unimplemented,
                format!("unknown procedure {procedure}"),
            ));
        };

        self.observe_caller(caller);

        match level {
            AccessLevel::Caller => Ok(()),
            AccessLevel::Services => {
                if caller.subject.r#type != SubjectType::Service {
                    return Err(ConnectError::new(
                        ConnectCode::PermissionDenied,
                        format!("{procedure} is only for service principals"),
                    ));
                }
                Ok(())
            }
            AccessLevel::DomainOwner => {
                let domain = if matches!(
                    procedure,
                    BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE
                        | DOMAIN_SERVICE_RETIRE_KIND_PROCEDURE
                        | DOMAIN_SERVICE_RESTORE_KIND_PROCEDURE
                ) {
                    domain_target
                        .split_once('.')
                        .map_or(domain_target, |(d, _)| d)
                } else {
                    domain_target
                };
                if domain.is_empty() {
                    return Err(ConnectError::new(
                        ConnectCode::InvalidArgument,
                        "domain is required",
                    ));
                }
                let configured_owner = self.authority.domain_owners.get(domain).cloned();
                let owner = match configured_owner {
                    Some(o) => Some(o),
                    None => {
                        let (owners, _) = self
                            .store
                            .domain_owners()
                            .await
                            .map_err(|e| e.to_connect_error())?;
                        owners.get(domain).cloned()
                    }
                };
                match owner {
                    Some(o) if o == caller.subject => Ok(()),
                    _ => Err(ConnectError::new(
                        ConnectCode::PermissionDenied,
                        format!("{} does not own domain {domain:?}", caller.subject),
                    )),
                }
            }
            AccessLevel::DirectorySync => {
                if !self.authority.directory_syncers.contains(&caller.subject) {
                    return Err(ConnectError::new(
                        ConnectCode::PermissionDenied,
                        format!("{} is not a configured directory syncer", caller.subject),
                    ));
                }
                Ok(())
            }
            AccessLevel::Provisioner => {
                if !self.authority.tenant_provisioners.contains(&caller.subject) {
                    return Err(ConnectError::new(
                        ConnectCode::PermissionDenied,
                        format!("{} is not a configured tenant provisioner", caller.subject),
                    ));
                }
                Ok(())
            }
            AccessLevel::InstanceViewer => {
                if !self
                    .authority
                    .instance_audit_viewers
                    .contains(&caller.subject)
                {
                    return Err(ConnectError::new(
                        ConnectCode::PermissionDenied,
                        format!(
                            "{} is not a configured instance audit viewer",
                            caller.subject
                        ),
                    ));
                }
                Ok(())
            }
            AccessLevel::TenantMember => {
                let tenant = self.resolve_tenant(caller, req_tenant)?;
                self.check_admits(&tenant, &caller.subject).await
            }
            AccessLevel::TenantAdmin => {
                let tenant = self.resolve_tenant(caller, req_tenant)?;
                let (ok, rev) = self
                    .store
                    .is_admin(&tenant, &caller.subject)
                    .await
                    .map_err(|e| e.to_connect_error())?;
                if !ok {
                    let _ = self
                        .snapshots
                        .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
                        .await;
                    return Err(ConnectError::new(
                        ConnectCode::PermissionDenied,
                        format!("{} is not an Admin of tenant {tenant}", caller.subject),
                    ));
                }
                Ok(())
            }
        }
    }

    fn observe_caller(&self, caller: &Caller) {
        if !caller.tenant.is_empty() && caller.subject.r#type == SubjectType::User {
            self.jit.observe(&caller.tenant, &caller.subject);
        }
    }

    fn resolve_tenant(&self, caller: &Caller, req_tenant: &str) -> Result<String, ConnectError> {
        if !caller.tenant.is_empty() {
            if !req_tenant.is_empty() && req_tenant != caller.tenant {
                return Err(ConnectError::new(
                    ConnectCode::PermissionDenied,
                    format!(
                        "caller is scoped to tenant {:?}, cannot access {:?}",
                        caller.tenant, req_tenant
                    ),
                ));
            }
            if !valid_tenant_id(&caller.tenant) {
                return Err(ConnectError::new(
                    ConnectCode::NotFound,
                    format!("tenant {:?} is not provisioned", caller.tenant),
                ));
            }
            return Ok(caller.tenant.clone());
        }
        if req_tenant.is_empty() {
            return Err(ConnectError::new(
                ConnectCode::InvalidArgument,
                "tenant is required",
            ));
        }
        if !valid_tenant_id(req_tenant) {
            return Err(ConnectError::new(
                ConnectCode::NotFound,
                format!("tenant {req_tenant:?} is not provisioned"),
            ));
        }
        Ok(req_tenant.to_string())
    }

    async fn check_admits(
        &self,
        tenant: &str,
        subject: &EngineSubject,
    ) -> Result<(), ConnectError> {
        let snap = self.snapshot_with_tenant(tenant).await?;
        if snap.admits(tenant, subject) {
            return Ok(());
        }
        self.snapshots
            .reload_tenant(tenant)
            .await
            .map_err(map_snapshot_err)?;
        let refreshed = self
            .snapshots
            .current()
            .ok_or_else(|| ConnectError::new(ConnectCode::Internal, "snapshot not loaded"))?;
        if refreshed.admits(tenant, subject) {
            return Ok(());
        }
        Err(ConnectError::new(
            ConnectCode::PermissionDenied,
            format!("{subject} is not an active member of tenant {tenant}"),
        ))
    }

    async fn snapshot_with_tenant(
        &self,
        tenant: &str,
    ) -> Result<Arc<latchkey_engine::Snapshot>, ConnectError> {
        if !valid_tenant_id(tenant) {
            return Err(ConnectError::new(
                ConnectCode::NotFound,
                format!("tenant {tenant:?} is not provisioned"),
            ));
        }
        if let Some(snap) = self.snapshots.current()
            && snap.tenants.contains_key(tenant)
        {
            return Ok(snap);
        }
        self.snapshots
            .reload_tenant(tenant)
            .await
            .map_err(map_snapshot_err)?;
        self.snapshots
            .current()
            .ok_or_else(|| ConnectError::new(ConnectCode::Internal, "snapshot not loaded"))
    }

    fn actor_from_caller(caller: &Caller) -> Actor {
        Actor {
            id: caller.subject.to_string(),
            impersonator: caller
                .impersonator
                .as_ref()
                .map_or_else(String::new, ToString::to_string),
        }
    }

    // ========================================================================
    // 1. AuthorizationService Handlers
    // ========================================================================

    pub async fn check(
        &self,
        caller: &Caller,
        req: CheckRequest,
    ) -> Result<CheckResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            AUTHORIZATION_SERVICE_CHECK_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        self.eval_single_check(caller, &req).await
    }

    async fn eval_single_check(
        &self,
        caller: &Caller,
        req: &CheckRequest,
    ) -> Result<CheckResponse, ConnectError> {
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let subject = parse_proto_subject(req.subject.as_ref())?;
        if subject.r#type == SubjectType::User {
            self.jit.observe(&tenant, &subject);
        }
        let action = Action::from_proto(req.action)
            .ok_or_else(|| ConnectError::new(ConnectCode::InvalidArgument, "invalid action"))?;
        let mut snap = self.snapshot_with_tenant(&tenant).await?;
        if (req.min_revision > 0 || req.min_instance_revision > 0)
            && let Ok(updated) = self
                .snapshots
                .at_least(
                    &tenant,
                    req.min_revision,
                    req.min_instance_revision,
                    AT_LEAST_TIMEOUT,
                )
                .await
        {
            snap = updated;
        }
        let mut actor_subj = None;
        if let Some(actor_proto) = req.actor.as_ref()
            && (!actor_proto.id.is_empty()
                || actor_proto.r#type != latchkey_proto::SubjectType::Unspecified)
        {
            let parsed_actor = parse_proto_subject(Some(actor_proto))?;
            if !snap.is_admin(&tenant, &parsed_actor) {
                let rev = snap.tenants.get(&tenant).map_or(0, |t| t.revision);
                return Ok(CheckResponse {
                    allowed: false,
                    revision: rev,
                    binding_id: String::new(),
                    reason: latchkey_proto::DenyReason::ImpersonationNotAllowed,
                    instance_revision: snap.instance_revision,
                });
            }
            actor_subj = Some(parsed_actor);
        }
        let engine_req = EngineRequest {
            tenant,
            subject,
            kind: req.kind.clone(),
            action,
            resource_id: req.resource_id.clone(),
            actor: actor_subj,
        };
        let dec = match snap.check(&engine_req) {
            Ok(d) => d,
            Err(EngineError::UnknownKind(_)) => {
                self.snapshots
                    .reload_kinds()
                    .await
                    .map_err(map_snapshot_err)?;
                snap = self.snapshots.current().ok_or_else(|| {
                    ConnectError::new(ConnectCode::Internal, "snapshot not loaded")
                })?;
                snap.check(&engine_req).map_err(map_engine_err)?
            }
            Err(e) => return Err(map_engine_err(e)),
        };
        Ok(CheckResponse {
            allowed: dec.allowed,
            revision: dec.revision,
            binding_id: dec.binding_id,
            reason: dec.reason.to_proto(),
            instance_revision: snap.instance_revision,
        })
    }

    pub async fn check_batch(
        &self,
        caller: &Caller,
        req: CheckBatchRequest,
    ) -> Result<CheckBatchResponse, ConnectError> {
        self.authorize_procedure(caller, AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE, "", "")
            .await?;
        if req.checks.len() > MAX_BATCH_CHECKS {
            return Err(ConnectError::new(
                ConnectCode::InvalidArgument,
                format!("batch exceeds {MAX_BATCH_CHECKS} items"),
            ));
        }
        let mut results = Vec::with_capacity(req.checks.len());
        let mut last_rev = 0u64;
        let mut last_inst_rev = 0u64;
        for c in &req.checks {
            let r = self.eval_single_check(caller, c).await?;
            last_rev = r.revision;
            last_inst_rev = r.instance_revision;
            results.push(r);
        }
        Ok(CheckBatchResponse {
            results,
            revision: last_rev,
            instance_revision: last_inst_rev,
        })
    }

    pub async fn explain_access(
        &self,
        caller: &Caller,
        req: ExplainAccessRequest,
    ) -> Result<ExplainAccessResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            AUTHORIZATION_SERVICE_EXPLAIN_ACCESS_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let target = match req.subject.as_ref() {
            Some(s) if !s.id.is_empty() || s.r#type != latchkey_proto::SubjectType::Unspecified => {
                parse_proto_subject(Some(s))?
            }
            _ => caller.subject.clone(),
        };
        if target != caller.subject {
            self.authorize_procedure(caller, ROLE_SERVICE_CREATE_ROLE_PROCEDURE, &tenant, "")
                .await?;
        } else {
            self.check_admits(&tenant, &caller.subject).await?;
        }
        let mut snap = self.snapshot_with_tenant(&tenant).await?;
        if !req.kind.is_empty() && !snap.kinds.contains_key(&req.kind) {
            self.snapshots
                .reload_kinds()
                .await
                .map_err(map_snapshot_err)?;
            snap = self
                .snapshots
                .current()
                .ok_or_else(|| ConnectError::new(ConnectCode::Internal, "snapshot not loaded"))?;
        }
        let exp = snap.explain(&tenant, &target).map_err(map_engine_err)?;
        let decision = if !req.kind.is_empty()
            && let Some(act) = Action::from_proto(req.action)
        {
            let d = snap
                .check(&EngineRequest {
                    tenant: tenant.clone(),
                    subject: target.clone(),
                    kind: req.kind.clone(),
                    action: act,
                    resource_id: req.resource_id.clone(),
                    actor: None,
                })
                .map_err(map_engine_err)?;
            Some(CheckResponse {
                allowed: d.allowed,
                revision: d.revision,
                binding_id: d.binding_id,
                reason: d.reason.to_proto(),
                instance_revision: snap.instance_revision,
            })
        } else {
            None
        };
        Ok(ExplainAccessResponse {
            subject_known: exp.known,
            subject: Some(latchkey_proto::SubjectRecord {
                subject: Some(target.to_proto()),
                source: latchkey_proto::SubjectSource::Manual,
                active: exp.active,
                display_name: String::new(),
                email: String::new(),
            }),
            group_ids: exp.group_ids,
            bindings: exp
                .bindings
                .into_iter()
                .map(|eb| ProtoEffectiveBinding {
                    binding: Some(ProtoBinding {
                        id: eb.binding.id.clone(),
                        role: eb.role.name,
                        member: Some(engine_binding_member_proto(&eb.binding)),
                        scope: Some(binding_scope_proto(
                            &eb.binding.kind,
                            &eb.binding.resource_id,
                        )),
                        created_by: String::new(),
                        created_at: None,
                    }),
                    via_group_id: eb.via_group_id,
                })
                .collect(),
            decision,
            revision: exp.revision,
            instance_revision: exp.instance_revision,
        })
    }

    pub async fn purge_resource(
        &self,
        caller: &Caller,
        req: PurgeResourceRequest,
    ) -> Result<PurgeResourceResponse, ConnectError> {
        if req.kind.is_empty() || req.resource_id.is_empty() {
            return Err(ConnectError::new(
                ConnectCode::InvalidArgument,
                "kind and resource_id are required",
            ));
        }
        self.authorize_procedure(
            caller,
            BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE,
            &req.tenant,
            &req.kind,
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let actor = Self::actor_from_caller(caller);
        let (_, rev) = self
            .store
            .purge_resource(
                &tenant,
                &caller.subject,
                &req.kind,
                &req.resource_id,
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(PurgeResourceResponse { revision: rev })
    }

    // ========================================================================
    // 2. DomainService Handlers
    // ========================================================================

    pub async fn register_domain(
        &self,
        caller: &Caller,
        req: RegisterDomainRequest,
    ) -> Result<RegisterDomainResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE,
            "",
            &req.domain,
        )
        .await?;
        let mut kinds = Vec::with_capacity(req.kinds.len());
        for pk in req.kinds {
            let mut actions = Vec::with_capacity(pk.actions.len());
            for raw_act in pk.actions {
                let a = Action::from_proto(raw_act).ok_or_else(|| {
                    ConnectError::new(
                        ConnectCode::InvalidArgument,
                        format!("kind {:?} has invalid action {raw_act}", pk.name),
                    )
                })?;
                actions.push(a);
            }
            kinds.push(EngineKind {
                name: pk.name,
                actions,
                admin_only: pk.admin_only,
                resource_scoped: pk.resource_scoped,
                parent_kind: pk.parent_kind,
                retired: pk.retired,
                display_name: pk.display_name,
            });
        }
        let mut retired_actions: BTreeMap<String, Vec<Action>> = BTreeMap::new();
        for (kind_name, al) in req.retired_actions {
            if kind_name.is_empty() {
                return Err(ConnectError::new(
                    ConnectCode::InvalidArgument,
                    "retired_actions entry needs a kind",
                ));
            }
            let mut acts = Vec::with_capacity(al.actions.len());
            for raw_act in al.actions {
                let a = Action::from_proto(raw_act).ok_or_else(|| {
                    ConnectError::new(
                        ConnectCode::InvalidArgument,
                        format!("retired_actions for {kind_name:?} has invalid action"),
                    )
                })?;
                acts.push(a);
            }
            retired_actions.entry(kind_name).or_default().extend(acts);
        }
        let actor = Self::actor_from_caller(caller);
        let outcome = self
            .store
            .register_domain(
                &DomainSpec {
                    name: req.domain,
                    version: req.version,
                    kinds,
                    retired_kinds: req.retired_kinds,
                    retired_actions,
                    display_name: req.display_name,
                    logo_url: req.logo_url,
                },
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        if outcome.changed {
            let _ = self.snapshots.reload_kinds().await;
        }
        let changes = outcome
            .changes
            .into_iter()
            .map(|c| DomainChange {
                operation: c.operation,
                before: c.before.and_then(|b| serde_json::from_slice(&b).ok()),
                after: c.after.and_then(|a| serde_json::from_slice(&a).ok()),
            })
            .collect();
        Ok(RegisterDomainResponse {
            changed: outcome.changed,
            newest_version: outcome.newest_version,
            instance_revision: outcome.instance_revision,
            changes,
        })
    }

    pub async fn list_domains(
        &self,
        caller: &Caller,
        req: ListDomainsRequest,
    ) -> Result<ListDomainsResponse, ConnectError> {
        self.authorize_procedure(caller, DOMAIN_SERVICE_LIST_DOMAINS_PROCEDURE, "", "")
            .await?;
        let (domains, inst_rev) = self
            .store
            .list_domains()
            .await
            .map_err(|e| e.to_connect_error())?;
        let proto_domains: Vec<ProtoDomain> = domains
            .into_iter()
            .map(|d| ProtoDomain {
                name: d.name,
                display_name: d.display_name,
                logo_url: d.logo_url,
                has_unknown_fields: false,
            })
            .collect();
        let (paged, page_resp) = slice_page(&proto_domains, req.pagination.as_ref())?;
        Ok(ListDomainsResponse {
            domains: paged,
            pagination: Some(page_resp),
            instance_revision: inst_rev,
        })
    }

    pub async fn list_kinds(
        &self,
        caller: &Caller,
        req: ListKindsRequest,
    ) -> Result<ListKindsResponse, ConnectError> {
        self.authorize_procedure(caller, DOMAIN_SERVICE_LIST_KINDS_PROCEDURE, "", "")
            .await?;
        let snap = self
            .snapshots
            .current()
            .ok_or_else(|| ConnectError::new(ConnectCode::Internal, "snapshot not loaded"))?;
        let prefix = if req.domain.is_empty() {
            String::new()
        } else {
            format!("{}.", req.domain)
        };
        let mut items: Vec<ProtoKind> = snap
            .kinds
            .values()
            .filter(|k| (req.include_retired || !k.retired) && k.name.starts_with(&prefix))
            .map(EngineKind::to_proto)
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        let (paged, page_resp) = slice_page(&items, req.pagination.as_ref())?;
        Ok(ListKindsResponse {
            kinds: paged,
            pagination: Some(page_resp),
            instance_revision: snap.instance_revision,
        })
    }

    pub async fn retire_kind(
        &self,
        caller: &Caller,
        req: RetireKindRequest,
    ) -> Result<RetireKindResponse, ConnectError> {
        self.authorize_procedure(caller, DOMAIN_SERVICE_RETIRE_KIND_PROCEDURE, "", &req.kind)
            .await?;
        let actor = Self::actor_from_caller(caller);
        let rev = self
            .store
            .set_kind_retired(&req.kind, true, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self.snapshots.reload_kinds().await;
        Ok(RetireKindResponse {
            instance_revision: rev,
        })
    }

    pub async fn restore_kind(
        &self,
        caller: &Caller,
        req: RestoreKindRequest,
    ) -> Result<RestoreKindResponse, ConnectError> {
        self.authorize_procedure(caller, DOMAIN_SERVICE_RESTORE_KIND_PROCEDURE, "", &req.kind)
            .await?;
        let actor = Self::actor_from_caller(caller);
        let rev = self
            .store
            .set_kind_retired(&req.kind, false, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self.snapshots.reload_kinds().await;
        Ok(RestoreKindResponse {
            instance_revision: rev,
        })
    }

    // ========================================================================
    // 3. TenantService Handlers
    // ========================================================================

    pub async fn ensure_tenant(
        &self,
        caller: &Caller,
        req: EnsureTenantRequest,
    ) -> Result<EnsureTenantResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            TENANT_SERVICE_ENSURE_TENANT_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let first_admin = match req.first_admin.as_ref() {
            Some(s) if !s.id.is_empty() || s.r#type != latchkey_proto::SubjectType::Unspecified => {
                Some(parse_proto_subject(Some(s))?)
            }
            _ => None,
        };
        let actor = Self::actor_from_caller(caller);
        let (created, mut rev) = self
            .store
            .ensure_tenant(&req.tenant, first_admin.as_ref(), &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let mut admin_bound = created && first_admin.is_some();
        if !created && let Some(admin) = first_admin.as_ref() {
            let (bound, r2) = self
                .store
                .ensure_admin(&req.tenant, admin, &actor)
                .await
                .map_err(|e| e.to_connect_error())?;
            admin_bound = bound;
            rev = r2;
        }
        let _ = self
            .snapshots
            .at_least(&req.tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(EnsureTenantResponse {
            created,
            revision: rev,
            admin_bound,
        })
    }

    // ========================================================================
    // 4. RoleService Handlers
    // ========================================================================

    pub async fn create_role(
        &self,
        caller: &Caller,
        req: CreateRoleRequest,
    ) -> Result<CreateRoleResponse, ConnectError> {
        self.authorize_procedure(caller, ROLE_SERVICE_CREATE_ROLE_PROCEDURE, &req.tenant, "")
            .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let perms = parse_proto_permissions(&req.permissions)?;
        let actor = Self::actor_from_caller(caller);
        let (role, rev) = self
            .store
            .create_role(
                &tenant,
                &RoleSpec {
                    name: req.name,
                    description: req.description,
                    permissions: perms,
                },
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(CreateRoleResponse {
            role: Some(role_to_proto(&role)),
            revision: rev,
        })
    }

    pub async fn update_role(
        &self,
        caller: &Caller,
        req: UpdateRoleRequest,
    ) -> Result<UpdateRoleResponse, ConnectError> {
        self.authorize_procedure(caller, ROLE_SERVICE_UPDATE_ROLE_PROCEDURE, &req.tenant, "")
            .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let perms = parse_proto_permissions(&req.permissions)?;
        let actor = Self::actor_from_caller(caller);
        let (role, rev) = self
            .store
            .update_role(
                &tenant,
                &req.role,
                &RoleSpec {
                    name: req.role.clone(),
                    description: req.description,
                    permissions: perms,
                },
                &req.etag,
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(UpdateRoleResponse {
            role: Some(role_to_proto(&role)),
            revision: rev,
        })
    }

    pub async fn delete_role(
        &self,
        caller: &Caller,
        req: DeleteRoleRequest,
    ) -> Result<DeleteRoleResponse, ConnectError> {
        self.authorize_procedure(caller, ROLE_SERVICE_DELETE_ROLE_PROCEDURE, &req.tenant, "")
            .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let actor = Self::actor_from_caller(caller);
        let rev = self
            .store
            .delete_role(&tenant, &req.role, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(DeleteRoleResponse { revision: rev })
    }

    pub async fn get_role(
        &self,
        caller: &Caller,
        req: GetRoleRequest,
    ) -> Result<GetRoleResponse, ConnectError> {
        self.authorize_procedure(caller, ROLE_SERVICE_GET_ROLE_PROCEDURE, &req.tenant, "")
            .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let (role, rev) = self
            .store
            .get_role(&tenant, &req.role)
            .await
            .map_err(|e| e.to_connect_error())?;
        Ok(GetRoleResponse {
            role: Some(role_to_proto(&role)),
            revision: rev,
        })
    }

    pub async fn list_roles(
        &self,
        caller: &Caller,
        req: ListRolesRequest,
    ) -> Result<ListRolesResponse, ConnectError> {
        self.authorize_procedure(caller, ROLE_SERVICE_LIST_ROLES_PROCEDURE, &req.tenant, "")
            .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let p = page_of(req.pagination.as_ref())?;
        let (roles, total, rev) = self
            .store
            .list_roles(&tenant, p)
            .await
            .map_err(|e| e.to_connect_error())?;
        let count = roles.len();
        Ok(ListRolesResponse {
            roles: roles.iter().map(role_to_proto).collect(),
            pagination: Some(page_response(p, count, total)),
            revision: rev,
        })
    }

    // ========================================================================
    // 5. BindingService Handlers
    // ========================================================================

    pub async fn create_binding(
        &self,
        caller: &Caller,
        req: CreateBindingRequest,
    ) -> Result<CreateBindingResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            BINDING_SERVICE_CREATE_BINDING_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let (member_type, member_id) = parse_binding_member(req.member.as_ref())?;
        let (kind, resource_id) = parse_scope(req.scope.as_ref())?;
        let actor = Self::actor_from_caller(caller);
        let (binding, rev) = self
            .store
            .create_binding(
                &tenant,
                &BindingSpec {
                    role: req.role,
                    member_type,
                    member_id,
                    kind,
                    resource_id,
                },
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(CreateBindingResponse {
            binding: Some(binding_to_proto(&binding)),
            revision: rev,
        })
    }

    pub async fn delete_binding(
        &self,
        caller: &Caller,
        req: DeleteBindingRequest,
    ) -> Result<DeleteBindingResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            BINDING_SERVICE_DELETE_BINDING_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let actor = Self::actor_from_caller(caller);
        let rev = self
            .store
            .delete_binding(&tenant, &req.binding_id, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(DeleteBindingResponse { revision: rev })
    }

    pub async fn list_bindings(
        &self,
        caller: &Caller,
        req: ListBindingsRequest,
    ) -> Result<ListBindingsResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            BINDING_SERVICE_LIST_BINDINGS_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let p = page_of(req.pagination.as_ref())?;
        let mut filter = BindingFilter {
            role: req.role,
            ..Default::default()
        };
        if let Some(m) = req.member.as_ref()
            && m.member.is_some()
        {
            let (mt, mid) = parse_binding_member(Some(m))?;
            filter.member_type = Some(mt);
            filter.member_id = mid;
        }
        if let Some(sc) = req.scope.as_ref() {
            match &sc.scope {
                Some(ScopeVariant::Tenant) => {
                    filter.tenant_scope = true;
                }
                Some(ScopeVariant::Resource(r)) => {
                    if r.kind.is_empty() || r.id.is_empty() {
                        return Err(ConnectError::new(
                            ConnectCode::InvalidArgument,
                            "resource scope filter needs kind and id",
                        ));
                    }
                    filter.kind = r.kind.clone();
                    filter.resource_id = r.id.clone();
                }
                None => {}
            }
        }
        let (bindings, total, rev) = self
            .store
            .list_bindings(&tenant, &filter, p)
            .await
            .map_err(|e| e.to_connect_error())?;
        let count = bindings.len();
        Ok(ListBindingsResponse {
            bindings: bindings.iter().map(binding_to_proto).collect(),
            pagination: Some(page_response(p, count, total)),
            revision: rev,
        })
    }

    // ========================================================================
    // 6. GroupService Handlers
    // ========================================================================

    pub async fn create_group(
        &self,
        caller: &Caller,
        req: CreateGroupRequest,
    ) -> Result<CreateGroupResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            GROUP_SERVICE_CREATE_GROUP_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let actor = Self::actor_from_caller(caller);
        let (grp, rev) = self
            .store
            .create_group(&tenant, &req.name, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(CreateGroupResponse {
            group: Some(group_to_proto(&grp)),
            revision: rev,
        })
    }

    pub async fn update_group(
        &self,
        caller: &Caller,
        req: UpdateGroupRequest,
    ) -> Result<UpdateGroupResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            GROUP_SERVICE_UPDATE_GROUP_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let actor = Self::actor_from_caller(caller);
        let (grp, rev) = self
            .store
            .rename_group(&tenant, &req.group_id, &req.name, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(UpdateGroupResponse {
            group: Some(group_to_proto(&grp)),
            revision: rev,
        })
    }

    pub async fn delete_group(
        &self,
        caller: &Caller,
        req: DeleteGroupRequest,
    ) -> Result<DeleteGroupResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            GROUP_SERVICE_DELETE_GROUP_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let actor = Self::actor_from_caller(caller);
        let rev = self
            .store
            .delete_group(&tenant, &req.group_id, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(DeleteGroupResponse { revision: rev })
    }

    pub async fn list_groups(
        &self,
        caller: &Caller,
        req: ListGroupsRequest,
    ) -> Result<ListGroupsResponse, ConnectError> {
        self.authorize_procedure(caller, GROUP_SERVICE_LIST_GROUPS_PROCEDURE, &req.tenant, "")
            .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let p = page_of(req.pagination.as_ref())?;
        let (groups, total, rev) = self
            .store
            .list_groups(&tenant, &req.search, p)
            .await
            .map_err(|e| e.to_connect_error())?;
        let count = groups.len();
        Ok(ListGroupsResponse {
            groups: groups.iter().map(group_to_proto).collect(),
            pagination: Some(page_response(p, count, total)),
            revision: rev,
        })
    }

    pub async fn add_members(
        &self,
        caller: &Caller,
        req: AddMembersRequest,
    ) -> Result<AddMembersResponse, ConnectError> {
        self.authorize_procedure(caller, GROUP_SERVICE_ADD_MEMBERS_PROCEDURE, &req.tenant, "")
            .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let subjects = parse_proto_subjects(&req.subjects)?;
        let actor = Self::actor_from_caller(caller);
        let rev = self
            .store
            .add_members(&tenant, &req.group_id, &subjects, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(AddMembersResponse { revision: rev })
    }

    pub async fn remove_members(
        &self,
        caller: &Caller,
        req: RemoveMembersRequest,
    ) -> Result<RemoveMembersResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            GROUP_SERVICE_REMOVE_MEMBERS_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let subjects = parse_proto_subjects(&req.subjects)?;
        let actor = Self::actor_from_caller(caller);
        let rev = self
            .store
            .remove_members(&tenant, &req.group_id, &subjects, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(RemoveMembersResponse { revision: rev })
    }

    pub async fn list_members(
        &self,
        caller: &Caller,
        req: ListMembersRequest,
    ) -> Result<ListMembersResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            GROUP_SERVICE_LIST_MEMBERS_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let p = page_of(req.pagination.as_ref())?;
        let (members, total, rev) = self
            .store
            .list_members(&tenant, &req.group_id, p)
            .await
            .map_err(|e| e.to_connect_error())?;
        let count = members.len();
        Ok(ListMembersResponse {
            subjects: members.iter().map(EngineSubject::to_proto).collect(),
            pagination: Some(page_response(p, count, total)),
            revision: rev,
        })
    }

    // ========================================================================
    // 7. SubjectService Handlers
    // ========================================================================

    pub async fn add_subject(
        &self,
        caller: &Caller,
        req: AddSubjectRequest,
    ) -> Result<AddSubjectResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            SUBJECT_SERVICE_ADD_SUBJECT_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let subj = parse_proto_subject(req.subject.as_ref())?;
        let actor = Self::actor_from_caller(caller);
        let (stored, rev) = self
            .store
            .add_subject(
                &tenant,
                &SubjectSpec {
                    subject: subj,
                    display_name: req.display_name,
                    email: req.email,
                },
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(AddSubjectResponse {
            subject: Some(subject_to_proto(&stored)),
            revision: rev,
        })
    }

    pub async fn set_subject_active(
        &self,
        caller: &Caller,
        req: SetSubjectActiveRequest,
    ) -> Result<SetSubjectActiveResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let subj = parse_proto_subject(req.subject.as_ref())?;
        let actor = Self::actor_from_caller(caller);
        let (stored, rev) = self
            .store
            .set_subject_active(&tenant, &subj, req.active, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(SetSubjectActiveResponse {
            subject: Some(subject_to_proto(&stored)),
            revision: rev,
        })
    }

    pub async fn update_subject(
        &self,
        caller: &Caller,
        req: UpdateSubjectRequest,
    ) -> Result<UpdateSubjectResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            SUBJECT_SERVICE_UPDATE_SUBJECT_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let subj = parse_proto_subject(req.subject.as_ref())?;
        let actor = Self::actor_from_caller(caller);
        let (stored, rev) = self
            .store
            .update_subject(
                &tenant,
                &subj,
                req.display_name.as_deref(),
                req.email.as_deref(),
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(UpdateSubjectResponse {
            subject: Some(subject_to_proto(&stored)),
            revision: rev,
        })
    }

    pub async fn get_subject(
        &self,
        caller: &Caller,
        req: GetSubjectRequest,
    ) -> Result<GetSubjectResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            SUBJECT_SERVICE_GET_SUBJECT_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let subj = parse_proto_subject(req.subject.as_ref())?;
        let (stored, rev) = self
            .store
            .get_subject(&tenant, &subj)
            .await
            .map_err(|e| e.to_connect_error())?;
        Ok(GetSubjectResponse {
            subject: Some(subject_to_proto(&stored)),
            revision: rev,
        })
    }

    pub async fn list_subjects(
        &self,
        caller: &Caller,
        req: ListSubjectsRequest,
    ) -> Result<ListSubjectsResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            SUBJECT_SERVICE_LIST_SUBJECTS_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let p = page_of(req.pagination.as_ref())?;
        let (subjects, total, rev) = self
            .store
            .list_subjects(&tenant, &req.search, p)
            .await
            .map_err(|e| e.to_connect_error())?;
        let count = subjects.len();
        Ok(ListSubjectsResponse {
            subjects: subjects.iter().map(subject_to_proto).collect(),
            pagination: Some(page_response(p, count, total)),
            revision: rev,
        })
    }

    // ========================================================================
    // 8. DirectoryService Handlers
    // ========================================================================

    pub async fn apply_directory_changes(
        &self,
        caller: &Caller,
        req: ApplyDirectoryChangesRequest,
    ) -> Result<ApplyDirectoryChangesResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            DIRECTORY_SERVICE_APPLY_DIRECTORY_CHANGES_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let actor = Self::actor_from_caller(caller);
        let (applied, skipped, stale, rev) = self
            .store
            .apply_directory_changes(&tenant, &req.changes, &actor)
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(ApplyDirectoryChangesResponse {
            applied,
            skipped,
            stale,
            revision: rev,
        })
    }

    pub async fn replace_directory_group_members(
        &self,
        caller: &Caller,
        req: ReplaceDirectoryGroupMembersRequest,
    ) -> Result<ReplaceDirectoryGroupMembersResponse, ConnectError> {
        self.authorize_procedure(
            caller,
            DIRECTORY_SERVICE_REPLACE_DIRECTORY_GROUP_MEMBERS_PROCEDURE,
            &req.tenant,
            "",
        )
        .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let subjects = parse_proto_subjects(&req.subjects)?;
        let actor = Self::actor_from_caller(caller);
        let (added, removed, stale, rev) = self
            .store
            .replace_directory_group_members(
                &tenant,
                &req.group_external_id,
                &subjects,
                req.source_version,
                &actor,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let _ = self
            .snapshots
            .at_least(&tenant, rev, 0, AT_LEAST_TIMEOUT)
            .await;
        Ok(ReplaceDirectoryGroupMembersResponse {
            added,
            removed,
            stale,
            revision: rev,
        })
    }

    // ========================================================================
    // 9. AuditService Handlers
    // ========================================================================

    pub async fn list_audit_entries(
        &self,
        caller: &Caller,
        req: ListAuditEntriesRequest,
    ) -> Result<ListAuditEntriesResponse, ConnectError> {
        let p = page_of(req.pagination.as_ref())?;
        if req.tenant.is_empty() && caller.tenant.is_empty() {
            // Instance-level audit log
            if !self
                .authority
                .instance_audit_viewers
                .contains(&caller.subject)
            {
                return Err(ConnectError::new(
                    ConnectCode::PermissionDenied,
                    format!(
                        "{} is not a configured instance audit viewer",
                        caller.subject
                    ),
                ));
            }
            let (entries, total) = self
                .store
                .list_instance_audit(
                    &AuditFilter {
                        since: req.since,
                        actor: req.actor,
                        entity: req.entity,
                    },
                    p,
                )
                .await
                .map_err(|e| e.to_connect_error())?;
            let count = entries.len();
            return Ok(ListAuditEntriesResponse {
                entries: entries.iter().map(audit_to_proto).collect(),
                pagination: Some(page_response(p, count, total)),
            });
        }

        // Tenant-level audit log requires TenantAdmin
        self.authorize_procedure(caller, ROLE_SERVICE_CREATE_ROLE_PROCEDURE, &req.tenant, "")
            .await?;
        let tenant = self.resolve_tenant(caller, &req.tenant)?;
        let (entries, total) = self
            .store
            .list_audit(
                &tenant,
                &AuditFilter {
                    since: req.since,
                    actor: req.actor,
                    entity: req.entity,
                },
                p,
            )
            .await
            .map_err(|e| e.to_connect_error())?;
        let count = entries.len();
        Ok(ListAuditEntriesResponse {
            entries: entries.iter().map(audit_to_proto).collect(),
            pagination: Some(page_response(p, count, total)),
        })
    }
}

/// In-process handle bound to a verified `Caller` (`server/local.go`).
#[derive(Clone)]
pub struct Local {
    server: Server,
    caller: Caller,
}

impl Local {
    pub fn caller(&self) -> &Caller {
        &self.caller
    }

    pub async fn check(&self, req: CheckRequest) -> Result<CheckResponse, ConnectError> {
        self.server.check(&self.caller, req).await
    }

    pub async fn check_batch(
        &self,
        req: CheckBatchRequest,
    ) -> Result<CheckBatchResponse, ConnectError> {
        self.server.check_batch(&self.caller, req).await
    }

    pub async fn explain_access(
        &self,
        req: ExplainAccessRequest,
    ) -> Result<ExplainAccessResponse, ConnectError> {
        self.server.explain_access(&self.caller, req).await
    }

    pub async fn purge_resource(
        &self,
        req: PurgeResourceRequest,
    ) -> Result<PurgeResourceResponse, ConnectError> {
        self.server.purge_resource(&self.caller, req).await
    }

    pub async fn register_domain(
        &self,
        req: RegisterDomainRequest,
    ) -> Result<RegisterDomainResponse, ConnectError> {
        self.server.register_domain(&self.caller, req).await
    }

    pub async fn list_domains(
        &self,
        req: ListDomainsRequest,
    ) -> Result<ListDomainsResponse, ConnectError> {
        self.server.list_domains(&self.caller, req).await
    }

    pub async fn list_kinds(
        &self,
        req: ListKindsRequest,
    ) -> Result<ListKindsResponse, ConnectError> {
        self.server.list_kinds(&self.caller, req).await
    }

    pub async fn retire_kind(
        &self,
        req: RetireKindRequest,
    ) -> Result<RetireKindResponse, ConnectError> {
        self.server.retire_kind(&self.caller, req).await
    }

    pub async fn restore_kind(
        &self,
        req: RestoreKindRequest,
    ) -> Result<RestoreKindResponse, ConnectError> {
        self.server.restore_kind(&self.caller, req).await
    }

    pub async fn ensure_tenant(
        &self,
        req: EnsureTenantRequest,
    ) -> Result<EnsureTenantResponse, ConnectError> {
        self.server.ensure_tenant(&self.caller, req).await
    }

    pub async fn create_role(
        &self,
        req: CreateRoleRequest,
    ) -> Result<CreateRoleResponse, ConnectError> {
        self.server.create_role(&self.caller, req).await
    }

    pub async fn update_role(
        &self,
        req: UpdateRoleRequest,
    ) -> Result<UpdateRoleResponse, ConnectError> {
        self.server.update_role(&self.caller, req).await
    }

    pub async fn delete_role(
        &self,
        req: DeleteRoleRequest,
    ) -> Result<DeleteRoleResponse, ConnectError> {
        self.server.delete_role(&self.caller, req).await
    }

    pub async fn get_role(&self, req: GetRoleRequest) -> Result<GetRoleResponse, ConnectError> {
        self.server.get_role(&self.caller, req).await
    }

    pub async fn list_roles(
        &self,
        req: ListRolesRequest,
    ) -> Result<ListRolesResponse, ConnectError> {
        self.server.list_roles(&self.caller, req).await
    }

    pub async fn create_binding(
        &self,
        req: CreateBindingRequest,
    ) -> Result<CreateBindingResponse, ConnectError> {
        self.server.create_binding(&self.caller, req).await
    }

    pub async fn delete_binding(
        &self,
        req: DeleteBindingRequest,
    ) -> Result<DeleteBindingResponse, ConnectError> {
        self.server.delete_binding(&self.caller, req).await
    }

    pub async fn list_bindings(
        &self,
        req: ListBindingsRequest,
    ) -> Result<ListBindingsResponse, ConnectError> {
        self.server.list_bindings(&self.caller, req).await
    }

    pub async fn create_group(
        &self,
        req: CreateGroupRequest,
    ) -> Result<CreateGroupResponse, ConnectError> {
        self.server.create_group(&self.caller, req).await
    }

    pub async fn update_group(
        &self,
        req: UpdateGroupRequest,
    ) -> Result<UpdateGroupResponse, ConnectError> {
        self.server.update_group(&self.caller, req).await
    }

    pub async fn delete_group(
        &self,
        req: DeleteGroupRequest,
    ) -> Result<DeleteGroupResponse, ConnectError> {
        self.server.delete_group(&self.caller, req).await
    }

    pub async fn list_groups(
        &self,
        req: ListGroupsRequest,
    ) -> Result<ListGroupsResponse, ConnectError> {
        self.server.list_groups(&self.caller, req).await
    }

    pub async fn add_members(
        &self,
        req: AddMembersRequest,
    ) -> Result<AddMembersResponse, ConnectError> {
        self.server.add_members(&self.caller, req).await
    }

    pub async fn remove_members(
        &self,
        req: RemoveMembersRequest,
    ) -> Result<RemoveMembersResponse, ConnectError> {
        self.server.remove_members(&self.caller, req).await
    }

    pub async fn list_members(
        &self,
        req: ListMembersRequest,
    ) -> Result<ListMembersResponse, ConnectError> {
        self.server.list_members(&self.caller, req).await
    }

    pub async fn add_subject(
        &self,
        req: AddSubjectRequest,
    ) -> Result<AddSubjectResponse, ConnectError> {
        self.server.add_subject(&self.caller, req).await
    }

    pub async fn set_subject_active(
        &self,
        req: SetSubjectActiveRequest,
    ) -> Result<SetSubjectActiveResponse, ConnectError> {
        self.server.set_subject_active(&self.caller, req).await
    }

    pub async fn update_subject(
        &self,
        req: UpdateSubjectRequest,
    ) -> Result<UpdateSubjectResponse, ConnectError> {
        self.server.update_subject(&self.caller, req).await
    }

    pub async fn get_subject(
        &self,
        req: GetSubjectRequest,
    ) -> Result<GetSubjectResponse, ConnectError> {
        self.server.get_subject(&self.caller, req).await
    }

    pub async fn list_subjects(
        &self,
        req: ListSubjectsRequest,
    ) -> Result<ListSubjectsResponse, ConnectError> {
        self.server.list_subjects(&self.caller, req).await
    }

    pub async fn apply_directory_changes(
        &self,
        req: ApplyDirectoryChangesRequest,
    ) -> Result<ApplyDirectoryChangesResponse, ConnectError> {
        self.server.apply_directory_changes(&self.caller, req).await
    }

    pub async fn replace_directory_group_members(
        &self,
        req: ReplaceDirectoryGroupMembersRequest,
    ) -> Result<ReplaceDirectoryGroupMembersResponse, ConnectError> {
        self.server
            .replace_directory_group_members(&self.caller, req)
            .await
    }

    pub async fn list_audit_entries(
        &self,
        req: ListAuditEntriesRequest,
    ) -> Result<ListAuditEntriesResponse, ConnectError> {
        self.server.list_audit_entries(&self.caller, req).await
    }
}

// ============================================================================
// ConnectRPC HTTP/JSON Dispatch
// ============================================================================

fn supported_connect_content_type(headers: &HeaderMap) -> bool {
    let Some(ct) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let media = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        media.as_str(),
        "application/json" | "application/connect+json" | "application/proto"
    )
}

fn decode_req<T: DeserializeOwned>(body: &[u8]) -> Result<T, ConnectError> {
    let slice = if body.is_empty() { b"{}" } else { body };
    serde_json::from_slice(slice)
        .map_err(|e| ConnectError::new(ConnectCode::InvalidArgument, format!("invalid json: {e}")))
}

fn encode_ok<T: Serialize>(resp: T) -> Response {
    let bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        bytes,
    )
        .into_response()
}

fn encode_err(err: ConnectError) -> Response {
    let status =
        StatusCode::from_u16(err.code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let bytes = serde_json::to_vec(&err).unwrap_or_else(|_| b"{}".to_vec());
    (status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response()
}

async fn handle_connect_post(
    State(server): State<Server>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !supported_connect_content_type(&headers) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    if body.len() > MAX_MESSAGE_BYTES {
        return encode_err(ConnectError::new(
            ConnectCode::ResourceExhausted,
            format!("request body exceeds {MAX_MESSAGE_BYTES} bytes"),
        ));
    }
    let procedure = normalize_procedure(uri.path());
    if !ALL_PROCEDURES.contains(&procedure) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let caller = match server.auth.authenticate(&headers).await {
        Ok(c) => c,
        Err(e) => return encode_err(e.to_connect_error()),
    };

    match dispatch_procedure(&server, &caller, procedure, &body).await {
        Ok(resp) => resp,
        Err(err) => encode_err(err),
    }
}

async fn dispatch_procedure(
    server: &Server,
    caller: &Caller,
    procedure: &str,
    body: &[u8],
) -> Result<Response, ConnectError> {
    match procedure {
        AUTHORIZATION_SERVICE_CHECK_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.check(caller, req).await?))
        }
        AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.check_batch(caller, req).await?))
        }
        AUTHORIZATION_SERVICE_EXPLAIN_ACCESS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.explain_access(caller, req).await?))
        }
        BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.purge_resource(caller, req).await?))
        }
        DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.register_domain(caller, req).await?))
        }
        DOMAIN_SERVICE_LIST_DOMAINS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.list_domains(caller, req).await?))
        }
        DOMAIN_SERVICE_LIST_KINDS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.list_kinds(caller, req).await?))
        }
        DOMAIN_SERVICE_RETIRE_KIND_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.retire_kind(caller, req).await?))
        }
        DOMAIN_SERVICE_RESTORE_KIND_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.restore_kind(caller, req).await?))
        }
        TENANT_SERVICE_ENSURE_TENANT_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.ensure_tenant(caller, req).await?))
        }
        ROLE_SERVICE_CREATE_ROLE_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.create_role(caller, req).await?))
        }
        ROLE_SERVICE_UPDATE_ROLE_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.update_role(caller, req).await?))
        }
        ROLE_SERVICE_DELETE_ROLE_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.delete_role(caller, req).await?))
        }
        ROLE_SERVICE_GET_ROLE_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.get_role(caller, req).await?))
        }
        ROLE_SERVICE_LIST_ROLES_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.list_roles(caller, req).await?))
        }
        BINDING_SERVICE_CREATE_BINDING_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.create_binding(caller, req).await?))
        }
        BINDING_SERVICE_DELETE_BINDING_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.delete_binding(caller, req).await?))
        }
        BINDING_SERVICE_LIST_BINDINGS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.list_bindings(caller, req).await?))
        }
        GROUP_SERVICE_CREATE_GROUP_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.create_group(caller, req).await?))
        }
        GROUP_SERVICE_UPDATE_GROUP_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.update_group(caller, req).await?))
        }
        GROUP_SERVICE_DELETE_GROUP_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.delete_group(caller, req).await?))
        }
        GROUP_SERVICE_LIST_GROUPS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.list_groups(caller, req).await?))
        }
        GROUP_SERVICE_ADD_MEMBERS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.add_members(caller, req).await?))
        }
        GROUP_SERVICE_REMOVE_MEMBERS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.remove_members(caller, req).await?))
        }
        GROUP_SERVICE_LIST_MEMBERS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.list_members(caller, req).await?))
        }
        SUBJECT_SERVICE_ADD_SUBJECT_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.add_subject(caller, req).await?))
        }
        SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.set_subject_active(caller, req).await?))
        }
        SUBJECT_SERVICE_UPDATE_SUBJECT_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.update_subject(caller, req).await?))
        }
        SUBJECT_SERVICE_GET_SUBJECT_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.get_subject(caller, req).await?))
        }
        SUBJECT_SERVICE_LIST_SUBJECTS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.list_subjects(caller, req).await?))
        }
        DIRECTORY_SERVICE_APPLY_DIRECTORY_CHANGES_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(
                server.apply_directory_changes(caller, req).await?,
            ))
        }
        DIRECTORY_SERVICE_REPLACE_DIRECTORY_GROUP_MEMBERS_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(
                server.replace_directory_group_members(caller, req).await?,
            ))
        }
        AUDIT_SERVICE_LIST_AUDIT_ENTRIES_PROCEDURE => {
            let req = decode_req(body)?;
            Ok(encode_ok(server.list_audit_entries(caller, req).await?))
        }
        _ => Err(ConnectError::new(
            ConnectCode::Unimplemented,
            format!("unknown procedure {procedure}"),
        )),
    }
}

// ============================================================================
// Proto Conversion Helpers
// ============================================================================

fn map_snapshot_err(err: SnapshotError) -> ConnectError {
    match err {
        SnapshotError::TenantNotProvisioned(t) => ConnectError::new(
            ConnectCode::NotFound,
            format!("tenant {t:?} not provisioned"),
        ),
        SnapshotError::NotLoaded | SnapshotError::Backend(_) => {
            ConnectError::new(ConnectCode::Internal, "internal error")
        }
    }
}

fn map_engine_err(err: EngineError) -> ConnectError {
    match err {
        EngineError::TenantNotProvisioned(t) => ConnectError::new(
            ConnectCode::NotFound,
            format!("tenant {t:?} not provisioned"),
        ),
        other => ConnectError::new(ConnectCode::InvalidArgument, other.to_string()),
    }
}

fn parse_proto_subject(s: Option<&ProtoSubject>) -> Result<EngineSubject, ConnectError> {
    let Some(s) = s else {
        return Err(ConnectError::new(
            ConnectCode::InvalidArgument,
            "subject is required",
        ));
    };
    EngineSubject::from_proto(s).map_err(|e| ConnectError::new(ConnectCode::InvalidArgument, e))
}

fn parse_proto_subjects(list: &[ProtoSubject]) -> Result<Vec<EngineSubject>, ConnectError> {
    let mut out = Vec::with_capacity(list.len());
    for s in list {
        out.push(parse_proto_subject(Some(s))?);
    }
    Ok(out)
}

fn parse_proto_permissions(list: &[ProtoPermission]) -> Result<Vec<Permission>, ConnectError> {
    let mut out = Vec::with_capacity(list.len());
    for p in list {
        let action = Action::from_proto(p.action)
            .ok_or_else(|| ConnectError::new(ConnectCode::InvalidArgument, "invalid action"))?;
        out.push(Permission {
            kind_pattern: p.kind_pattern.clone(),
            action,
        });
    }
    Ok(out)
}

fn parse_scope(scope: Option<&Scope>) -> Result<(String, String), ConnectError> {
    let Some(sc) = scope else {
        return Ok((String::new(), String::new()));
    };
    match &sc.scope {
        None | Some(ScopeVariant::Tenant) => Ok((String::new(), String::new())),
        Some(ScopeVariant::Resource(r)) => {
            if r.kind.is_empty() || r.id.is_empty() {
                return Err(ConnectError::new(
                    ConnectCode::InvalidArgument,
                    "resource scope requires both kind and id",
                ));
            }
            Ok((r.kind.clone(), r.id.clone()))
        }
    }
}

fn binding_scope_proto(kind: &str, resource_id: &str) -> Scope {
    if kind.is_empty() {
        Scope::tenant()
    } else {
        Scope::resource(kind, resource_id)
    }
}

fn engine_binding_member_proto(b: &latchkey_engine::Binding) -> Member {
    match b.member_type {
        MemberType::User => Member::subject(ProtoSubject::user(&b.member_id)),
        MemberType::Service => Member::subject(ProtoSubject::service(&b.member_id)),
        MemberType::Group => Member::group_id(&b.member_id),
    }
}

fn parse_binding_member(m: Option<&Member>) -> Result<(MemberType, String), ConnectError> {
    let Some(m) = m else {
        return Err(ConnectError::new(
            ConnectCode::InvalidArgument,
            "member is required",
        ));
    };
    match &m.member {
        Some(MemberVariant::Subject(s)) => {
            let subj = parse_proto_subject(Some(s))?;
            Ok((MemberType::from(subj.r#type), subj.id))
        }
        Some(MemberVariant::GroupId(gid)) => {
            if gid.is_empty() {
                return Err(ConnectError::new(
                    ConnectCode::InvalidArgument,
                    "group_id is required",
                ));
            }
            Ok((MemberType::Group, gid.clone()))
        }
        None => Err(ConnectError::new(
            ConnectCode::InvalidArgument,
            "member is required",
        )),
    }
}

fn role_to_proto(r: &StoreRole) -> ProtoRole {
    let builtin = r.builtin();
    ProtoRole {
        name: r.role.name.clone(),
        builtin,
        description: r.description.clone(),
        permissions: r
            .role
            .permissions
            .iter()
            .map(|p| ProtoPermission {
                kind_pattern: p.kind_pattern.clone(),
                action: p.action.to_proto(),
            })
            .collect(),
        etag: if builtin { String::new() } else { r.etag() },
    }
}

fn binding_to_proto(b: &StoreBinding) -> ProtoBinding {
    ProtoBinding {
        id: b.binding.id.clone(),
        role: b.role.clone(),
        member: Some(engine_binding_member_proto(&b.binding)),
        scope: Some(binding_scope_proto(&b.binding.kind, &b.binding.resource_id)),
        created_by: b.created_by.clone(),
        created_at: Some(b.created_at),
    }
}

fn group_to_proto(g: &StoreGroup) -> ProtoGroup {
    ProtoGroup {
        id: g.group.id.clone(),
        name: g.group.name.clone(),
        source: g.source.to_proto(),
        external_id: g.external_id.clone(),
    }
}

fn subject_to_proto(s: &StoreSubject) -> latchkey_proto::SubjectRecord {
    latchkey_proto::SubjectRecord {
        subject: Some(s.record.subject.to_proto()),
        source: s.source.to_proto(),
        active: s.record.active,
        display_name: s.display_name.clone(),
        email: s.email.clone(),
    }
}

fn audit_to_proto(e: &StoreAuditEntry) -> ProtoAuditEntry {
    ProtoAuditEntry {
        id: e.id.clone(),
        tenant: e.tenant.clone(),
        revision: e.revision,
        actor: e.actor.clone(),
        impersonator: e.impersonator.clone(),
        operation: e.operation.clone(),
        before: e
            .before
            .as_ref()
            .and_then(|b| serde_json::from_slice(b).ok()),
        after: e
            .after
            .as_ref()
            .and_then(|a| serde_json::from_slice(a).ok()),
        created_at: Some(e.created_at),
    }
}
