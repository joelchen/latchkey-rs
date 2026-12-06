//! Backend-agnostic transactional write, directory sync, and management read engine (`datastore/internal/write/*.go`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use async_trait::async_trait;
use uuid::Uuid;

use latchkey_engine::{
    ADMIN_ROLE_ID, Action, Binding as EngineBinding, Group as EngineGroup, Kind as EngineKind,
    MemberType, Permission, Role as EngineRole, Subject as EngineSubject,
    SubjectRecord as EngineSubjectRecord, SubjectType, VIEWER_ROLE_ID, builtin_roles,
    canonical_version, compare_versions, compile::valid_name_ident, valid_display_name,
    valid_logo_url,
};
use latchkey_proto::{DirectoryChange, DirectoryChangeVariant};

use crate::audit::{
    StoredDomain, binding_audit, domain_audit, group_audit, kind_audit, members_audit, purge_audit,
    role_audit, subject_audit,
};
use crate::policy::to_revision;
use crate::types::{
    Actor, AuditEntry, AuditFilter, Binding, BindingFilter, BindingSpec, Change, DatastoreError,
    DirectoryOutcome, DomainSpec, Group, GroupSource, Page, Role, RoleSpec, Subject, SubjectSource,
    SubjectSpec, ascii_lower, canonical_id, valid_tenant_id,
};

pub const EVERYONE: &str = "Everyone";
pub const MAX_AUDIT_SUBJECTS: usize = 1000;

#[derive(Debug, Clone)]
pub struct AuditInsert {
    pub tenant_id: String,
    pub revision: i64,
    pub actor: String,
    pub impersonator: String,
    pub operation: String,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct DirectorySubject {
    pub subject: Subject,
    pub version: i64,
}

#[derive(Debug, Clone)]
pub struct DirectoryGroup {
    pub group: Group,
    pub version: i64,
    pub deleted: bool,
    pub keep_deleted_at: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Membership {
    pub group_id: String,
    pub subject: EngineSubject,
}

/// Low-level transactional queries implemented by both `PostgresStore` and `SqliteStore`.
#[async_trait]
pub trait Queries: Send {
    // Revisions, audit, notification
    async fn lock_tenant(&mut self, tenant: &str) -> Result<Option<i64>, DatastoreError>;
    async fn bump_tenant(&mut self, tenant: &str) -> Result<i64, DatastoreError>;
    async fn insert_tenant(&mut self, tenant: &str) -> Result<bool, DatastoreError>;
    async fn lock_instance(&mut self) -> Result<i64, DatastoreError>;
    async fn bump_instance(&mut self) -> Result<i64, DatastoreError>;
    async fn insert_audits(&mut self, entries: &[AuditInsert]) -> Result<(), DatastoreError>;
    async fn notify(&mut self, payload: &str) -> Result<(), DatastoreError>;

    // Domains & kinds
    async fn get_domain(&mut self, name: &str) -> Result<Option<StoredDomain>, DatastoreError>;
    async fn upsert_domain_owner(
        &mut self,
        name: &str,
        owner: &EngineSubject,
    ) -> Result<(), DatastoreError>;
    async fn set_domain_db_role(&mut self, name: &str, role: &str) -> Result<(), DatastoreError>;
    async fn domain_with_db_role(&mut self, role: &str) -> Result<Option<String>, DatastoreError>;
    async fn set_domain_version(&mut self, name: &str, version: &str)
    -> Result<(), DatastoreError>;
    async fn set_domain_display(
        &mut self,
        name: &str,
        display_name: &str,
        logo_url: &str,
    ) -> Result<(), DatastoreError>;
    async fn get_kind(&mut self, name: &str) -> Result<Option<EngineKind>, DatastoreError>;
    async fn upsert_kind(&mut self, domain: &str, k: &EngineKind) -> Result<(), DatastoreError>;
    async fn set_kind_retired(&mut self, name: &str, retired: bool) -> Result<(), DatastoreError>;
    async fn action_in_use(&mut self, kind: &str, action: Action) -> Result<bool, DatastoreError>;
    async fn kind_in_use(&mut self, kind: &str) -> Result<bool, DatastoreError>;
    async fn kind_has_bindings(&mut self, kind: &str) -> Result<bool, DatastoreError>;

    // Roles
    async fn get_role(&mut self, tenant: &str, name: &str) -> Result<Option<Role>, DatastoreError>;
    async fn insert_role(
        &mut self,
        tenant: &str,
        role: &Role,
        created_by: &str,
    ) -> Result<(), DatastoreError>;
    async fn replace_role(&mut self, tenant: &str, role: &Role) -> Result<(), DatastoreError>;
    async fn delete_role(&mut self, tenant: &str, id: &str) -> Result<(), DatastoreError>;
    async fn role_has_bindings(&mut self, tenant: &str, id: &str) -> Result<bool, DatastoreError>;

    // Bindings
    async fn find_binding(
        &mut self,
        tenant: &str,
        b: &EngineBinding,
    ) -> Result<Option<Binding>, DatastoreError>;
    async fn insert_binding(
        &mut self,
        tenant: &str,
        b: &EngineBinding,
        created_by: &str,
    ) -> Result<Binding, DatastoreError>;
    async fn delete_binding(
        &mut self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<Binding>, DatastoreError>;
    async fn purge_resource(
        &mut self,
        tenant: &str,
        kind: &str,
        resource_id: &str,
    ) -> Result<i64, DatastoreError>;

    // Groups & memberships
    async fn get_group(&mut self, tenant: &str, id: &str) -> Result<Option<Group>, DatastoreError>;
    async fn manual_group_named(
        &mut self,
        tenant: &str,
        name: &str,
    ) -> Result<bool, DatastoreError>;
    async fn insert_group(&mut self, tenant: &str, g: &Group) -> Result<(), DatastoreError>;
    async fn rename_group(
        &mut self,
        tenant: &str,
        id: &str,
        name: &str,
    ) -> Result<(), DatastoreError>;
    async fn delete_group(&mut self, tenant: &str, id: &str) -> Result<(), DatastoreError>;
    async fn group_has_bindings(&mut self, tenant: &str, id: &str) -> Result<bool, DatastoreError>;
    async fn add_member(
        &mut self,
        tenant: &str,
        group_id: &str,
        s: &EngineSubject,
    ) -> Result<bool, DatastoreError>;
    async fn remove_member(
        &mut self,
        tenant: &str,
        group_id: &str,
        s: &EngineSubject,
    ) -> Result<bool, DatastoreError>;

    // Subjects
    async fn get_subject(
        &mut self,
        tenant: &str,
        s: &EngineSubject,
    ) -> Result<Option<Subject>, DatastoreError>;
    async fn insert_subject(&mut self, tenant: &str, s: &Subject) -> Result<bool, DatastoreError>;
    async fn set_subject_active(
        &mut self,
        tenant: &str,
        s: &EngineSubject,
        active: bool,
    ) -> Result<(), DatastoreError>;
    async fn set_subject_details(
        &mut self,
        tenant: &str,
        s: &EngineSubject,
        display_name: &str,
        email: &str,
    ) -> Result<(), DatastoreError>;

    // Directory sync
    async fn directory_subjects(
        &mut self,
        tenant: &str,
        subjects: &[EngineSubject],
    ) -> Result<Vec<DirectorySubject>, DatastoreError>;
    async fn directory_groups(
        &mut self,
        tenant: &str,
        external_ids: &[String],
    ) -> Result<Vec<DirectoryGroup>, DatastoreError>;
    async fn memberships(
        &mut self,
        tenant: &str,
        members: &[Membership],
    ) -> Result<Vec<Membership>, DatastoreError>;
    async fn put_directory_subjects(
        &mut self,
        tenant: &str,
        subjects: &[DirectorySubject],
    ) -> Result<(), DatastoreError>;
    async fn put_directory_groups(
        &mut self,
        tenant: &str,
        groups: &[DirectoryGroup],
    ) -> Result<(), DatastoreError>;
    async fn clear_group_members(
        &mut self,
        tenant: &str,
        group_ids: &[String],
    ) -> Result<(), DatastoreError>;
    async fn add_members_batch(
        &mut self,
        tenant: &str,
        members: &[Membership],
    ) -> Result<(), DatastoreError>;
    async fn remove_members_batch(
        &mut self,
        tenant: &str,
        members: &[Membership],
    ) -> Result<(), DatastoreError>;
    async fn group_members(
        &mut self,
        tenant: &str,
        group_id: &str,
    ) -> Result<Vec<EngineSubject>, DatastoreError>;

    // Management reads
    async fn tenant_revision(&mut self, tenant: &str) -> Result<Option<i64>, DatastoreError>;
    async fn is_admin(&mut self, tenant: &str, s: &EngineSubject) -> Result<bool, DatastoreError>;
    async fn has_admin(&mut self, tenant: &str) -> Result<bool, DatastoreError>;
    async fn list_roles(
        &mut self,
        tenant: &str,
        p: Page,
    ) -> Result<(Vec<Role>, usize), DatastoreError>;
    async fn list_bindings(
        &mut self,
        tenant: &str,
        f: &BindingFilter,
        p: Page,
    ) -> Result<(Vec<Binding>, usize), DatastoreError>;
    async fn list_groups(
        &mut self,
        tenant: &str,
        search: &str,
        p: Page,
    ) -> Result<(Vec<Group>, usize), DatastoreError>;
    async fn list_group_members(
        &mut self,
        tenant: &str,
        group_id: &str,
        p: Page,
    ) -> Result<(Vec<EngineSubject>, usize), DatastoreError>;
    async fn list_active_users(
        &mut self,
        tenant: &str,
        p: Page,
    ) -> Result<(Vec<EngineSubject>, usize), DatastoreError>;
    async fn list_subjects(
        &mut self,
        tenant: &str,
        search: &str,
        p: Page,
    ) -> Result<(Vec<Subject>, usize), DatastoreError>;
    async fn list_tenant_audit(
        &mut self,
        tenant: &str,
        f: &AuditFilter,
        p: Page,
    ) -> Result<(Vec<AuditEntry>, usize), DatastoreError>;
    async fn list_instance_audit(
        &mut self,
        f: &AuditFilter,
        p: Page,
    ) -> Result<(Vec<AuditEntry>, usize), DatastoreError>;
}

// ============================================================================
// Shared validation helpers
// ============================================================================

pub fn check_subject(s: &EngineSubject) -> Result<(), DatastoreError> {
    if s.id.is_empty() {
        return Err(DatastoreError::Invalid(format!("subject {s}")));
    }
    Ok(())
}

pub fn check_name(what: &str, name: &str) -> Result<(), DatastoreError> {
    if name.is_empty() || name.trim() != name {
        return Err(DatastoreError::Invalid(format!("{what} name {name:?}")));
    }
    Ok(())
}

pub fn check_display_name(what: &str, name: &str) -> Result<(), DatastoreError> {
    if !valid_display_name(name) {
        return Err(DatastoreError::Invalid(format!(
            "{what} display name {name:?}"
        )));
    }
    Ok(())
}

pub fn check_logo_url(domain: &str, logo: &str) -> Result<(), DatastoreError> {
    if !valid_logo_url(logo) {
        return Err(DatastoreError::Invalid(format!(
            "domain {domain:?} logo URL"
        )));
    }
    Ok(())
}

pub fn check_domain_name(name: &str) -> Result<(), DatastoreError> {
    if !valid_name_ident(name) || name == "latchkey" {
        return Err(DatastoreError::Invalid(format!("domain name {name:?}")));
    }
    Ok(())
}

pub async fn lock_provisioned_tenant(
    q: &mut dyn Queries,
    tenant_id: &str,
) -> Result<i64, DatastoreError> {
    if !valid_tenant_id(tenant_id) {
        return Err(DatastoreError::TenantNotProvisioned(format!(
            "{tenant_id:?}"
        )));
    }
    match q.lock_tenant(tenant_id).await? {
        Some(rev) => Ok(rev),
        None => Err(DatastoreError::TenantNotProvisioned(tenant_id.to_string())),
    }
}

pub async fn check_provisioned_tenant_read(
    q: &mut dyn Queries,
    tenant_id: &str,
) -> Result<u64, DatastoreError> {
    if !valid_tenant_id(tenant_id) {
        return Err(DatastoreError::TenantNotProvisioned(format!(
            "{tenant_id:?}"
        )));
    }
    match q.tenant_revision(tenant_id).await? {
        Some(rev) => Ok(to_revision(rev)),
        None => Err(DatastoreError::TenantNotProvisioned(tenant_id.to_string())),
    }
}

pub async fn finish_tenant_write(
    q: &mut dyn Queries,
    tenant: &str,
    rev: i64,
    actor: &Actor,
    changes: Vec<Change>,
) -> Result<u64, DatastoreError> {
    if changes.is_empty() {
        return Ok(to_revision(rev));
    }
    let bumped = q.bump_tenant(tenant).await?;
    let entries: Vec<AuditInsert> = changes
        .into_iter()
        .map(|c| AuditInsert {
            tenant_id: tenant.to_string(),
            revision: bumped,
            actor: actor.id.clone(),
            impersonator: actor.impersonator.clone(),
            operation: c.operation,
            before: c.before,
            after: c.after,
        })
        .collect();
    q.insert_audits(&entries).await?;
    q.notify(&format!("{tenant}:{bumped}")).await?;
    Ok(to_revision(bumped))
}

pub async fn finish_instance_write(
    q: &mut dyn Queries,
    rev: i64,
    actor: &Actor,
    changes: Vec<Change>,
) -> Result<u64, DatastoreError> {
    if changes.is_empty() {
        return Ok(to_revision(rev));
    }
    let bumped = q.bump_instance().await?;
    let entries: Vec<AuditInsert> = changes
        .into_iter()
        .map(|c| AuditInsert {
            tenant_id: String::new(),
            revision: bumped,
            actor: actor.id.clone(),
            impersonator: actor.impersonator.clone(),
            operation: c.operation,
            before: c.before,
            after: c.after,
        })
        .collect();
    q.insert_audits(&entries).await?;
    q.notify(&format!("instance:{bumped}")).await?;
    Ok(to_revision(bumped))
}

// ============================================================================
// Tenant Provisioning & JIT Subject Saves
// ============================================================================

pub async fn tx_ensure_tenant(
    q: &mut dyn Queries,
    tenant_id: &str,
    first_admin: Option<&EngineSubject>,
    actor: &Actor,
) -> Result<(bool, u64), DatastoreError> {
    if !valid_tenant_id(tenant_id) {
        return Err(DatastoreError::Invalid(format!("tenant id {tenant_id:?}")));
    }
    if let Some(admin) = first_admin {
        check_subject(admin)?;
    }
    let inserted = q.insert_tenant(tenant_id).await?;
    if !inserted {
        let rev = q.lock_tenant(tenant_id).await?.unwrap_or(0);
        return Ok((false, to_revision(rev)));
    }
    let mut changes = Vec::new();
    let everyone = Group {
        group: EngineGroup {
            id: Uuid::new_v4().hyphenated().to_string(),
            name: EVERYONE.to_string(),
            builtin: true,
        },
        source: GroupSource::Builtin,
        external_id: String::new(),
    };
    q.insert_group(tenant_id, &everyone).await?;
    changes.push(Change {
        operation: "group.create".to_string(),
        before: None,
        after: Some(group_audit(&everyone)),
    });
    let viewer_binding = q
        .insert_binding(
            tenant_id,
            &EngineBinding {
                id: Uuid::new_v4().hyphenated().to_string(),
                role_id: VIEWER_ROLE_ID.to_string(),
                member_type: MemberType::Group,
                member_id: everyone.group.id.clone(),
                kind: String::new(),
                resource_id: String::new(),
            },
            &actor.id,
        )
        .await?;
    changes.push(Change {
        operation: "binding.create".to_string(),
        before: None,
        after: Some(binding_audit(&viewer_binding.binding)),
    });

    if let Some(admin_subj) = first_admin {
        let admin = Subject {
            record: EngineSubjectRecord {
                subject: admin_subj.clone(),
                active: true,
            },
            source: SubjectSource::Manual,
            display_name: String::new(),
            email: String::new(),
        };
        q.insert_subject(tenant_id, &admin).await?;
        changes.push(Change {
            operation: "subject.create".to_string(),
            before: None,
            after: Some(subject_audit(&admin)),
        });
        let admin_binding = q
            .insert_binding(
                tenant_id,
                &EngineBinding {
                    id: Uuid::new_v4().hyphenated().to_string(),
                    role_id: ADMIN_ROLE_ID.to_string(),
                    member_type: MemberType::from(admin_subj.r#type),
                    member_id: admin_subj.id.clone(),
                    kind: String::new(),
                    resource_id: String::new(),
                },
                &actor.id,
            )
            .await?;
        changes.push(Change {
            operation: "binding.create".to_string(),
            before: None,
            after: Some(binding_audit(&admin_binding.binding)),
        });
    }
    let rev = finish_tenant_write(q, tenant_id, 0, actor, changes).await?;
    Ok((true, rev))
}

pub async fn tx_ensure_admin(
    q: &mut dyn Queries,
    tenant_id: &str,
    admin: &EngineSubject,
    actor: &Actor,
) -> Result<(bool, u64), DatastoreError> {
    check_subject(admin)?;
    let rev = lock_provisioned_tenant(q, tenant_id).await?;
    if q.has_admin(tenant_id).await? {
        return Ok((false, to_revision(rev)));
    }
    let mut changes = Vec::new();
    let s = Subject {
        record: EngineSubjectRecord {
            subject: admin.clone(),
            active: true,
        },
        source: SubjectSource::Manual,
        display_name: String::new(),
        email: String::new(),
    };
    if q.insert_subject(tenant_id, &s).await? {
        changes.push(Change {
            operation: "subject.create".to_string(),
            before: None,
            after: Some(subject_audit(&s)),
        });
    }
    let target_binding = EngineBinding {
        id: Uuid::new_v4().hyphenated().to_string(),
        role_id: ADMIN_ROLE_ID.to_string(),
        member_type: MemberType::from(admin.r#type),
        member_id: admin.id.clone(),
        kind: String::new(),
        resource_id: String::new(),
    };
    if q.find_binding(tenant_id, &target_binding).await?.is_none() {
        let inserted = q
            .insert_binding(tenant_id, &target_binding, &actor.id)
            .await?;
        changes.push(Change {
            operation: "binding.create".to_string(),
            before: None,
            after: Some(binding_audit(&inserted.binding)),
        });
    }
    if !q.has_admin(tenant_id).await? {
        return Err(DatastoreError::Invalid(format!(
            "binding {admin} would leave tenant {tenant_id} with no Admin, as it is inactive"
        )));
    }
    let bumped = finish_tenant_write(q, tenant_id, rev, actor, changes).await?;
    Ok((true, bumped))
}

pub async fn tx_save_jit_subject(
    q: &mut dyn Queries,
    tenant_id: &str,
    s: &EngineSubject,
) -> Result<bool, DatastoreError> {
    if s.r#type != SubjectType::User || s.id.is_empty() {
        return Err(DatastoreError::Invalid(format!(
            "only users are saved just in time, got {s}"
        )));
    }
    if valid_tenant_id(tenant_id) && q.get_subject(tenant_id, s).await?.is_some() {
        return Ok(false);
    }
    lock_provisioned_tenant(q, tenant_id).await?;
    q.insert_subject(
        tenant_id,
        &Subject {
            record: EngineSubjectRecord {
                subject: s.clone(),
                active: true,
            },
            source: SubjectSource::Jit,
            display_name: String::new(),
            email: String::new(),
        },
    )
    .await
}

// ============================================================================
// Tenant Management Operations (Roles, Bindings, Groups, Subjects)
// ============================================================================

fn builtin_role_name(name: &str) -> bool {
    builtin_roles()
        .values()
        .any(|r| r.name.eq_ignore_ascii_case(name))
}

fn normalize_permissions(perms: &[Permission]) -> Vec<Permission> {
    let mut out = perms.to_vec();
    out.sort();
    out.dedup();
    out
}

async fn check_permissions(
    q: &mut dyn Queries,
    perms: &[Permission],
) -> Result<Vec<Permission>, DatastoreError> {
    for p in perms {
        if !p.action.valid() {
            return Err(DatastoreError::Invalid(format!("action {:?}", p.action)));
        }
        if let Some(domain) = p.kind_pattern.strip_suffix(".*") {
            if q.get_domain(domain).await?.is_none() {
                return Err(DatastoreError::Invalid(format!("domain {domain:?}")));
            }
            continue;
        }
        let Some(k) = q.get_kind(&p.kind_pattern).await? else {
            return Err(DatastoreError::Invalid(format!(
                "{} on {:?}",
                p.action, p.kind_pattern
            )));
        };
        if k.retired || k.admin_only || !k.supports(p.action) {
            return Err(DatastoreError::Invalid(format!(
                "{} on {:?}",
                p.action, p.kind_pattern
            )));
        }
    }
    Ok(normalize_permissions(perms))
}

async fn custom_role(
    q: &mut dyn Queries,
    tenant: &str,
    name: &str,
) -> Result<Role, DatastoreError> {
    let Some(role) = q.get_role(tenant, name).await? else {
        return Err(DatastoreError::NotFound(format!("role {name:?}")));
    };
    if role.builtin() {
        return Err(DatastoreError::ReadOnly(format!(
            "role {name:?} is built in"
        )));
    }
    Ok(role)
}

pub async fn op_create_role(
    q: &mut dyn Queries,
    tenant: &str,
    spec: &RoleSpec,
    actor: &Actor,
    changes: &mut Vec<Change>,
) -> Result<Role, DatastoreError> {
    check_name("role", &spec.name)?;
    if builtin_role_name(&spec.name) {
        return Err(DatastoreError::Conflict(format!(
            "role {:?} is built in",
            spec.name
        )));
    }
    if q.get_role(tenant, &spec.name).await?.is_some() {
        return Err(DatastoreError::Conflict(format!("role {:?}", spec.name)));
    }
    let perms = check_permissions(q, &spec.permissions).await?;
    let role = Role {
        role: EngineRole {
            id: Uuid::new_v4().hyphenated().to_string(),
            name: spec.name.clone(),
            permissions: perms,
        },
        description: spec.description.clone(),
    };
    q.insert_role(tenant, &role, &actor.id).await?;
    changes.push(Change {
        operation: "role.create".to_string(),
        before: None,
        after: Some(role_audit(&role)),
    });
    Ok(role)
}

pub async fn op_update_role(
    q: &mut dyn Queries,
    tenant: &str,
    name: &str,
    spec: &RoleSpec,
    etag: &str,
    changes: &mut Vec<Change>,
) -> Result<Role, DatastoreError> {
    let mut before = custom_role(q, tenant, name).await?;
    if etag.is_empty() {
        return Err(DatastoreError::Invalid(format!(
            "an update needs the etag of role {name:?} as it was read"
        )));
    }
    if before.etag() != etag {
        return Err(DatastoreError::Stale(format!(
            "role {name:?} has changed since it was read"
        )));
    }
    let perms = check_permissions(q, &spec.permissions).await?;
    before.role.permissions = normalize_permissions(&before.role.permissions);
    let mut after = before.clone();
    after.description = spec.description.clone();
    after.role.permissions = perms;
    if after.description == before.description && after.role.permissions == before.role.permissions
    {
        return Ok(before);
    }
    q.replace_role(tenant, &after).await?;
    changes.push(Change {
        operation: "role.update".to_string(),
        before: Some(role_audit(&before)),
        after: Some(role_audit(&after)),
    });
    Ok(after)
}

pub async fn op_delete_role(
    q: &mut dyn Queries,
    tenant: &str,
    name: &str,
    changes: &mut Vec<Change>,
) -> Result<(), DatastoreError> {
    let role = custom_role(q, tenant, name).await?;
    if q.role_has_bindings(tenant, &role.role.id).await? {
        return Err(DatastoreError::InUse(format!("role {name:?} has bindings")));
    }
    q.delete_role(tenant, &role.role.id).await?;
    changes.push(Change {
        operation: "role.delete".to_string(),
        before: Some(role_audit(&role)),
        after: None,
    });
    Ok(())
}

async fn check_member(
    q: &mut dyn Queries,
    tenant: &str,
    member_type: MemberType,
    id: &str,
) -> Result<String, DatastoreError> {
    let invalid = || DatastoreError::Invalid(format!("member {member_type}:{id}"));
    match member_type {
        MemberType::User => {
            let subj = EngineSubject::user(id);
            if q.get_subject(tenant, &subj).await?.is_some() {
                return Ok(id.to_string());
            }
        }
        MemberType::Service => {
            let subj = EngineSubject::service(id);
            if q.get_subject(tenant, &subj).await?.is_some() {
                return Ok(id.to_string());
            }
        }
        MemberType::Group => {
            let group_id = canonical_id("group", id).map_err(|_| invalid())?;
            if q.get_group(tenant, &group_id).await?.is_some() {
                return Ok(group_id);
            }
        }
    }
    Err(invalid())
}

async fn check_scope(
    q: &mut dyn Queries,
    role: &EngineRole,
    b: &EngineBinding,
) -> Result<(), DatastoreError> {
    if b.kind.is_empty() && b.resource_id.is_empty() {
        return Ok(());
    }
    if b.kind.is_empty() || b.resource_id.is_empty() {
        return Err(DatastoreError::Invalid(
            "a resource scope needs both a kind and a resource id".to_string(),
        ));
    }
    let Some(k) = q.get_kind(&b.kind).await? else {
        return Err(DatastoreError::Invalid(format!(
            "kind {:?} cannot scope a binding",
            b.kind
        )));
    };
    if k.retired || !k.resource_scoped {
        return Err(DatastoreError::Invalid(format!(
            "kind {:?} cannot scope a binding",
            b.kind
        )));
    }
    if !role.grants_on_resource(&k) {
        return Err(DatastoreError::Invalid(format!(
            "role {:?} grants nothing on one {}",
            role.name, b.kind
        )));
    }
    Ok(())
}

pub async fn op_create_binding(
    q: &mut dyn Queries,
    tenant: &str,
    spec: &BindingSpec,
    actor: &Actor,
    changes: &mut Vec<Change>,
) -> Result<Binding, DatastoreError> {
    let Some(role) = q.get_role(tenant, &spec.role).await? else {
        return Err(DatastoreError::NotFound(format!("role {:?}", spec.role)));
    };
    let member_id = check_member(q, tenant, spec.member_type, &spec.member_id).await?;
    let mut b = EngineBinding {
        id: String::new(),
        role_id: role.role.id.clone(),
        member_type: spec.member_type,
        member_id,
        kind: spec.kind.clone(),
        resource_id: spec.resource_id.clone(),
    };
    if let Some(mut existing) = q.find_binding(tenant, &b).await? {
        existing.role = role.role.name;
        return Ok(existing);
    }
    check_scope(q, &role.role, &b).await?;
    b.id = Uuid::new_v4().hyphenated().to_string();
    let mut stored = q.insert_binding(tenant, &b, &actor.id).await?;
    stored.role = role.role.name;
    changes.push(Change {
        operation: "binding.create".to_string(),
        before: None,
        after: Some(binding_audit(&stored.binding)),
    });
    Ok(stored)
}

pub async fn op_delete_binding(
    q: &mut dyn Queries,
    tenant: &str,
    binding_id: &str,
    changes: &mut Vec<Change>,
) -> Result<(), DatastoreError> {
    let id = canonical_id("binding", binding_id)?;
    let Some(deleted) = q.delete_binding(tenant, &id).await? else {
        return Err(DatastoreError::NotFound(format!("binding {id}")));
    };
    changes.push(Change {
        operation: "binding.delete".to_string(),
        before: Some(binding_audit(&deleted.binding)),
        after: None,
    });
    Ok(())
}

pub async fn op_purge_resource(
    q: &mut dyn Queries,
    tenant: &str,
    owner: &EngineSubject,
    kind: &str,
    resource_id: &str,
    changes: &mut Vec<Change>,
) -> Result<usize, DatastoreError> {
    let domain = kind.split_once('.').map_or(kind, |(d, _)| d);
    let Some(d) = q.get_domain(domain).await? else {
        return Err(DatastoreError::NotOwner(format!(
            "{owner} does not own domain {domain:?}"
        )));
    };
    if &d.owner != owner {
        return Err(DatastoreError::NotOwner(format!(
            "{owner} does not own domain {domain:?}"
        )));
    }
    let n = q.purge_resource(tenant, kind, resource_id).await?;
    if n > 0 {
        changes.push(Change {
            operation: "resource.purge".to_string(),
            before: None,
            after: Some(purge_audit(kind, resource_id)),
        });
    }
    Ok(n as usize)
}

async fn manual_group(
    q: &mut dyn Queries,
    tenant: &str,
    group_id: &str,
) -> Result<Group, DatastoreError> {
    let id = canonical_id("group", group_id)?;
    let Some(g) = q.get_group(tenant, &id).await? else {
        return Err(DatastoreError::NotFound(format!("group {id}")));
    };
    if g.source != GroupSource::Manual {
        return Err(DatastoreError::ReadOnly(format!(
            "group {:?} is {}",
            g.group.name, g.source
        )));
    }
    Ok(g)
}

async fn check_group_name(
    q: &mut dyn Queries,
    tenant: &str,
    name: &str,
) -> Result<(), DatastoreError> {
    check_name("group", name)?;
    if name.eq_ignore_ascii_case(EVERYONE) {
        return Err(DatastoreError::Conflict(format!(
            "{EVERYONE:?} is built in"
        )));
    }
    if q.manual_group_named(tenant, name).await? {
        return Err(DatastoreError::Conflict(format!("group {name:?}")));
    }
    Ok(())
}

pub async fn op_create_group(
    q: &mut dyn Queries,
    tenant: &str,
    name: &str,
    changes: &mut Vec<Change>,
) -> Result<Group, DatastoreError> {
    check_group_name(q, tenant, name).await?;
    let g = Group {
        group: EngineGroup {
            id: Uuid::new_v4().hyphenated().to_string(),
            name: name.to_string(),
            builtin: false,
        },
        source: GroupSource::Manual,
        external_id: String::new(),
    };
    q.insert_group(tenant, &g).await?;
    changes.push(Change {
        operation: "group.create".to_string(),
        before: None,
        after: Some(group_audit(&g)),
    });
    Ok(g)
}

pub async fn op_rename_group(
    q: &mut dyn Queries,
    tenant: &str,
    group_id: &str,
    name: &str,
    changes: &mut Vec<Change>,
) -> Result<Group, DatastoreError> {
    let before = manual_group(q, tenant, group_id).await?;
    if before.group.name == name {
        return Ok(before);
    }
    check_group_name(q, tenant, name).await?;
    q.rename_group(tenant, &before.group.id, name).await?;
    let mut after = before.clone();
    after.group.name = name.to_string();
    changes.push(Change {
        operation: "group.rename".to_string(),
        before: Some(group_audit(&before)),
        after: Some(group_audit(&after)),
    });
    Ok(after)
}

pub async fn op_delete_group(
    q: &mut dyn Queries,
    tenant: &str,
    group_id: &str,
    changes: &mut Vec<Change>,
) -> Result<(), DatastoreError> {
    let g = manual_group(q, tenant, group_id).await?;
    if q.group_has_bindings(tenant, &g.group.id).await? {
        return Err(DatastoreError::InUse(format!(
            "group {:?} has bindings",
            g.group.name
        )));
    }
    q.delete_group(tenant, &g.group.id).await?;
    changes.push(Change {
        operation: "group.delete".to_string(),
        before: Some(group_audit(&g)),
        after: None,
    });
    Ok(())
}

pub async fn op_add_members(
    q: &mut dyn Queries,
    tenant: &str,
    group_id: &str,
    subjects: &[EngineSubject],
    changes: &mut Vec<Change>,
) -> Result<(), DatastoreError> {
    let g = manual_group(q, tenant, group_id).await?;
    let mut added = Vec::new();
    for s in subjects {
        if q.get_subject(tenant, s).await?.is_none() {
            return Err(DatastoreError::NotFound(format!("subject {s}")));
        }
        if q.add_member(tenant, &g.group.id, s).await? {
            added.push(s.clone());
        }
    }
    if !added.is_empty() {
        changes.push(Change {
            operation: "group.members".to_string(),
            before: None,
            after: Some(members_audit(&g.group.id, &added, &[])),
        });
    }
    Ok(())
}

pub async fn op_remove_members(
    q: &mut dyn Queries,
    tenant: &str,
    group_id: &str,
    subjects: &[EngineSubject],
    changes: &mut Vec<Change>,
) -> Result<(), DatastoreError> {
    let g = manual_group(q, tenant, group_id).await?;
    let mut removed = Vec::new();
    for s in subjects {
        if q.remove_member(tenant, &g.group.id, s).await? {
            removed.push(s.clone());
        }
    }
    if !removed.is_empty() {
        changes.push(Change {
            operation: "group.members".to_string(),
            before: None,
            after: Some(members_audit(&g.group.id, &[], &removed)),
        });
    }
    Ok(())
}

async fn editable_subject(
    q: &mut dyn Queries,
    tenant: &str,
    s: &EngineSubject,
) -> Result<Subject, DatastoreError> {
    let Some(subject) = q.get_subject(tenant, s).await? else {
        return Err(DatastoreError::NotFound(format!("subject {s}")));
    };
    if matches!(
        subject.source,
        SubjectSource::Directory | SubjectSource::Scim
    ) {
        return Err(DatastoreError::ReadOnly(format!(
            "subject {s} is synced from the directory"
        )));
    }
    Ok(subject)
}

pub async fn op_add_subject(
    q: &mut dyn Queries,
    tenant: &str,
    spec: &SubjectSpec,
    changes: &mut Vec<Change>,
) -> Result<Subject, DatastoreError> {
    check_subject(&spec.subject)?;
    let s = Subject {
        record: EngineSubjectRecord {
            subject: spec.subject.clone(),
            active: true,
        },
        source: SubjectSource::Manual,
        display_name: spec.display_name.clone(),
        email: spec.email.clone(),
    };
    if !q.insert_subject(tenant, &s).await? {
        return Err(DatastoreError::Conflict(format!(
            "subject {}",
            spec.subject
        )));
    }
    changes.push(Change {
        operation: "subject.create".to_string(),
        before: None,
        after: Some(subject_audit(&s)),
    });
    Ok(s)
}

pub async fn op_set_subject_active(
    q: &mut dyn Queries,
    tenant: &str,
    s: &EngineSubject,
    active: bool,
    changes: &mut Vec<Change>,
) -> Result<Subject, DatastoreError> {
    let before = editable_subject(q, tenant, s).await?;
    if before.record.active == active {
        return Ok(before);
    }
    q.set_subject_active(tenant, s, active).await?;
    let mut after = before.clone();
    after.record.active = active;
    changes.push(Change {
        operation: "subject.update".to_string(),
        before: Some(subject_audit(&before)),
        after: Some(subject_audit(&after)),
    });
    Ok(after)
}

pub async fn op_update_subject(
    q: &mut dyn Queries,
    tenant: &str,
    s: &EngineSubject,
    display_name: Option<&str>,
    email: Option<&str>,
    changes: &mut Vec<Change>,
) -> Result<Subject, DatastoreError> {
    let before = editable_subject(q, tenant, s).await?;
    let new_display = display_name.unwrap_or(&before.display_name);
    let new_email = email.unwrap_or(&before.email);
    if before.display_name == new_display && before.email == new_email {
        return Ok(before);
    }
    q.set_subject_details(tenant, s, new_display, new_email)
        .await?;
    let mut after = before.clone();
    after.display_name = new_display.to_string();
    after.email = new_email.to_string();
    changes.push(Change {
        operation: "subject.update".to_string(),
        before: Some(subject_audit(&before)),
        after: Some(subject_audit(&after)),
    });
    Ok(after)
}

// ============================================================================
// Management Reads inside a Transaction
// ============================================================================

pub async fn read_get_role(
    q: &mut dyn Queries,
    tenant: &str,
    name: &str,
) -> Result<Role, DatastoreError> {
    q.get_role(tenant, name)
        .await?
        .ok_or_else(|| DatastoreError::NotFound(format!("role {name:?}")))
}

pub async fn read_list_bindings(
    q: &mut dyn Queries,
    tenant: &str,
    f: &BindingFilter,
    p: Page,
) -> Result<(Vec<Binding>, usize), DatastoreError> {
    p.validate()?;
    if f.member_type.is_some() != (!f.member_id.is_empty())
        || (!f.kind.is_empty()) != (!f.resource_id.is_empty())
        || (f.tenant_scope && !f.kind.is_empty())
    {
        return Err(DatastoreError::Invalid(format!("binding filter {f:?}")));
    }
    let mut filter = f.clone();
    if filter.member_type == Some(MemberType::Group) {
        let Ok(id) = canonical_id("group", &filter.member_id) else {
            return Ok((Vec::new(), 0));
        };
        filter.member_id = id;
    }
    q.list_bindings(tenant, &filter, p).await
}

pub async fn read_list_groups(
    q: &mut dyn Queries,
    tenant: &str,
    search: &str,
    p: Page,
) -> Result<(Vec<Group>, usize), DatastoreError> {
    p.validate()?;
    q.list_groups(tenant, &ascii_lower(search), p).await
}

pub async fn read_list_members(
    q: &mut dyn Queries,
    tenant: &str,
    group_id: &str,
    p: Page,
) -> Result<(Vec<EngineSubject>, usize), DatastoreError> {
    p.validate()?;
    let id = canonical_id("group", group_id)?;
    let Some(g) = q.get_group(tenant, &id).await? else {
        return Err(DatastoreError::NotFound(format!("group {group_id}")));
    };
    if g.source == GroupSource::Builtin {
        return q.list_active_users(tenant, p).await;
    }
    q.list_group_members(tenant, &id, p).await
}

pub async fn read_list_subjects(
    q: &mut dyn Queries,
    tenant: &str,
    search: &str,
    p: Page,
) -> Result<(Vec<Subject>, usize), DatastoreError> {
    p.validate()?;
    q.list_subjects(tenant, &ascii_lower(search), p).await
}

pub async fn read_get_subject(
    q: &mut dyn Queries,
    tenant: &str,
    s: &EngineSubject,
) -> Result<Subject, DatastoreError> {
    q.get_subject(tenant, s)
        .await?
        .ok_or_else(|| DatastoreError::NotFound(format!("subject {s}")))
}

// ============================================================================
// Instance Writes (Domains & Kinds)
// ============================================================================

pub async fn op_set_domain_owners_and_db_roles(
    q: &mut dyn Queries,
    owners: &BTreeMap<String, EngineSubject>,
    db_roles: &BTreeMap<String, String>,
    changes: &mut Vec<Change>,
) -> Result<(), DatastoreError> {
    for (name, owner) in owners {
        check_domain_name(name)?;
        check_subject(owner)?;
        let before = q.get_domain(name).await?;
        if let Some(b) = &before
            && &b.owner == owner
        {
            continue;
        }
        q.upsert_domain_owner(name, owner).await?;
        let after = match &before {
            Some(b) => {
                let mut a = b.clone();
                a.owner = owner.clone();
                a
            }
            None => StoredDomain {
                name: name.clone(),
                owner: owner.clone(),
                ..Default::default()
            },
        };
        changes.push(Change {
            operation: "domain.owner".to_string(),
            before: before.as_ref().map(domain_audit),
            after: Some(domain_audit(&after)),
        });
    }
    for name in owners.keys() {
        let role = db_roles.get(name).map_or("", String::as_str);
        op_set_domain_db_role(q, name, role, changes).await?;
    }
    Ok(())
}

pub async fn op_set_domain_db_role(
    q: &mut dyn Queries,
    domain: &str,
    role: &str,
    changes: &mut Vec<Change>,
) -> Result<(), DatastoreError> {
    if role.trim() != role {
        return Err(DatastoreError::Invalid(format!("database role {role:?}")));
    }
    let Some(before) = q.get_domain(domain).await? else {
        return Err(DatastoreError::NotFound(format!("domain {domain:?}")));
    };
    if before.db_role == role {
        return Ok(());
    }
    if !role.is_empty()
        && let Some(other) = q.domain_with_db_role(role).await?
    {
        return Err(DatastoreError::Conflict(format!(
            "database role {role:?} already purges for domain {other:?}"
        )));
    }
    q.set_domain_db_role(domain, role).await?;
    let mut after = before.clone();
    after.db_role = role.to_string();
    changes.push(Change {
        operation: "domain.db_role".to_string(),
        before: Some(domain_audit(&before)),
        after: Some(domain_audit(&after)),
    });
    Ok(())
}

pub async fn op_register_domain(
    q: &mut dyn Queries,
    d: &DomainSpec,
    changes: &mut Vec<Change>,
) -> Result<(bool, String), DatastoreError> {
    check_domain_name(&d.name)?;
    let Some(version) = canonical_version(&d.version) else {
        return Err(DatastoreError::Invalid(format!(
            "version {:?} is not semver",
            d.version
        )));
    };
    check_display_name(&format!("domain {}", d.name), &d.display_name)?;
    check_logo_url(&d.name, &d.logo_url)?;
    let Some(mut dom) = q.get_domain(&d.name).await? else {
        return Err(DatastoreError::NotFound(format!(
            "domain {:?} has no owner",
            d.name
        )));
    };
    if !dom.newest_version.is_empty()
        && compare_versions(&version, &dom.newest_version) == Ordering::Less
    {
        return Ok((false, dom.newest_version));
    }

    let upserted = upsert_kinds(q, d, changes).await?;
    let retired = retire_domain_items(q, d, changes).await?;
    let displayed = set_domain_display(q, &dom, d, changes).await?;
    if dom.newest_version.is_empty()
        || compare_versions(&version, &dom.newest_version) == Ordering::Greater
    {
        q.set_domain_version(&d.name, &version).await?;
        dom.newest_version = version;
    }
    Ok((upserted || retired || displayed, dom.newest_version))
}

async fn set_domain_display(
    q: &mut dyn Queries,
    dom: &StoredDomain,
    d: &DomainSpec,
    changes: &mut Vec<Change>,
) -> Result<bool, DatastoreError> {
    let mut next = dom.clone();
    if !d.display_name.is_empty() {
        next.display_name = d.display_name.clone();
    }
    if !d.logo_url.is_empty() {
        next.logo_url = d.logo_url.clone();
    }
    if next.display_name == dom.display_name && next.logo_url == dom.logo_url {
        return Ok(false);
    }
    q.set_domain_display(&d.name, &next.display_name, &next.logo_url)
        .await?;
    changes.push(Change {
        operation: "domain.display".to_string(),
        before: Some(domain_audit(dom)),
        after: Some(domain_audit(&next)),
    });
    Ok(true)
}

fn check_kind(domain: &str, k: &EngineKind) -> Result<(), DatastoreError> {
    let prefix = format!("{domain}.");
    let valid_type = k.name.strip_prefix(&prefix).is_some_and(valid_name_ident);
    if !valid_type {
        return Err(DatastoreError::Invalid(format!(
            "kind {:?} is not {domain}.<type>",
            k.name
        )));
    }
    if k.actions.is_empty() {
        return Err(DatastoreError::Invalid(format!(
            "kind {:?} has no actions",
            k.name
        )));
    }
    check_display_name(&format!("kind {}", k.name), &k.display_name)?;
    for a in &k.actions {
        if !a.valid() {
            return Err(DatastoreError::Invalid(format!(
                "kind {:?} action {:?}",
                k.name, a
            )));
        }
    }
    if !k.parent_kind.is_empty() {
        if k.parent_kind == k.name || !k.parent_kind.starts_with(&prefix) {
            return Err(DatastoreError::Invalid(format!(
                "kind {:?} parent {:?}",
                k.name, k.parent_kind
            )));
        }
        if k.resource_scoped {
            return Err(DatastoreError::Invalid(format!(
                "child kind {:?} cannot be resource scoped",
                k.name
            )));
        }
    }
    Ok(())
}

fn check_not_retired(d: &DomainSpec, k: &EngineKind) -> Result<(), DatastoreError> {
    if d.retired_kinds.contains(&k.name) {
        return Err(DatastoreError::Invalid(format!(
            "kind {:?} is both pushed and retired",
            k.name
        )));
    }
    if let Some(retired) = d.retired_actions.get(&k.name)
        && k.actions.iter().any(|a| retired.contains(a))
    {
        return Err(DatastoreError::Invalid(format!(
            "kind {:?} both pushes and retires an action",
            k.name
        )));
    }
    Ok(())
}

fn dedup_sorted_actions(mut actions: Vec<Action>) -> Vec<Action> {
    actions.sort();
    actions.dedup();
    actions
}

fn same_kind(a: &EngineKind, b: &EngineKind) -> bool {
    dedup_sorted_actions(a.actions.clone()) == b.actions
        && a.admin_only == b.admin_only
        && a.resource_scoped == b.resource_scoped
        && a.parent_kind == b.parent_kind
        && a.display_name == b.display_name
}

async fn parents_first(
    q: &mut dyn Queries,
    pushed: &BTreeMap<String, EngineKind>,
) -> Result<Vec<String>, DatastoreError> {
    let mut depth: HashMap<String, usize> = HashMap::new();
    for (name, k) in pushed {
        let mut seen = HashSet::new();
        seen.insert(name.clone());
        let mut n = 0usize;
        let mut parent = k.parent_kind.clone();
        while !parent.is_empty() {
            if !seen.insert(parent.clone()) {
                return Err(DatastoreError::Invalid(format!(
                    "kind {name} has a parent loop"
                )));
            }
            let next = if let Some(pk) = pushed.get(&parent) {
                pk.parent_kind.clone()
            } else if let Some(stored) = q.get_kind(&parent).await? {
                stored.parent_kind
            } else {
                return Err(DatastoreError::Invalid(format!(
                    "kind {name} has unknown parent {parent}"
                )));
            };
            parent = next;
            n += 1;
        }
        depth.insert(name.clone(), n);
    }
    let mut order: Vec<String> = pushed.keys().cloned().collect();
    order.sort_by(|a, b| {
        depth
            .get(a)
            .copied()
            .unwrap_or(0)
            .cmp(&depth.get(b).copied().unwrap_or(0))
            .then_with(|| a.cmp(b))
    });
    Ok(order)
}

async fn upsert_kinds(
    q: &mut dyn Queries,
    d: &DomainSpec,
    changes: &mut Vec<Change>,
) -> Result<bool, DatastoreError> {
    let mut pushed = BTreeMap::new();
    for k in &d.kinds {
        check_kind(&d.name, k)?;
        check_not_retired(d, k)?;
        if pushed.contains_key(&k.name) {
            return Err(DatastoreError::Invalid(format!(
                "kind {:?} is pushed twice",
                k.name
            )));
        }
        pushed.insert(k.name.clone(), k.clone());
    }
    let order = parents_first(q, &pushed).await?;
    let mut changed = false;
    for name in order {
        let Some(k) = pushed.get(&name) else { continue };
        let before = q.get_kind(&name).await?;
        let mut next = k.clone();
        if let Some(b) = &before {
            next.retired = b.retired;
            if next.display_name.is_empty() {
                next.display_name = b.display_name.clone();
            }
            let mut merged = b.actions.clone();
            merged.extend(k.actions.iter().copied());
            next.actions = dedup_sorted_actions(merged);
            if same_kind(b, &next) {
                continue;
            }
            if b.resource_scoped && !next.resource_scoped && q.kind_has_bindings(&name).await? {
                return Err(DatastoreError::InUse(format!(
                    "kind {name} has resource bindings"
                )));
            }
        } else {
            next.actions = dedup_sorted_actions(k.actions.clone());
        }
        q.upsert_kind(&d.name, &next).await?;
        changes.push(Change {
            operation: "kind.upsert".to_string(),
            before: before.as_ref().map(kind_audit),
            after: Some(kind_audit(&next)),
        });
        changed = true;
    }
    Ok(changed)
}

async fn kind_of_domain(
    q: &mut dyn Queries,
    domain: &str,
    name: &str,
) -> Result<Option<EngineKind>, DatastoreError> {
    let prefix = format!("{domain}.");
    let valid_type = name.strip_prefix(&prefix).is_some_and(valid_name_ident);
    if !valid_type {
        return Err(DatastoreError::Invalid(format!(
            "kind {name:?} is not in domain {domain:?}"
        )));
    }
    q.get_kind(name).await
}

async fn retire_domain_items(
    q: &mut dyn Queries,
    d: &DomainSpec,
    changes: &mut Vec<Change>,
) -> Result<bool, DatastoreError> {
    let mut changed = false;
    for (name, retired_acts) in &d.retired_actions {
        let Some(before) = kind_of_domain(q, &d.name, name).await? else {
            continue;
        };
        let mut next = before.clone();
        next.actions.retain(|a| !retired_acts.contains(a));
        if next.actions.len() == before.actions.len() {
            continue;
        }
        if next.actions.is_empty() {
            return Err(DatastoreError::Invalid(format!(
                "retiring every action of {name}; retire the kind instead"
            )));
        }
        for &a in &before.actions {
            if next.actions.contains(&a) {
                continue;
            }
            if q.action_in_use(name, a).await? {
                return Err(DatastoreError::InUse(format!(
                    "{a} on {name} is in a custom role"
                )));
            }
        }
        q.upsert_kind(&d.name, &next).await?;
        changes.push(Change {
            operation: "kind.upsert".to_string(),
            before: Some(kind_audit(&before)),
            after: Some(kind_audit(&next)),
        });
        changed = true;
    }
    for name in &d.retired_kinds {
        let Some(before) = kind_of_domain(q, &d.name, name).await? else {
            continue;
        };
        if before.retired {
            continue;
        }
        if q.kind_in_use(name).await? {
            return Err(DatastoreError::InUse(format!(
                "kind {name} has bindings or roles"
            )));
        }
        q.set_kind_retired(name, true).await?;
        let mut after = before.clone();
        after.retired = true;
        changes.push(Change {
            operation: "kind.upsert".to_string(),
            before: Some(kind_audit(&before)),
            after: Some(kind_audit(&after)),
        });
        changed = true;
    }
    Ok(changed)
}

pub async fn op_set_kind_retired_by_name(
    q: &mut dyn Queries,
    kind: &str,
    retired: bool,
    changes: &mut Vec<Change>,
) -> Result<(), DatastoreError> {
    let Some(before) = q.get_kind(kind).await? else {
        return Err(DatastoreError::NotFound(format!("kind {kind:?}")));
    };
    if before.retired == retired {
        return Ok(());
    }
    q.set_kind_retired(kind, retired).await?;
    let mut after = before.clone();
    after.retired = retired;
    changes.push(Change {
        operation: "kind.upsert".to_string(),
        before: Some(kind_audit(&before)),
        after: Some(kind_audit(&after)),
    });
    Ok(())
}

// ============================================================================
// Directory Sync Working Set (`directory.go`)
// ============================================================================

struct SubjectEntry {
    dir_subject: DirectorySubject,
    found: bool,
    dirty: bool,
}

struct GroupEntry {
    dir_group: DirectoryGroup,
    found: bool,
    dirty: bool,
}

#[derive(Default)]
struct MemberEntry {
    stored: bool,
    now: bool,
}

pub struct DirectoryWorkingSet {
    tenant: String,
    subjects: HashMap<EngineSubject, SubjectEntry>,
    groups: HashMap<String, GroupEntry>,
    members: HashMap<String, HashMap<EngineSubject, MemberEntry>>,
    created: HashSet<String>,
    cleared: HashSet<String>,
    pub changes: Vec<Change>,
}

impl DirectoryWorkingSet {
    pub fn new(tenant: impl Into<String>) -> Self {
        Self {
            tenant: tenant.into(),
            subjects: HashMap::new(),
            groups: HashMap::new(),
            members: HashMap::new(),
            created: HashSet::new(),
            cleared: HashSet::new(),
            changes: Vec::new(),
        }
    }

    async fn load_subjects(
        &mut self,
        q: &mut dyn Queries,
        subjects: &[EngineSubject],
    ) -> Result<(), DatastoreError> {
        let mut missing = Vec::new();
        for s in subjects {
            if !self.subjects.contains_key(s) {
                self.subjects.insert(
                    s.clone(),
                    SubjectEntry {
                        dir_subject: DirectorySubject {
                            subject: Subject {
                                record: EngineSubjectRecord {
                                    subject: s.clone(),
                                    active: false,
                                },
                                ..Default::default()
                            },
                            version: 0,
                        },
                        found: false,
                        dirty: false,
                    },
                );
                missing.push(s.clone());
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        for found in q.directory_subjects(&self.tenant, &missing).await? {
            if let Some(e) = self.subjects.get_mut(&found.subject.record.subject) {
                e.dir_subject = found;
                e.found = true;
            }
        }
        Ok(())
    }

    async fn load_groups(
        &mut self,
        q: &mut dyn Queries,
        external_ids: &[String],
    ) -> Result<(), DatastoreError> {
        let mut missing = Vec::new();
        for id in external_ids {
            if !self.groups.contains_key(id) {
                self.groups.insert(
                    id.clone(),
                    GroupEntry {
                        dir_group: DirectoryGroup {
                            group: Group::default(),
                            version: 0,
                            deleted: false,
                            keep_deleted_at: false,
                        },
                        found: false,
                        dirty: false,
                    },
                );
                missing.push(id.clone());
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        for mut g in q.directory_groups(&self.tenant, &missing).await? {
            if let Some(e) = self.groups.get_mut(&g.group.external_id) {
                g.keep_deleted_at = g.deleted;
                e.dir_group = g;
                e.found = true;
            }
        }
        Ok(())
    }

    async fn load_members(
        &mut self,
        q: &mut dyn Queries,
        members: &[Membership],
    ) -> Result<(), DatastoreError> {
        let mut missing = Vec::new();
        for m in members {
            let group_map = self.members.entry(m.group_id.clone()).or_default();
            if group_map.contains_key(&m.subject) {
                continue;
            }
            group_map.insert(m.subject.clone(), MemberEntry::default());
            if !self.created.contains(&m.group_id) && !self.cleared.contains(&m.group_id) {
                missing.push(m.clone());
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        for found in q.memberships(&self.tenant, &missing).await? {
            if let Some(group_map) = self.members.get_mut(&found.group_id)
                && let Some(e) = group_map.get_mut(&found.subject)
            {
                e.stored = true;
                e.now = true;
            }
        }
        Ok(())
    }

    pub async fn flush(&mut self, q: &mut dyn Queries) -> Result<(), DatastoreError> {
        let subjects: Vec<DirectorySubject> = self
            .subjects
            .values()
            .filter(|e| e.dirty)
            .map(|e| e.dir_subject.clone())
            .collect();
        let groups: Vec<DirectoryGroup> = self
            .groups
            .values()
            .filter(|e| e.dirty)
            .map(|e| e.dir_group.clone())
            .collect();
        let mut remove = Vec::new();
        let mut insert = Vec::new();
        for (group_id, group_map) in &self.members {
            for (s, e) in group_map {
                if e.stored && !e.now {
                    remove.push(Membership {
                        group_id: group_id.clone(),
                        subject: s.clone(),
                    });
                } else if !e.stored && e.now {
                    insert.push(Membership {
                        group_id: group_id.clone(),
                        subject: s.clone(),
                    });
                }
            }
        }
        if !subjects.is_empty() {
            q.put_directory_subjects(&self.tenant, &subjects).await?;
        }
        if !groups.is_empty() {
            q.put_directory_groups(&self.tenant, &groups).await?;
        }
        if !self.cleared.is_empty() {
            let ids: Vec<String> = self.cleared.iter().cloned().collect();
            q.clear_group_members(&self.tenant, &ids).await?;
        }
        if !remove.is_empty() {
            q.remove_members_batch(&self.tenant, &remove).await?;
        }
        if !insert.is_empty() {
            q.add_members_batch(&self.tenant, &insert).await?;
        }
        for e in self.subjects.values_mut() {
            e.dirty = false;
        }
        for e in self.groups.values_mut() {
            e.dirty = false;
            e.dir_group.keep_deleted_at = e.dir_group.deleted;
        }
        for group_map in self.members.values_mut() {
            for e in group_map.values_mut() {
                e.stored = e.now;
            }
        }
        self.created.clear();
        self.cleared.clear();
        Ok(())
    }

    pub async fn upsert_subject(
        &mut self,
        q: &mut dyn Queries,
        spec: &SubjectSpec,
        active: bool,
        version: i64,
    ) -> Result<DirectoryOutcome, DatastoreError> {
        check_directory_user(&spec.subject, version)?;
        self.load_subjects(q, std::slice::from_ref(&spec.subject))
            .await?;
        let Some(e) = self.subjects.get_mut(&spec.subject) else {
            return Ok(DirectoryOutcome::Unchanged);
        };
        if version < e.dir_subject.version {
            return Ok(DirectoryOutcome::Stale);
        }
        let after = Subject {
            record: EngineSubjectRecord {
                subject: spec.subject.clone(),
                active,
            },
            source: SubjectSource::Directory,
            display_name: spec.display_name.clone(),
            email: spec.email.clone(),
        };
        Ok(Self::put_subject_entry(
            &mut self.changes,
            e,
            after,
            version,
        ))
    }

    pub async fn deactivate_subject(
        &mut self,
        q: &mut dyn Queries,
        s: &EngineSubject,
        version: i64,
    ) -> Result<DirectoryOutcome, DatastoreError> {
        check_directory_user(s, version)?;
        self.load_subjects(q, std::slice::from_ref(s)).await?;
        let Some(e) = self.subjects.get_mut(s) else {
            return Ok(DirectoryOutcome::Unchanged);
        };
        if version < e.dir_subject.version {
            return Ok(DirectoryOutcome::Stale);
        }
        let mut after = e.dir_subject.subject.clone();
        after.record.active = false;
        after.source = SubjectSource::Directory;
        Ok(Self::put_subject_entry(
            &mut self.changes,
            e,
            after,
            version,
        ))
    }

    fn put_subject_entry(
        changes: &mut Vec<Change>,
        e: &mut SubjectEntry,
        after: Subject,
        version: i64,
    ) -> DirectoryOutcome {
        let before = e.dir_subject.subject.clone();
        let found = e.found;
        e.dir_subject.subject = after.clone();
        e.dir_subject.version = version;
        e.found = true;
        e.dirty = true;
        if !found {
            changes.push(Change {
                operation: "subject.create".to_string(),
                before: None,
                after: Some(subject_audit(&after)),
            });
            DirectoryOutcome::Applied
        } else if before != after {
            changes.push(Change {
                operation: "subject.update".to_string(),
                before: Some(subject_audit(&before)),
                after: Some(subject_audit(&after)),
            });
            DirectoryOutcome::Applied
        } else {
            DirectoryOutcome::Unchanged
        }
    }

    pub async fn upsert_group(
        &mut self,
        q: &mut dyn Queries,
        external_id: &str,
        name: &str,
        version: i64,
    ) -> Result<DirectoryOutcome, DatastoreError> {
        check_external_id(external_id, version)?;
        if name.is_empty() {
            return Err(DatastoreError::Invalid(format!(
                "directory group {external_id} needs a name"
            )));
        }
        self.load_groups(q, &[external_id.to_string()]).await?;
        let Some(e) = self.groups.get_mut(external_id) else {
            return Ok(DirectoryOutcome::Unchanged);
        };
        if version < e.dir_group.version {
            return Ok(DirectoryOutcome::Stale);
        }
        if !e.found {
            let id = Uuid::new_v4().hyphenated().to_string();
            e.dir_group = DirectoryGroup {
                group: Group {
                    group: EngineGroup {
                        id: id.clone(),
                        name: name.to_string(),
                        builtin: false,
                    },
                    source: GroupSource::Directory,
                    external_id: external_id.to_string(),
                },
                version,
                deleted: false,
                keep_deleted_at: false,
            };
            e.found = true;
            e.dirty = true;
            self.created.insert(id);
            self.changes.push(Change {
                operation: "group.create".to_string(),
                before: None,
                after: Some(group_audit(&e.dir_group.group)),
            });
            return Ok(DirectoryOutcome::Applied);
        }
        if e.dir_group.deleted && e.dir_group.keep_deleted_at && version == e.dir_group.version {
            return Ok(DirectoryOutcome::Unchanged);
        }
        let before = e.dir_group.clone();
        e.dir_group.group.group.name = name.to_string();
        e.dir_group.version = version;
        e.dir_group.deleted = false;
        e.dir_group.keep_deleted_at = false;
        e.dirty = true;
        if before.deleted {
            self.changes.push(Change {
                operation: "group.restore".to_string(),
                before: Some(group_audit(&before.group)),
                after: Some(group_audit(&e.dir_group.group)),
            });
            Ok(DirectoryOutcome::Applied)
        } else if before.group.group.name != name {
            self.changes.push(Change {
                operation: "group.rename".to_string(),
                before: Some(group_audit(&before.group)),
                after: Some(group_audit(&e.dir_group.group)),
            });
            Ok(DirectoryOutcome::Applied)
        } else {
            Ok(DirectoryOutcome::Unchanged)
        }
    }

    pub async fn delete_group(
        &mut self,
        q: &mut dyn Queries,
        external_id: &str,
        version: i64,
    ) -> Result<DirectoryOutcome, DatastoreError> {
        check_external_id(external_id, version)?;
        self.load_groups(q, &[external_id.to_string()]).await?;
        let Some(e) = self.groups.get_mut(external_id) else {
            return Ok(DirectoryOutcome::Unchanged);
        };
        if version < e.dir_group.version {
            return Ok(DirectoryOutcome::Stale);
        }
        if !e.found {
            return Ok(DirectoryOutcome::Unchanged);
        }
        let was_deleted = e.dir_group.deleted;
        e.dir_group.version = version;
        e.dir_group.deleted = true;
        e.dirty = true;
        let group_id = e.dir_group.group.group.id.clone();
        let group_copy = e.dir_group.group.clone();
        self.cleared.insert(group_id.clone());
        if let Some(m_map) = self.members.get_mut(&group_id) {
            for m in m_map.values_mut() {
                m.stored = false;
                m.now = false;
            }
        }
        if was_deleted {
            return Ok(DirectoryOutcome::Unchanged);
        }
        self.changes.push(Change {
            operation: "group.delete".to_string(),
            before: Some(group_audit(&group_copy)),
            after: None,
        });
        Ok(DirectoryOutcome::Applied)
    }

    pub async fn add_member(
        &mut self,
        q: &mut dyn Queries,
        group_external_id: &str,
        s: &EngineSubject,
        version: i64,
    ) -> Result<DirectoryOutcome, DatastoreError> {
        check_subject(s)?;
        check_external_id(group_external_id, version)?;
        self.load_groups(q, &[group_external_id.to_string()])
            .await?;
        let (group_id, outcome) = {
            let Some(g) = self.groups.get_mut(group_external_id) else {
                return Err(DatastoreError::NotFound(format!(
                    "directory group {group_external_id}"
                )));
            };
            if version < g.dir_group.version {
                return Ok(DirectoryOutcome::Stale);
            }
            if g.found && g.dir_group.deleted && version == g.dir_group.version {
                return Ok(DirectoryOutcome::Unchanged);
            }
            if !g.found || g.dir_group.deleted {
                return Err(DatastoreError::NotFound(format!(
                    "directory group {group_external_id}"
                )));
            }
            (
                g.dir_group.group.group.id.clone(),
                DirectoryOutcome::Unchanged,
            )
        };
        let _ = outcome;
        self.load_subjects(q, std::slice::from_ref(s)).await?;
        if !self.subjects.get(s).is_some_and(|sub| sub.found) {
            return Err(DatastoreError::NotFound(format!("subject {s}")));
        }
        if let Some(g) = self.groups.get_mut(group_external_id) {
            g.dir_group.version = version;
            g.dirty = true;
        }
        self.load_members(
            q,
            &[Membership {
                group_id: group_id.clone(),
                subject: s.clone(),
            }],
        )
        .await?;
        if let Some(m) = self.members.get_mut(&group_id).and_then(|gm| gm.get_mut(s)) {
            if m.now {
                return Ok(DirectoryOutcome::Unchanged);
            }
            m.now = true;
        }
        self.changes.push(Change {
            operation: "group.members".to_string(),
            before: None,
            after: Some(members_audit(&group_id, std::slice::from_ref(s), &[])),
        });
        Ok(DirectoryOutcome::Applied)
    }

    pub async fn remove_member(
        &mut self,
        q: &mut dyn Queries,
        group_external_id: &str,
        s: &EngineSubject,
        version: i64,
    ) -> Result<DirectoryOutcome, DatastoreError> {
        check_subject(s)?;
        check_external_id(group_external_id, version)?;
        self.load_groups(q, &[group_external_id.to_string()])
            .await?;
        let group_id = {
            let Some(g) = self.groups.get_mut(group_external_id) else {
                return Ok(DirectoryOutcome::Unchanged);
            };
            if version < g.dir_group.version {
                return Ok(DirectoryOutcome::Stale);
            }
            if !g.found {
                return Ok(DirectoryOutcome::Unchanged);
            }
            g.dir_group.version = version;
            g.dirty = true;
            g.dir_group.group.group.id.clone()
        };
        self.load_members(
            q,
            &[Membership {
                group_id: group_id.clone(),
                subject: s.clone(),
            }],
        )
        .await?;
        if let Some(m) = self.members.get_mut(&group_id).and_then(|gm| gm.get_mut(s)) {
            if !m.now {
                return Ok(DirectoryOutcome::Unchanged);
            }
            m.now = false;
        }
        self.changes.push(Change {
            operation: "group.members".to_string(),
            before: None,
            after: Some(members_audit(&group_id, &[], std::slice::from_ref(s))),
        });
        Ok(DirectoryOutcome::Applied)
    }

    pub async fn replace_members(
        &mut self,
        q: &mut dyn Queries,
        group_external_id: &str,
        subjects: &[EngineSubject],
        version: i64,
    ) -> Result<(usize, usize, bool), DatastoreError> {
        for s in subjects {
            check_subject(s)?;
        }
        check_external_id(group_external_id, version)?;
        self.load_groups(q, &[group_external_id.to_string()])
            .await?;
        let group_id = {
            let Some(g) = self.groups.get(group_external_id) else {
                return Err(DatastoreError::NotFound(format!(
                    "directory group {group_external_id}"
                )));
            };
            if version < g.dir_group.version {
                return Ok((0, 0, true));
            }
            if g.found && g.dir_group.deleted && version == g.dir_group.version {
                return Ok((0, 0, false));
            }
            if !g.found || g.dir_group.deleted {
                return Err(DatastoreError::NotFound(format!(
                    "directory group {group_external_id}"
                )));
            }
            g.dir_group.group.group.id.clone()
        };

        let mut want = HashSet::new();
        let mut add = Vec::new();
        for s in subjects {
            if want.insert(s.clone()) {
                add.push(s.clone());
            }
        }
        self.load_subjects(q, &add).await?;
        for s in &add {
            if !self.subjects.get(s).is_some_and(|sub| sub.found) {
                return Err(DatastoreError::NotFound(format!("subject {s}")));
            }
        }
        self.flush(q).await?;
        let current = q.group_members(&self.tenant, &group_id).await?;
        let mut remove = Vec::new();
        for s in current {
            if !want.remove(&s) {
                remove.push(s);
            }
        }
        add.retain(|s| want.contains(s));
        if !add.is_empty() {
            let add_m: Vec<Membership> = add
                .iter()
                .map(|s| Membership {
                    group_id: group_id.clone(),
                    subject: s.clone(),
                })
                .collect();
            q.add_members_batch(&self.tenant, &add_m).await?;
        }
        if !remove.is_empty() {
            let rem_m: Vec<Membership> = remove
                .iter()
                .map(|s| Membership {
                    group_id: group_id.clone(),
                    subject: s.clone(),
                })
                .collect();
            q.remove_members_batch(&self.tenant, &rem_m).await?;
        }
        self.members.remove(&group_id);
        if let Some(g) = self.groups.get_mut(group_external_id) {
            g.dir_group.version = version;
            g.dirty = true;
        }
        for chunk in add.chunks(MAX_AUDIT_SUBJECTS) {
            self.changes.push(Change {
                operation: "group.members".to_string(),
                before: None,
                after: Some(members_audit(&group_id, chunk, &[])),
            });
        }
        for chunk in remove.chunks(MAX_AUDIT_SUBJECTS) {
            self.changes.push(Change {
                operation: "group.members".to_string(),
                before: None,
                after: Some(members_audit(&group_id, &[], chunk)),
            });
        }
        Ok((add.len(), remove.len(), false))
    }
}

fn check_version(version: i64) -> Result<(), DatastoreError> {
    if version < 1 {
        return Err(DatastoreError::Invalid(format!(
            "source version {version} is below 1"
        )));
    }
    Ok(())
}

fn check_directory_user(s: &EngineSubject, version: i64) -> Result<(), DatastoreError> {
    if s.r#type != SubjectType::User || s.id.is_empty() {
        return Err(DatastoreError::Invalid(format!(
            "directory subjects are users, got {s}"
        )));
    }
    check_version(version)
}

fn check_external_id(external_id: &str, version: i64) -> Result<(), DatastoreError> {
    if external_id.is_empty() {
        return Err(DatastoreError::Invalid(
            "a directory group needs an external id".to_string(),
        ));
    }
    check_version(version)
}

pub async fn op_apply_directory_changes(
    q: &mut dyn Queries,
    tenant: &str,
    changes: &[DirectoryChange],
    actor: &Actor,
) -> Result<(u32, u32, u32, u64), DatastoreError> {
    let rev = lock_provisioned_tenant(q, tenant).await?;
    let mut ws = DirectoryWorkingSet::new(tenant);
    let mut applied = 0u32;
    let mut skipped = 0u32;
    let mut stale = 0u32;

    for (i, c) in changes.iter().enumerate() {
        let v = c.source_version;
        let outcome = match &c.change {
            Some(DirectoryChangeVariant::UpsertSubject(rec)) => {
                let s = rec
                    .subject
                    .as_ref()
                    .ok_or_else(|| {
                        DatastoreError::Invalid(format!("changes[{i}]: subject needs an id"))
                    })
                    .and_then(|sub| {
                        EngineSubject::from_proto(sub)
                            .map_err(|e| DatastoreError::Invalid(format!("changes[{i}]: {e}")))
                    })?;
                if s.r#type != SubjectType::User {
                    return Err(DatastoreError::Invalid(format!(
                        "changes[{i}]: directory subjects are users, not {s}"
                    )));
                }
                let spec = SubjectSpec {
                    subject: s,
                    display_name: rec.display_name.clone(),
                    email: rec.email.clone(),
                };
                ws.upsert_subject(q, &spec, rec.active, v).await
            }
            Some(DirectoryChangeVariant::DeactivateSubject(sub)) => {
                let s = EngineSubject::from_proto(sub)
                    .map_err(|e| DatastoreError::Invalid(format!("changes[{i}]: {e}")))?;
                if s.r#type != SubjectType::User {
                    return Err(DatastoreError::Invalid(format!(
                        "changes[{i}]: directory subjects are users, not {s}"
                    )));
                }
                ws.deactivate_subject(q, &s, v).await
            }
            Some(DirectoryChangeVariant::UpsertGroup(g)) => {
                ws.upsert_group(q, &g.external_id, &g.name, v).await
            }
            Some(DirectoryChangeVariant::DeleteGroup(ext_id)) => {
                ws.delete_group(q, ext_id, v).await
            }
            Some(DirectoryChangeVariant::AddMember(m)) => {
                let s = m
                    .subject
                    .as_ref()
                    .ok_or_else(|| {
                        DatastoreError::Invalid(format!("changes[{i}]: subject needs an id"))
                    })
                    .and_then(|sub| {
                        EngineSubject::from_proto(sub)
                            .map_err(|e| DatastoreError::Invalid(format!("changes[{i}]: {e}")))
                    })?;
                ws.add_member(q, &m.group_external_id, &s, v).await
            }
            Some(DirectoryChangeVariant::RemoveMember(m)) => {
                let s = m
                    .subject
                    .as_ref()
                    .ok_or_else(|| {
                        DatastoreError::Invalid(format!("changes[{i}]: subject needs an id"))
                    })
                    .and_then(|sub| {
                        EngineSubject::from_proto(sub)
                            .map_err(|e| DatastoreError::Invalid(format!("changes[{i}]: {e}")))
                    })?;
                ws.remove_member(q, &m.group_external_id, &s, v).await
            }
            None => Err(DatastoreError::Invalid(format!(
                "changes[{i}]: the change sets nothing"
            ))),
        }?;
        match outcome {
            DirectoryOutcome::Applied => applied += 1,
            DirectoryOutcome::Stale => stale += 1,
            DirectoryOutcome::Unchanged => skipped += 1,
        }
    }
    ws.flush(q).await?;
    let new_rev = finish_tenant_write(q, tenant, rev, actor, ws.changes).await?;
    Ok((applied, skipped, stale, new_rev))
}

pub async fn op_replace_directory_group_members(
    q: &mut dyn Queries,
    tenant: &str,
    group_external_id: &str,
    subjects: &[EngineSubject],
    source_version: i64,
    actor: &Actor,
) -> Result<(u32, u32, bool, u64), DatastoreError> {
    let rev = lock_provisioned_tenant(q, tenant).await?;
    let mut ws = DirectoryWorkingSet::new(tenant);
    let (added, removed, stale) = ws
        .replace_members(q, group_external_id, subjects, source_version)
        .await?;
    ws.flush(q).await?;
    let new_rev = finish_tenant_write(q, tenant, rev, actor, ws.changes).await?;
    Ok((added as u32, removed as u32, stale, new_rev))
}
