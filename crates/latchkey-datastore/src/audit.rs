//! Audit log JSON payloads (`datastore/internal/write/audit.go`).

use serde::Serialize;

use latchkey_engine::{Binding as EngineBinding, Kind as EngineKind, Subject as EngineSubject};

use crate::types::{Group, Role, Subject};

fn is_empty_str(s: &str) -> bool {
    s.is_empty()
}

fn is_empty_slice<T>(s: &[T]) -> bool {
    s.is_empty()
}

#[derive(Debug, Clone, Serialize)]
pub struct PermissionPayload {
    pub kind_pattern: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RolePayload {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub description: String,
    pub permissions: Vec<PermissionPayload>,
}

pub fn role_audit(r: &Role) -> Vec<u8> {
    let payload = RolePayload {
        id: r.role.id.clone(),
        name: r.role.name.clone(),
        description: r.description.clone(),
        permissions: r
            .role
            .permissions
            .iter()
            .map(|p| PermissionPayload {
                kind_pattern: p.kind_pattern.clone(),
                action: p.action.as_str().to_string(),
            })
            .collect(),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct BindingPayload {
    pub id: String,
    pub role_id: String,
    pub member_type: String,
    pub member_id: String,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub kind: String,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub resource_id: String,
}

pub fn binding_audit(b: &EngineBinding) -> Vec<u8> {
    let payload = BindingPayload {
        id: b.id.clone(),
        role_id: b.role_id.clone(),
        member_type: b.member_type.as_str().to_string(),
        member_id: b.member_id.clone(),
        kind: b.kind.clone(),
        resource_id: b.resource_id.clone(),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupPayload {
    pub id: String,
    pub name: String,
    pub source: String,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub external_id: String,
}

pub fn group_audit(g: &Group) -> Vec<u8> {
    let payload = GroupPayload {
        id: g.group.id.clone(),
        name: g.group.name.clone(),
        source: g.source.as_str().to_string(),
        external_id: g.external_id.clone(),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct SubjectRef {
    pub r#type: String,
    pub id: String,
}

pub fn subject_refs(subjects: &[EngineSubject]) -> Vec<SubjectRef> {
    subjects
        .iter()
        .map(|s| SubjectRef {
            r#type: s.r#type.as_str().to_string(),
            id: s.id.clone(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct SubjectPayload {
    pub r#type: String,
    pub id: String,
    pub active: bool,
    pub source: String,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub display_name: String,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub email: String,
}

pub fn subject_audit(s: &Subject) -> Vec<u8> {
    let payload = SubjectPayload {
        r#type: s.record.subject.r#type.as_str().to_string(),
        id: s.record.subject.id.clone(),
        active: s.record.active,
        source: s.source.as_str().to_string(),
        display_name: s.display_name.clone(),
        email: s.email.clone(),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct MembersPayload {
    pub group_id: String,
    #[serde(skip_serializing_if = "is_empty_slice")]
    pub added: Vec<SubjectRef>,
    #[serde(skip_serializing_if = "is_empty_slice")]
    pub removed: Vec<SubjectRef>,
}

pub fn members_audit(
    group_id: &str,
    added: &[EngineSubject],
    removed: &[EngineSubject],
) -> Vec<u8> {
    let payload = MembersPayload {
        group_id: group_id.to_string(),
        added: subject_refs(added),
        removed: subject_refs(removed),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct PurgePayload {
    pub kind: String,
    pub resource_id: String,
}

pub fn purge_audit(kind: &str, resource_id: &str) -> Vec<u8> {
    let payload = PurgePayload {
        kind: kind.to_string(),
        resource_id: resource_id.to_string(),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct KindPayload {
    pub name: String,
    pub actions: Vec<String>,
    pub admin_only: bool,
    pub resource_scoped: bool,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub parent_kind: String,
    pub retired: bool,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub display_name: String,
}

pub fn kind_audit(k: &EngineKind) -> Vec<u8> {
    let payload = KindPayload {
        name: k.name.clone(),
        actions: k.actions.iter().map(|a| a.as_str().to_string()).collect(),
        admin_only: k.admin_only,
        resource_scoped: k.resource_scoped,
        parent_kind: k.parent_kind.clone(),
        retired: k.retired,
        display_name: k.display_name.clone(),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StoredDomain {
    pub name: String,
    pub owner: EngineSubject,
    pub newest_version: String,
    pub display_name: String,
    pub logo_url: String,
    pub db_role: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainPayload {
    pub name: String,
    pub owner: SubjectRef,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub display_name: String,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub logo_url: String,
    #[serde(skip_serializing_if = "is_empty_str")]
    pub db_role: String,
}

pub fn domain_audit(d: &StoredDomain) -> Vec<u8> {
    let payload = DomainPayload {
        name: d.name.clone(),
        owner: SubjectRef {
            r#type: d.owner.r#type.as_str().to_string(),
            id: d.owner.id.clone(),
        },
        display_name: d.display_name.clone(),
        logo_url: d.logo_url.clone(),
        db_role: d.db_role.clone(),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}
