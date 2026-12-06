//! Datastore domain types, error taxonomy, and ETag calculation (`datastore/datastore.go`, `reader.go`, `writer.go`).

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use latchkey_engine::{
    Action, Binding as EngineBinding, Group as EngineGroup, Kind as EngineKind, MemberType,
    Permission, Role as EngineRole, SnapshotError, Subject as EngineSubject,
    SubjectRecord as EngineSubjectRecord,
};
use latchkey_proto::{ConnectCode, ConnectError};

/// Datastore error hierarchy mapping 1:1 to ConnectRPC status codes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DatastoreError {
    #[error("datastore: schema is behind this build; run server -migrate: {0}")]
    SchemaBehind(String),
    #[error("datastore: tenant not provisioned: {0}")]
    TenantNotProvisioned(String),
    #[error("datastore: not found: {0}")]
    NotFound(String),
    #[error("datastore: already exists: {0}")]
    Conflict(String),
    #[error("datastore: invalid: {0}")]
    Invalid(String),
    #[error("datastore: in use: {0}")]
    InUse(String),
    #[error("datastore: read only: {0}")]
    ReadOnly(String),
    #[error("datastore: last admin: {0}")]
    LastAdmin(String),
    #[error("datastore: stale: {0}")]
    Stale(String),
    #[error("datastore: not the owner: {0}")]
    NotOwner(String),
    #[error(
        "datastore/postgres: migrate needs latchkey_owner and schema latchkey owned by it (install.sql): {0}"
    )]
    Boundary(String),
    #[error("{0}")]
    Backend(String),
}

impl DatastoreError {
    pub fn to_connect_error(&self) -> ConnectError {
        match self {
            Self::Invalid(_) => ConnectError::new(ConnectCode::InvalidArgument, self.to_string()),
            Self::NotFound(_) | Self::TenantNotProvisioned(_) => {
                ConnectError::new(ConnectCode::NotFound, self.to_string())
            }
            Self::Conflict(_) => ConnectError::new(ConnectCode::AlreadyExists, self.to_string()),
            Self::InUse(_) | Self::ReadOnly(_) | Self::LastAdmin(_) => {
                ConnectError::new(ConnectCode::FailedPrecondition, self.to_string())
            }
            Self::NotOwner(_) => ConnectError::new(ConnectCode::PermissionDenied, self.to_string()),
            Self::Stale(_) => ConnectError::new(ConnectCode::Aborted, self.to_string()),
            Self::SchemaBehind(_) | Self::Boundary(_) | Self::Backend(_) => {
                ConnectError::new(ConnectCode::Internal, "internal error")
            }
        }
    }
}

impl From<DatastoreError> for SnapshotError {
    fn from(err: DatastoreError) -> Self {
        match err {
            DatastoreError::TenantNotProvisioned(t) => Self::TenantNotProvisioned(t),
            other => Self::Backend(other.to_string()),
        }
    }
}

/// Reports whether `id` can name a tenant: 1..=64 chars from `[A-Za-z0-9._-]`, and not `"instance"`.
pub fn valid_tenant_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != "instance"
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Canonicalizes a UUID string or returns `DatastoreError::NotFound`.
pub fn canonical_id(what: &str, id: &str) -> Result<String, DatastoreError> {
    Uuid::parse_str(id)
        .map(|u| u.hyphenated().to_string())
        .map_err(|_| DatastoreError::NotFound(format!("{what} {id:?}")))
}

/// Lowers ASCII letters only, matching SQLite `lower()` and Postgres `lower(... COLLATE "C")`.
pub fn ascii_lower(s: &str) -> String {
    s.chars().map(|c| c.to_ascii_lowercase()).collect()
}

/// Registered domain record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Domain {
    pub name: String,
    pub display_name: String,
    pub logo_url: String,
}

/// Notification emitted when a write commits. `tenant` is empty for instance-level writes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Notification {
    pub tenant: String,
    pub revision: u64,
    pub resync: bool,
}

/// Filter for `ListAudit` and `ListInstanceAudit`.
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub since: Option<DateTime<Utc>>,
    pub actor: String,
    pub entity: String,
}

/// Stored audit log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: String,
    pub tenant: String,
    pub revision: u64,
    pub actor: String,
    pub impersonator: String,
    pub operation: String,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
    pub created_at: DateTime<Utc>,
}

/// Pagination window (`Offset` and `Limit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    pub offset: usize,
    pub limit: usize,
}

impl Page {
    pub fn validate(&self) -> Result<(), DatastoreError> {
        if self.limit == 0 || self.limit > i32::MAX as usize || self.offset > i32::MAX as usize {
            return Err(DatastoreError::Invalid(format!("page {self:?}")));
        }
        Ok(())
    }
}

/// Filter for `ListBindings`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindingFilter {
    pub role: String,
    pub member_type: Option<MemberType>,
    pub member_id: String,
    pub tenant_scope: bool,
    pub kind: String,
    pub resource_id: String,
}

/// Actor recorded in the audit log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Actor {
    pub id: String,
    pub impersonator: String,
}

impl Actor {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            impersonator: String::new(),
        }
    }

    pub fn with_impersonator(id: impl Into<String>, impersonator: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            impersonator: impersonator.into(),
        }
    }
}

/// Specification for creating or updating a custom role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleSpec {
    pub name: String,
    pub description: String,
    pub permissions: Vec<Permission>,
}

/// Stored role with description and ETag calculation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Role {
    pub role: EngineRole,
    pub description: String,
}

impl Role {
    pub fn builtin(&self) -> bool {
        self.role.builtin()
    }

    /// Computes the 16-character hex ETag over `(ID, Description, sorted Permissions)` matching `writer.go`.
    pub fn etag(&self) -> String {
        let mut perms = self.role.permissions.clone();
        perms.sort();
        #[derive(Serialize)]
        struct EtagContent<'a> {
            #[serde(rename = "ID")]
            id: &'a str,
            #[serde(rename = "Description")]
            description: &'a str,
            #[serde(rename = "Permissions")]
            permissions: &'a [Permission],
        }
        let content = serde_json::to_vec(&EtagContent {
            id: &self.role.id,
            description: &self.description,
            permissions: &perms,
        })
        .unwrap_or_default();
        let sum = Sha256::digest(&content);
        hex::encode(&sum[..8])
    }
}

/// Specification for creating a binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingSpec {
    pub role: String,
    pub member_type: MemberType,
    pub member_id: String,
    pub kind: String,
    pub resource_id: String,
}

/// Stored binding record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub binding: EngineBinding,
    pub role: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum GroupSource {
    #[default]
    Manual,
    Directory,
    Scim,
    Builtin,
}

impl GroupSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Directory => "directory",
            Self::Scim => "scim",
            Self::Builtin => "builtin",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "directory" => Self::Directory,
            "scim" => Self::Scim,
            "builtin" => Self::Builtin,
            _ => Self::Manual,
        }
    }

    pub const fn to_proto(self) -> latchkey_proto::GroupSource {
        match self {
            Self::Manual => latchkey_proto::GroupSource::Manual,
            Self::Directory => latchkey_proto::GroupSource::Directory,
            Self::Scim => latchkey_proto::GroupSource::Scim,
            Self::Builtin => latchkey_proto::GroupSource::Builtin,
        }
    }
}

impl std::fmt::Display for GroupSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Group {
    pub group: EngineGroup,
    pub source: GroupSource,
    pub external_id: String,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum SubjectSource {
    #[default]
    Jit,
    Manual,
    Directory,
    Scim,
}

impl SubjectSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jit => "jit",
            Self::Manual => "manual",
            Self::Directory => "directory",
            Self::Scim => "scim",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "manual" => Self::Manual,
            "directory" => Self::Directory,
            "scim" => Self::Scim,
            _ => Self::Jit,
        }
    }

    pub const fn to_proto(self) -> latchkey_proto::SubjectSource {
        match self {
            Self::Jit => latchkey_proto::SubjectSource::Jit,
            Self::Manual => latchkey_proto::SubjectSource::Manual,
            Self::Directory => latchkey_proto::SubjectSource::Directory,
            Self::Scim => latchkey_proto::SubjectSource::Scim,
        }
    }
}

impl std::fmt::Display for SubjectSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubjectSpec {
    pub subject: EngineSubject,
    pub display_name: String,
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Subject {
    pub record: EngineSubjectRecord,
    pub source: SubjectSource,
    pub display_name: String,
    pub email: String,
}

/// Domain push specification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainSpec {
    pub name: String,
    pub version: String,
    pub kinds: Vec<EngineKind>,
    pub retired_kinds: Vec<String>,
    pub retired_actions: BTreeMap<String, Vec<Action>>,
    pub display_name: String,
    pub logo_url: String,
}

/// Outcome of a single directory sync change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryOutcome {
    Unchanged,
    Applied,
    Stale,
}

/// One change recorded by a write transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub operation: String,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}

/// Result of `RegisterDomain`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegisterDomainOutcome {
    pub changed: bool,
    pub newest_version: String,
    pub instance_revision: u64,
    pub changes: Vec<Change>,
}
