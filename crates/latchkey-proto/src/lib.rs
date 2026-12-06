#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! `latchkey-proto`: Protobuf / ConnectRPC types, service procedure constants, and custom options for `latchkey.v1`.

pub mod connect;
pub mod descriptors;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use connect::*;
pub use descriptors::*;

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

// ============================================================================
// common.proto
// ============================================================================

/// `Action` is the one fixed vocabulary every product shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(i32)]
pub enum Action {
    #[default]
    Unspecified = 0,
    Read = 1,
    Create = 2,
    Update = 3,
    Delete = 4,
    Invoke = 5,
    Use = 6,
    Unknown(i32),
}

impl Action {
    pub const fn as_proto_name(self) -> &'static str {
        match self {
            Self::Unspecified => "ACTION_UNSPECIFIED",
            Self::Read => "ACTION_READ",
            Self::Create => "ACTION_CREATE",
            Self::Update => "ACTION_UPDATE",
            Self::Delete => "ACTION_DELETE",
            Self::Invoke => "ACTION_INVOKE",
            Self::Use => "ACTION_USE",
            Self::Unknown(_) => "ACTION_UNKNOWN",
        }
    }

    pub const fn as_short_name(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Read => "read",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Invoke => "invoke",
            Self::Use => "use",
            Self::Unknown(_) => "unknown",
        }
    }

    pub fn from_name_or_number(s: &str) -> Option<Self> {
        match s {
            "ACTION_UNSPECIFIED" | "unspecified" | "0" => Some(Self::Unspecified),
            "ACTION_READ" | "read" | "1" => Some(Self::Read),
            "ACTION_CREATE" | "create" | "2" => Some(Self::Create),
            "ACTION_UPDATE" | "update" | "3" => Some(Self::Update),
            "ACTION_DELETE" | "delete" | "4" => Some(Self::Delete),
            "ACTION_INVOKE" | "invoke" | "5" => Some(Self::Invoke),
            "ACTION_USE" | "use" | "6" => Some(Self::Use),
            _ => None,
        }
    }

    pub const fn is_valid(self) -> bool {
        matches!(
            self,
            Self::Read | Self::Create | Self::Update | Self::Delete | Self::Invoke | Self::Use
        )
    }

    pub const fn is_tenant_scoped(self) -> bool {
        matches!(self, Self::Read | Self::Create)
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown(n) => write!(f, "{n}"),
            other => f.write_str(other.as_proto_name()),
        }
    }
}

impl Serialize for Action {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_proto_name())
    }
}

impl<'de> Deserialize<'de> for Action {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Str(String),
            Num(i32),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Str(s) => Self::from_name_or_number(&s)
                .ok_or_else(|| serde::de::Error::custom(format!("unknown Action {s:?}"))),
            Repr::Num(0) => Ok(Self::Unspecified),
            Repr::Num(1) => Ok(Self::Read),
            Repr::Num(2) => Ok(Self::Create),
            Repr::Num(3) => Ok(Self::Update),
            Repr::Num(4) => Ok(Self::Delete),
            Repr::Num(5) => Ok(Self::Invoke),
            Repr::Num(6) => Ok(Self::Use),
            Repr::Num(n) => Ok(Self::Unknown(n)),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionList {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<Action>,
}

/// `SubjectType` says whether a subject is a user or a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SubjectType {
    #[default]
    Unspecified = 0,
    User = 1,
    Service = 2,
}

impl SubjectType {
    pub const fn as_proto_name(self) -> &'static str {
        match self {
            Self::Unspecified => "SUBJECT_TYPE_UNSPECIFIED",
            Self::User => "SUBJECT_TYPE_USER",
            Self::Service => "SUBJECT_TYPE_SERVICE",
        }
    }
}

impl Serialize for SubjectType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_proto_name())
    }
}

impl<'de> Deserialize<'de> for SubjectType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Str(String),
            Num(i32),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Str(s) => match s.as_str() {
                "SUBJECT_TYPE_UNSPECIFIED" | "unspecified" | "" => Ok(Self::Unspecified),
                "SUBJECT_TYPE_USER" | "user" => Ok(Self::User),
                "SUBJECT_TYPE_SERVICE" | "service" => Ok(Self::Service),
                _ => Err(serde::de::Error::custom(format!(
                    "unknown SubjectType {s:?}"
                ))),
            },
            Repr::Num(0) => Ok(Self::Unspecified),
            Repr::Num(1) => Ok(Self::User),
            Repr::Num(2) => Ok(Self::Service),
            Repr::Num(n) => Err(serde::de::Error::custom(format!("unknown SubjectType {n}"))),
        }
    }
}

/// `Subject` is a user or a service.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Subject {
    #[serde(default)]
    pub r#type: SubjectType,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
}

impl Subject {
    pub fn user(id: impl Into<String>) -> Self {
        Self {
            r#type: SubjectType::User,
            id: id.into(),
        }
    }

    pub fn service(id: impl Into<String>) -> Self {
        Self {
            r#type: SubjectType::Service,
            id: id.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceRef {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeVariant {
    Tenant,
    Resource(ResourceRef),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    pub scope: Option<ScopeVariant>,
}

impl Scope {
    pub fn tenant() -> Self {
        Self {
            scope: Some(ScopeVariant::Tenant),
        }
    }

    pub fn resource(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            scope: Some(ScopeVariant::Resource(ResourceRef {
                kind: kind.into(),
                id: id.into(),
            })),
        }
    }

    pub fn is_tenant(&self) -> bool {
        matches!(self.scope, Some(ScopeVariant::Tenant))
    }

    pub fn as_resource(&self) -> Option<&ResourceRef> {
        match &self.scope {
            Some(ScopeVariant::Resource(r)) => Some(r),
            _ => None,
        }
    }
}

impl Serialize for Scope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(1))?;
        match &self.scope {
            Some(ScopeVariant::Tenant) => {
                map.serialize_entry("tenant", &serde_json::json!({}))?;
            }
            Some(ScopeVariant::Resource(r)) => {
                map.serialize_entry("resource", r)?;
            }
            None => {}
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawScope {
            tenant: Option<serde_json::Value>,
            resource: Option<ResourceRef>,
        }
        let raw = RawScope::deserialize(deserializer)?;
        let scope = if let Some(res) = raw.resource {
            Some(ScopeVariant::Resource(res))
        } else if raw.tenant.is_some() {
            Some(ScopeVariant::Tenant)
        } else {
            None
        };
        Ok(Self { scope })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberVariant {
    Subject(Subject),
    GroupId(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Member {
    pub member: Option<MemberVariant>,
}

impl Member {
    pub fn subject(s: Subject) -> Self {
        Self {
            member: Some(MemberVariant::Subject(s)),
        }
    }

    pub fn group_id(id: impl Into<String>) -> Self {
        Self {
            member: Some(MemberVariant::GroupId(id.into())),
        }
    }

    pub fn as_subject(&self) -> Option<&Subject> {
        match &self.member {
            Some(MemberVariant::Subject(s)) => Some(s),
            _ => None,
        }
    }

    pub fn as_group_id(&self) -> Option<&str> {
        match &self.member {
            Some(MemberVariant::GroupId(id)) => Some(id.as_str()),
            _ => None,
        }
    }
}

impl Serialize for Member {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(1))?;
        match &self.member {
            Some(MemberVariant::Subject(s)) => {
                map.serialize_entry("subject", s)?;
            }
            Some(MemberVariant::GroupId(id)) => {
                map.serialize_entry("groupId", id)?;
            }
            None => {}
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawMember {
            subject: Option<Subject>,
            #[serde(alias = "group_id")]
            group_id: Option<String>,
        }
        let raw = RawMember::deserialize(deserializer)?;
        let member = if let Some(s) = raw.subject {
            Some(MemberVariant::Subject(s))
        } else {
            raw.group_id.map(MemberVariant::GroupId)
        };
        Ok(Self { member })
    }
}

/// `Kind` is a resource type within a domain, such as `filament.pipeline`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Kind {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<Action>,
    #[serde(default, alias = "admin_only", skip_serializing_if = "is_false")]
    pub admin_only: bool,
    #[serde(default, alias = "resource_scoped", skip_serializing_if = "is_false")]
    pub resource_scoped: bool,
    #[serde(
        default,
        alias = "parent_kind",
        skip_serializing_if = "String::is_empty"
    )]
    pub parent_kind: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub retired: bool,
    #[serde(
        default,
        alias = "display_name",
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
    #[serde(skip)]
    pub has_unknown_fields: bool,
}

/// `Domain` is a product that registers kinds, such as `filament`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Domain {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(
        default,
        alias = "display_name",
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
    #[serde(default, alias = "logo_url", skip_serializing_if = "String::is_empty")]
    pub logo_url: String,
    #[serde(skip)]
    pub has_unknown_fields: bool,
}

/// `Requirement` is one check an RPC needs before its handler runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Requirement {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default)]
    pub action: Action,
    #[serde(default, alias = "id_field", skip_serializing_if = "String::is_empty")]
    pub id_field: String,
    #[serde(
        default,
        alias = "resolve_parent",
        skip_serializing_if = "String::is_empty"
    )]
    pub resolve_parent: String,
    #[serde(default, alias = "if_set", skip_serializing_if = "String::is_empty")]
    pub if_set: String,
    #[serde(
        default,
        alias = "unless_set",
        skip_serializing_if = "String::is_empty"
    )]
    pub unless_set: String,
    #[serde(skip)]
    pub has_unknown_fields: bool,
}

// ============================================================================
// pagination.proto
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaginationRequest {
    #[serde(default, alias = "page_size", skip_serializing_if = "is_zero_i32")]
    pub page_size: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaginationResponse {
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub total: i32,
    #[serde(
        default,
        alias = "previous_cursor",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_cursor: Option<String>,
    #[serde(
        default,
        alias = "next_cursor",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<String>,
}

// ============================================================================
// domain.proto
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterDomainRequest {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<Kind>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(
        default,
        alias = "retired_kinds",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub retired_kinds: Vec<String>,
    #[serde(
        default,
        alias = "retired_actions",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub retired_actions: BTreeMap<String, ActionList>,
    #[serde(
        default,
        alias = "display_name",
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
    #[serde(default, alias = "logo_url", skip_serializing_if = "String::is_empty")]
    pub logo_url: String,
    #[serde(default, alias = "validate_only", skip_serializing_if = "is_false")]
    pub validate_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainChange {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterDomainResponse {
    #[serde(default, skip_serializing_if = "is_false")]
    pub changed: bool,
    #[serde(
        default,
        alias = "newest_version",
        skip_serializing_if = "String::is_empty"
    )]
    pub newest_version: String,
    #[serde(
        default,
        alias = "instance_revision",
        skip_serializing_if = "is_zero_u64"
    )]
    pub instance_revision: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<DomainChange>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListDomainsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationRequest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListDomainsResponse {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<Domain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationResponse>,
    #[serde(
        default,
        alias = "instance_revision",
        skip_serializing_if = "is_zero_u64"
    )]
    pub instance_revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListKindsRequest {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, alias = "include_retired", skip_serializing_if = "is_false")]
    pub include_retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationRequest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListKindsResponse {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<Kind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationResponse>,
    #[serde(
        default,
        alias = "instance_revision",
        skip_serializing_if = "is_zero_u64"
    )]
    pub instance_revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetireKindRequest {
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetireKindResponse {
    #[serde(
        default,
        alias = "instance_revision",
        skip_serializing_if = "is_zero_u64"
    )]
    pub instance_revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestoreKindRequest {
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestoreKindResponse {
    #[serde(
        default,
        alias = "instance_revision",
        skip_serializing_if = "is_zero_u64"
    )]
    pub instance_revision: u64,
}

// ============================================================================
// tenants.proto
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnsureTenantRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(
        default,
        alias = "first_admin",
        skip_serializing_if = "Option::is_none"
    )]
    pub first_admin: Option<Subject>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnsureTenantResponse {
    #[serde(default, skip_serializing_if = "is_false")]
    pub created: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, alias = "admin_bound", skip_serializing_if = "is_false")]
    pub admin_bound: bool,
}

// ============================================================================
// authorization.proto
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DenyReason {
    #[default]
    Unspecified = 0,
    NoBinding = 1,
    SubjectUnknown = 2,
    SubjectInactive = 3,
    RevisionTimeout = 4,
    ImpersonationNotAllowed = 5,
}

impl DenyReason {
    pub const fn as_proto_name(self) -> &'static str {
        match self {
            Self::Unspecified => "DENY_REASON_UNSPECIFIED",
            Self::NoBinding => "DENY_REASON_NO_BINDING",
            Self::SubjectUnknown => "DENY_REASON_SUBJECT_UNKNOWN",
            Self::SubjectInactive => "DENY_REASON_SUBJECT_INACTIVE",
            Self::RevisionTimeout => "DENY_REASON_REVISION_TIMEOUT",
            Self::ImpersonationNotAllowed => "DENY_REASON_IMPERSONATION_NOT_ALLOWED",
        }
    }

    pub const fn as_short_name(self) -> &'static str {
        match self {
            Self::Unspecified => "",
            Self::NoBinding => "no_binding",
            Self::SubjectUnknown => "subject_unknown",
            Self::SubjectInactive => "subject_inactive",
            Self::RevisionTimeout => "revision_timeout",
            Self::ImpersonationNotAllowed => "impersonation_not_allowed",
        }
    }
}

impl Serialize for DenyReason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_proto_name())
    }
}

impl<'de> Deserialize<'de> for DenyReason {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Str(String),
            Num(i32),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Str(s) => match s.as_str() {
                "DENY_REASON_UNSPECIFIED" | "" => Ok(Self::Unspecified),
                "DENY_REASON_NO_BINDING" | "no_binding" => Ok(Self::NoBinding),
                "DENY_REASON_SUBJECT_UNKNOWN" | "subject_unknown" => Ok(Self::SubjectUnknown),
                "DENY_REASON_SUBJECT_INACTIVE" | "subject_inactive" => Ok(Self::SubjectInactive),
                "DENY_REASON_REVISION_TIMEOUT" | "revision_timeout" => Ok(Self::RevisionTimeout),
                "DENY_REASON_IMPERSONATION_NOT_ALLOWED" | "impersonation_not_allowed" => {
                    Ok(Self::ImpersonationNotAllowed)
                }
                _ => Err(serde::de::Error::custom(format!(
                    "unknown DenyReason {s:?}"
                ))),
            },
            Repr::Num(0) => Ok(Self::Unspecified),
            Repr::Num(1) => Ok(Self::NoBinding),
            Repr::Num(2) => Ok(Self::SubjectUnknown),
            Repr::Num(3) => Ok(Self::SubjectInactive),
            Repr::Num(4) => Ok(Self::RevisionTimeout),
            Repr::Num(5) => Ok(Self::ImpersonationNotAllowed),
            Repr::Num(n) => Err(serde::de::Error::custom(format!("unknown DenyReason {n}"))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub action: Action,
    #[serde(
        default,
        alias = "resource_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub resource_id: String,
    #[serde(default, alias = "min_revision", skip_serializing_if = "is_zero_u64")]
    pub min_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Subject>,
    #[serde(
        default,
        alias = "min_instance_revision",
        skip_serializing_if = "is_zero_u64"
    )]
    pub min_instance_revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckResponse {
    #[serde(default, skip_serializing_if = "is_false")]
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(
        default,
        alias = "binding_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub binding_id: String,
    #[serde(default)]
    pub reason: DenyReason,
    #[serde(
        default,
        alias = "instance_revision",
        skip_serializing_if = "is_zero_u64"
    )]
    pub instance_revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckBatchRequest {
    #[serde(default)]
    pub checks: Vec<CheckRequest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckBatchResponse {
    #[serde(default)]
    pub results: Vec<CheckResponse>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(
        default,
        alias = "instance_revision",
        skip_serializing_if = "is_zero_u64"
    )]
    pub instance_revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExplainAccessRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default)]
    pub action: Action,
    #[serde(
        default,
        alias = "resource_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub resource_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectiveBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<Binding>,
    #[serde(
        default,
        alias = "via_group_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub via_group_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExplainAccessResponse {
    #[serde(default, alias = "subject_known", skip_serializing_if = "is_false")]
    pub subject_known: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectRecord>,
    #[serde(default, alias = "group_ids", skip_serializing_if = "Vec::is_empty")]
    pub group_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<EffectiveBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<CheckResponse>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(
        default,
        alias = "instance_revision",
        skip_serializing_if = "is_zero_u64"
    )]
    pub instance_revision: u64,
}

// ============================================================================
// roles.proto
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Permission {
    #[serde(default, alias = "kind_pattern")]
    pub kind_pattern: String,
    #[serde(default)]
    pub action: Action,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Role {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub builtin: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<Permission>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub etag: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListRolesRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationRequest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListRolesResponse {
    #[serde(default)]
    pub roles: Vec<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationResponse>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetRoleRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub role: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetRoleResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRoleRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub permissions: Vec<Permission>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRoleResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateRoleRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub permissions: Vec<Permission>,
    #[serde(default)]
    pub etag: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateRoleResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteRoleRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub role: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteRoleResponse {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

// ============================================================================
// bindings.proto
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[serde(
        default,
        alias = "created_by",
        skip_serializing_if = "String::is_empty"
    )]
    pub created_by: String,
    #[serde(default, alias = "created_at", skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateBindingRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateBindingResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<Binding>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteBindingRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, alias = "binding_id")]
    pub binding_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteBindingResponse {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListBindingsRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<Member>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationRequest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListBindingsResponse {
    #[serde(default)]
    pub bindings: Vec<Binding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationResponse>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PurgeResourceRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default, alias = "resource_id")]
    pub resource_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PurgeResourceResponse {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

// ============================================================================
// groups.proto
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GroupSource {
    #[default]
    Unspecified = 0,
    Manual = 1,
    Directory = 2,
    Scim = 3,
    Builtin = 4,
}

impl GroupSource {
    pub const fn as_proto_name(self) -> &'static str {
        match self {
            Self::Unspecified => "GROUP_SOURCE_UNSPECIFIED",
            Self::Manual => "GROUP_SOURCE_MANUAL",
            Self::Directory => "GROUP_SOURCE_DIRECTORY",
            Self::Scim => "GROUP_SOURCE_SCIM",
            Self::Builtin => "GROUP_SOURCE_BUILTIN",
        }
    }
}

impl Serialize for GroupSource {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_proto_name())
    }
}

impl<'de> Deserialize<'de> for GroupSource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Str(String),
            Num(i32),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Str(s) => match s.as_str() {
                "GROUP_SOURCE_UNSPECIFIED" | "" => Ok(Self::Unspecified),
                "GROUP_SOURCE_MANUAL" | "manual" => Ok(Self::Manual),
                "GROUP_SOURCE_DIRECTORY" | "directory" => Ok(Self::Directory),
                "GROUP_SOURCE_SCIM" | "scim" => Ok(Self::Scim),
                "GROUP_SOURCE_BUILTIN" | "builtin" => Ok(Self::Builtin),
                _ => Err(serde::de::Error::custom(format!(
                    "unknown GroupSource {s:?}"
                ))),
            },
            Repr::Num(0) => Ok(Self::Unspecified),
            Repr::Num(1) => Ok(Self::Manual),
            Repr::Num(2) => Ok(Self::Directory),
            Repr::Num(3) => Ok(Self::Scim),
            Repr::Num(4) => Ok(Self::Builtin),
            Repr::Num(n) => Err(serde::de::Error::custom(format!("unknown GroupSource {n}"))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Group {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub source: GroupSource,
    #[serde(
        default,
        alias = "external_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub external_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateGroupRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateGroupResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Group>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateGroupRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, alias = "group_id")]
    pub group_id: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateGroupResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Group>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteGroupRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, alias = "group_id")]
    pub group_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteGroupResponse {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListGroupsRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationRequest>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub search: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListGroupsResponse {
    #[serde(default)]
    pub groups: Vec<Group>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationResponse>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddMembersRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, alias = "group_id")]
    pub group_id: String,
    #[serde(default)]
    pub subjects: Vec<Subject>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddMembersResponse {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoveMembersRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, alias = "group_id")]
    pub group_id: String,
    #[serde(default)]
    pub subjects: Vec<Subject>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoveMembersResponse {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListMembersRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, alias = "group_id")]
    pub group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationRequest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListMembersResponse {
    #[serde(default)]
    pub subjects: Vec<Subject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationResponse>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

// ============================================================================
// subjects.proto
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SubjectSource {
    #[default]
    Unspecified = 0,
    Jit = 1,
    Manual = 2,
    Directory = 3,
    Scim = 4,
}

impl SubjectSource {
    pub const fn as_proto_name(self) -> &'static str {
        match self {
            Self::Unspecified => "SUBJECT_SOURCE_UNSPECIFIED",
            Self::Jit => "SUBJECT_SOURCE_JIT",
            Self::Manual => "SUBJECT_SOURCE_MANUAL",
            Self::Directory => "SUBJECT_SOURCE_DIRECTORY",
            Self::Scim => "SUBJECT_SOURCE_SCIM",
        }
    }
}

impl Serialize for SubjectSource {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_proto_name())
    }
}

impl<'de> Deserialize<'de> for SubjectSource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Str(String),
            Num(i32),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Str(s) => match s.as_str() {
                "SUBJECT_SOURCE_UNSPECIFIED" | "" => Ok(Self::Unspecified),
                "SUBJECT_SOURCE_JIT" | "jit" => Ok(Self::Jit),
                "SUBJECT_SOURCE_MANUAL" | "manual" => Ok(Self::Manual),
                "SUBJECT_SOURCE_DIRECTORY" | "directory" => Ok(Self::Directory),
                "SUBJECT_SOURCE_SCIM" | "scim" => Ok(Self::Scim),
                _ => Err(serde::de::Error::custom(format!(
                    "unknown SubjectSource {s:?}"
                ))),
            },
            Repr::Num(0) => Ok(Self::Unspecified),
            Repr::Num(1) => Ok(Self::Jit),
            Repr::Num(2) => Ok(Self::Manual),
            Repr::Num(3) => Ok(Self::Directory),
            Repr::Num(4) => Ok(Self::Scim),
            Repr::Num(n) => Err(serde::de::Error::custom(format!(
                "unknown SubjectSource {n}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubjectRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    #[serde(default)]
    pub source: SubjectSource,
    #[serde(default, skip_serializing_if = "is_false")]
    pub active: bool,
    #[serde(
        default,
        alias = "display_name",
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddSubjectRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    #[serde(
        default,
        alias = "display_name",
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddSubjectResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectRecord>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetSubjectRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetSubjectResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectRecord>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListSubjectsRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationRequest>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub search: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListSubjectsResponse {
    #[serde(default)]
    pub subjects: Vec<SubjectRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationResponse>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetSubjectActiveRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetSubjectActiveResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectRecord>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSubjectRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    #[serde(
        default,
        alias = "display_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSubjectResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectRecord>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
}

// ============================================================================
// directory.proto
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectoryGroup {
    #[serde(default, alias = "external_id")]
    pub external_id: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupMemberChange {
    #[serde(default, alias = "group_external_id")]
    pub group_external_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryChangeVariant {
    UpsertSubject(SubjectRecord),
    DeactivateSubject(Subject),
    UpsertGroup(DirectoryGroup),
    DeleteGroup(String),
    AddMember(GroupMemberChange),
    RemoveMember(GroupMemberChange),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryChange {
    pub source_version: i64,
    pub change: Option<DirectoryChangeVariant>,
}

impl Serialize for DirectoryChange {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("sourceVersion", &self.source_version)?;
        match &self.change {
            Some(DirectoryChangeVariant::UpsertSubject(s)) => {
                map.serialize_entry("upsertSubject", s)?;
            }
            Some(DirectoryChangeVariant::DeactivateSubject(s)) => {
                map.serialize_entry("deactivateSubject", s)?;
            }
            Some(DirectoryChangeVariant::UpsertGroup(g)) => {
                map.serialize_entry("upsertGroup", g)?;
            }
            Some(DirectoryChangeVariant::DeleteGroup(id)) => {
                map.serialize_entry("deleteGroup", id)?;
            }
            Some(DirectoryChangeVariant::AddMember(m)) => {
                map.serialize_entry("addMember", m)?;
            }
            Some(DirectoryChangeVariant::RemoveMember(m)) => {
                map.serialize_entry("removeMember", m)?;
            }
            None => {}
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for DirectoryChange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawDirectoryChange {
            #[serde(default, alias = "source_version")]
            source_version: i64,
            #[serde(alias = "upsert_subject")]
            upsert_subject: Option<SubjectRecord>,
            #[serde(alias = "deactivate_subject")]
            deactivate_subject: Option<Subject>,
            #[serde(alias = "upsert_group")]
            upsert_group: Option<DirectoryGroup>,
            #[serde(alias = "delete_group")]
            delete_group: Option<String>,
            #[serde(alias = "add_member")]
            add_member: Option<GroupMemberChange>,
            #[serde(alias = "remove_member")]
            remove_member: Option<GroupMemberChange>,
        }
        let raw = RawDirectoryChange::deserialize(deserializer)?;
        let change = if let Some(s) = raw.upsert_subject {
            Some(DirectoryChangeVariant::UpsertSubject(s))
        } else if let Some(s) = raw.deactivate_subject {
            Some(DirectoryChangeVariant::DeactivateSubject(s))
        } else if let Some(g) = raw.upsert_group {
            Some(DirectoryChangeVariant::UpsertGroup(g))
        } else if let Some(id) = raw.delete_group {
            Some(DirectoryChangeVariant::DeleteGroup(id))
        } else if let Some(m) = raw.add_member {
            Some(DirectoryChangeVariant::AddMember(m))
        } else {
            raw.remove_member.map(DirectoryChangeVariant::RemoveMember)
        };
        Ok(Self {
            source_version: raw.source_version,
            change,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyDirectoryChangesRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub changes: Vec<DirectoryChange>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyDirectoryChangesResponse {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub applied: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub skipped: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub stale: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplaceDirectoryGroupMembersRequest {
    #[serde(default)]
    pub tenant: String,
    #[serde(default, alias = "group_external_id")]
    pub group_external_id: String,
    #[serde(default, alias = "source_version")]
    pub source_version: i64,
    #[serde(default)]
    pub subjects: Vec<Subject>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplaceDirectoryGroupMembersResponse {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub added: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub removed: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stale: bool,
}

// ============================================================================
// audit.proto
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revision: u64,
    #[serde(default)]
    pub actor: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub impersonator: String,
    #[serde(default)]
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<serde_json::Value>,
    #[serde(default, alias = "created_at", skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListAuditEntriesRequest {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub entity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationRequest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListAuditEntriesResponse {
    #[serde(default)]
    pub entries: Vec<AuditEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<PaginationResponse>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_action_serde() {
        let json = serde_json::to_string(&Action::Update).unwrap();
        assert_eq!(json, "\"ACTION_UPDATE\"");
        let parsed: Action = serde_json::from_str("\"ACTION_UPDATE\"").unwrap();
        assert_eq!(parsed, Action::Update);
        let parsed_num: Action = serde_json::from_str("3").unwrap();
        assert_eq!(parsed_num, Action::Update);
    }

    #[test]
    fn test_procedure_normalization() {
        assert_eq!(
            normalize_procedure("/latchkey.v1.LatchkeyService/Check"),
            AUTHORIZATION_SERVICE_CHECK_PROCEDURE
        );
        assert_eq!(
            normalize_procedure(ROLE_SERVICE_CREATE_ROLE_PROCEDURE),
            ROLE_SERVICE_CREATE_ROLE_PROCEDURE
        );
    }

    #[test]
    fn test_scope_member_and_directory_change_serde() {
        let sc = Scope::resource("filament.pipeline", "p-123");
        let sc_json = serde_json::to_string(&sc).unwrap();
        let sc_back: Scope = serde_json::from_str(&sc_json).unwrap();
        assert_eq!(sc, sc_back);

        let mem = Member::group_id("99999999-0000-0000-0000-000000000001");
        let mem_json = serde_json::to_string(&mem).unwrap();
        let mem_back: Member = serde_json::from_str(&mem_json).unwrap();
        assert_eq!(mem, mem_back);

        let dc = DirectoryChange {
            source_version: 7,
            change: Some(DirectoryChangeVariant::DeleteGroup("ext-1".to_string())),
        };
        let dc_json = serde_json::to_string(&dc).unwrap();
        let dc_back: DirectoryChange = serde_json::from_str(&dc_json).unwrap();
        assert_eq!(dc, dc_back);
    }
}
