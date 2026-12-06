//! ConnectRPC / gRPC error codes, request/response envelopes, and procedure constants.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// ConnectRPC / gRPC status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectCode {
    Canceled,
    Unknown,
    InvalidArgument,
    DeadlineExceeded,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    ResourceExhausted,
    FailedPrecondition,
    Aborted,
    OutOfRange,
    Unimplemented,
    Internal,
    Unavailable,
    DataLoss,
    Unauthenticated,
}

impl ConnectCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Canceled => "canceled",
            Self::Unknown => "unknown",
            Self::InvalidArgument => "invalid_argument",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::PermissionDenied => "permission_denied",
            Self::ResourceExhausted => "resource_exhausted",
            Self::FailedPrecondition => "failed_precondition",
            Self::Aborted => "aborted",
            Self::OutOfRange => "out_of_range",
            Self::Unimplemented => "unimplemented",
            Self::Internal => "internal",
            Self::Unavailable => "unavailable",
            Self::DataLoss => "data_loss",
            Self::Unauthenticated => "unauthenticated",
        }
    }

    pub fn from_wire(code: &str) -> Self {
        match code {
            "canceled" => Self::Canceled,
            "invalid_argument" => Self::InvalidArgument,
            "deadline_exceeded" => Self::DeadlineExceeded,
            "not_found" => Self::NotFound,
            "already_exists" => Self::AlreadyExists,
            "permission_denied" => Self::PermissionDenied,
            "resource_exhausted" => Self::ResourceExhausted,
            "failed_precondition" => Self::FailedPrecondition,
            "aborted" => Self::Aborted,
            "out_of_range" => Self::OutOfRange,
            "unimplemented" => Self::Unimplemented,
            "internal" => Self::Internal,
            "unavailable" => Self::Unavailable,
            "data_loss" => Self::DataLoss,
            "unauthenticated" => Self::Unauthenticated,
            _ => Self::Unknown,
        }
    }

    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidArgument | Self::FailedPrecondition | Self::OutOfRange => 400,
            Self::Unauthenticated => 401,
            Self::PermissionDenied => 403,
            Self::NotFound => 404,
            Self::Canceled | Self::DeadlineExceeded => 408,
            Self::AlreadyExists | Self::Aborted => 409,
            Self::ResourceExhausted => 429,
            Self::Unimplemented => 501,
            Self::Unavailable => 503,
            Self::Unknown | Self::Internal | Self::DataLoss => 500,
        }
    }
}

impl std::fmt::Display for ConnectCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// ConnectRPC error carrying a `ConnectCode` and message.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[error("{code}: {message}")]
pub struct ConnectError {
    pub code: ConnectCode,
    pub message: String,
}

impl ConnectError {
    pub fn new(code: ConnectCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn invalid_argument(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::InvalidArgument, msg)
    }

    pub fn unauthenticated(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::Unauthenticated, msg)
    }

    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::PermissionDenied, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::NotFound, msg)
    }

    pub fn already_exists(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::AlreadyExists, msg)
    }

    pub fn failed_precondition(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::FailedPrecondition, msg)
    }

    pub fn aborted(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::Aborted, msg)
    }

    pub fn unimplemented(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::Unimplemented, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::Internal, msg)
    }

    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self::new(ConnectCode::Unavailable, msg)
    }
}

/// ConnectRPC request wrapper carrying headers and message payload.
#[derive(Debug, Clone, Default)]
pub struct ConnectRequest<T> {
    pub msg: T,
    pub headers: BTreeMap<String, String>,
    pub procedure: String,
    pub is_client: bool,
}

impl<T> ConnectRequest<T> {
    pub fn new(msg: T) -> Self {
        Self {
            msg,
            headers: BTreeMap::new(),
            procedure: String::new(),
            is_client: false,
        }
    }

    pub fn with_procedure(mut self, procedure: impl Into<String>) -> Self {
        self.procedure = procedure.into();
        self
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers
            .insert(key.into().to_ascii_lowercase(), value.into());
        self
    }

    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// ConnectRPC response wrapper.
#[derive(Debug, Clone, Default)]
pub struct ConnectResponse<T> {
    pub msg: T,
    pub headers: BTreeMap<String, String>,
}

impl<T> ConnectResponse<T> {
    pub fn new(msg: T) -> Self {
        Self {
            msg,
            headers: BTreeMap::new(),
        }
    }
}

// Canonical ConnectRPC procedure paths (matching `latchkeyv1connect` in Go).
pub const DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE: &str =
    "/latchkey.v1.DomainService/RegisterDomain";
pub const DOMAIN_SERVICE_LIST_DOMAINS_PROCEDURE: &str = "/latchkey.v1.DomainService/ListDomains";
pub const DOMAIN_SERVICE_LIST_KINDS_PROCEDURE: &str = "/latchkey.v1.DomainService/ListKinds";
pub const DOMAIN_SERVICE_RETIRE_KIND_PROCEDURE: &str = "/latchkey.v1.DomainService/RetireKind";
pub const DOMAIN_SERVICE_RESTORE_KIND_PROCEDURE: &str = "/latchkey.v1.DomainService/RestoreKind";

pub const TENANT_SERVICE_ENSURE_TENANT_PROCEDURE: &str = "/latchkey.v1.TenantService/EnsureTenant";

pub const AUTHORIZATION_SERVICE_CHECK_PROCEDURE: &str = "/latchkey.v1.AuthorizationService/Check";
pub const AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE: &str =
    "/latchkey.v1.AuthorizationService/CheckBatch";
pub const AUTHORIZATION_SERVICE_EXPLAIN_ACCESS_PROCEDURE: &str =
    "/latchkey.v1.AuthorizationService/ExplainAccess";

pub const ROLE_SERVICE_LIST_ROLES_PROCEDURE: &str = "/latchkey.v1.RoleService/ListRoles";
pub const ROLE_SERVICE_GET_ROLE_PROCEDURE: &str = "/latchkey.v1.RoleService/GetRole";
pub const ROLE_SERVICE_CREATE_ROLE_PROCEDURE: &str = "/latchkey.v1.RoleService/CreateRole";
pub const ROLE_SERVICE_UPDATE_ROLE_PROCEDURE: &str = "/latchkey.v1.RoleService/UpdateRole";
pub const ROLE_SERVICE_DELETE_ROLE_PROCEDURE: &str = "/latchkey.v1.RoleService/DeleteRole";

pub const BINDING_SERVICE_LIST_BINDINGS_PROCEDURE: &str =
    "/latchkey.v1.BindingService/ListBindings";
pub const BINDING_SERVICE_CREATE_BINDING_PROCEDURE: &str =
    "/latchkey.v1.BindingService/CreateBinding";
pub const BINDING_SERVICE_DELETE_BINDING_PROCEDURE: &str =
    "/latchkey.v1.BindingService/DeleteBinding";
pub const BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE: &str =
    "/latchkey.v1.BindingService/PurgeResource";

pub const GROUP_SERVICE_LIST_GROUPS_PROCEDURE: &str = "/latchkey.v1.GroupService/ListGroups";
pub const GROUP_SERVICE_CREATE_GROUP_PROCEDURE: &str = "/latchkey.v1.GroupService/CreateGroup";
pub const GROUP_SERVICE_UPDATE_GROUP_PROCEDURE: &str = "/latchkey.v1.GroupService/UpdateGroup";
pub const GROUP_SERVICE_DELETE_GROUP_PROCEDURE: &str = "/latchkey.v1.GroupService/DeleteGroup";
pub const GROUP_SERVICE_LIST_MEMBERS_PROCEDURE: &str = "/latchkey.v1.GroupService/ListMembers";
pub const GROUP_SERVICE_ADD_MEMBERS_PROCEDURE: &str = "/latchkey.v1.GroupService/AddMembers";
pub const GROUP_SERVICE_REMOVE_MEMBERS_PROCEDURE: &str = "/latchkey.v1.GroupService/RemoveMembers";

pub const SUBJECT_SERVICE_LIST_SUBJECTS_PROCEDURE: &str =
    "/latchkey.v1.SubjectService/ListSubjects";
pub const SUBJECT_SERVICE_GET_SUBJECT_PROCEDURE: &str = "/latchkey.v1.SubjectService/GetSubject";
pub const SUBJECT_SERVICE_ADD_SUBJECT_PROCEDURE: &str = "/latchkey.v1.SubjectService/AddSubject";
pub const SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE: &str =
    "/latchkey.v1.SubjectService/SetSubjectActive";
pub const SUBJECT_SERVICE_UPDATE_SUBJECT_PROCEDURE: &str =
    "/latchkey.v1.SubjectService/UpdateSubject";

pub const AUDIT_SERVICE_LIST_AUDIT_ENTRIES_PROCEDURE: &str =
    "/latchkey.v1.AuditService/ListAuditEntries";

pub const DIRECTORY_SERVICE_APPLY_DIRECTORY_CHANGES_PROCEDURE: &str =
    "/latchkey.v1.DirectoryService/ApplyDirectoryChanges";
pub const DIRECTORY_SERVICE_REPLACE_DIRECTORY_GROUP_MEMBERS_PROCEDURE: &str =
    "/latchkey.v1.DirectoryService/ReplaceDirectoryGroupMembers";

/// All 28 canonical procedure paths served by Latchkey.
pub const ALL_PROCEDURES: &[&str] = &[
    DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE,
    DOMAIN_SERVICE_LIST_DOMAINS_PROCEDURE,
    DOMAIN_SERVICE_LIST_KINDS_PROCEDURE,
    DOMAIN_SERVICE_RETIRE_KIND_PROCEDURE,
    DOMAIN_SERVICE_RESTORE_KIND_PROCEDURE,
    TENANT_SERVICE_ENSURE_TENANT_PROCEDURE,
    AUTHORIZATION_SERVICE_CHECK_PROCEDURE,
    AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE,
    AUTHORIZATION_SERVICE_EXPLAIN_ACCESS_PROCEDURE,
    ROLE_SERVICE_LIST_ROLES_PROCEDURE,
    ROLE_SERVICE_GET_ROLE_PROCEDURE,
    ROLE_SERVICE_CREATE_ROLE_PROCEDURE,
    ROLE_SERVICE_UPDATE_ROLE_PROCEDURE,
    ROLE_SERVICE_DELETE_ROLE_PROCEDURE,
    BINDING_SERVICE_LIST_BINDINGS_PROCEDURE,
    BINDING_SERVICE_CREATE_BINDING_PROCEDURE,
    BINDING_SERVICE_DELETE_BINDING_PROCEDURE,
    BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE,
    GROUP_SERVICE_LIST_GROUPS_PROCEDURE,
    GROUP_SERVICE_CREATE_GROUP_PROCEDURE,
    GROUP_SERVICE_UPDATE_GROUP_PROCEDURE,
    GROUP_SERVICE_DELETE_GROUP_PROCEDURE,
    GROUP_SERVICE_LIST_MEMBERS_PROCEDURE,
    GROUP_SERVICE_ADD_MEMBERS_PROCEDURE,
    GROUP_SERVICE_REMOVE_MEMBERS_PROCEDURE,
    SUBJECT_SERVICE_LIST_SUBJECTS_PROCEDURE,
    SUBJECT_SERVICE_GET_SUBJECT_PROCEDURE,
    SUBJECT_SERVICE_ADD_SUBJECT_PROCEDURE,
    SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE,
    SUBJECT_SERVICE_UPDATE_SUBJECT_PROCEDURE,
    AUDIT_SERVICE_LIST_AUDIT_ENTRIES_PROCEDURE,
    DIRECTORY_SERVICE_APPLY_DIRECTORY_CHANGES_PROCEDURE,
    DIRECTORY_SERVICE_REPLACE_DIRECTORY_GROUP_MEMBERS_PROCEDURE,
];

/// Normalizes a unified `/latchkey.v1.LatchkeyService/<Method>` path to its canonical service procedure path.
pub fn normalize_procedure(path: &str) -> &str {
    if let Some(method) = path.strip_prefix("/latchkey.v1.LatchkeyService/") {
        match method {
            "RegisterDomain" => DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE,
            "ListDomains" => DOMAIN_SERVICE_LIST_DOMAINS_PROCEDURE,
            "ListKinds" => DOMAIN_SERVICE_LIST_KINDS_PROCEDURE,
            "RetireKind" => DOMAIN_SERVICE_RETIRE_KIND_PROCEDURE,
            "RestoreKind" => DOMAIN_SERVICE_RESTORE_KIND_PROCEDURE,
            "EnsureTenant" => TENANT_SERVICE_ENSURE_TENANT_PROCEDURE,
            "Check" => AUTHORIZATION_SERVICE_CHECK_PROCEDURE,
            "CheckBatch" => AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE,
            "ExplainAccess" => AUTHORIZATION_SERVICE_EXPLAIN_ACCESS_PROCEDURE,
            "ListRoles" => ROLE_SERVICE_LIST_ROLES_PROCEDURE,
            "GetRole" => ROLE_SERVICE_GET_ROLE_PROCEDURE,
            "CreateRole" => ROLE_SERVICE_CREATE_ROLE_PROCEDURE,
            "UpdateRole" => ROLE_SERVICE_UPDATE_ROLE_PROCEDURE,
            "DeleteRole" => ROLE_SERVICE_DELETE_ROLE_PROCEDURE,
            "ListBindings" => BINDING_SERVICE_LIST_BINDINGS_PROCEDURE,
            "CreateBinding" => BINDING_SERVICE_CREATE_BINDING_PROCEDURE,
            "DeleteBinding" => BINDING_SERVICE_DELETE_BINDING_PROCEDURE,
            "PurgeResource" => BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE,
            "ListGroups" => GROUP_SERVICE_LIST_GROUPS_PROCEDURE,
            "CreateGroup" => GROUP_SERVICE_CREATE_GROUP_PROCEDURE,
            "UpdateGroup" => GROUP_SERVICE_UPDATE_GROUP_PROCEDURE,
            "DeleteGroup" => GROUP_SERVICE_DELETE_GROUP_PROCEDURE,
            "ListMembers" => GROUP_SERVICE_LIST_MEMBERS_PROCEDURE,
            "AddMembers" => GROUP_SERVICE_ADD_MEMBERS_PROCEDURE,
            "RemoveMembers" => GROUP_SERVICE_REMOVE_MEMBERS_PROCEDURE,
            "ListSubjects" => SUBJECT_SERVICE_LIST_SUBJECTS_PROCEDURE,
            "GetSubject" => SUBJECT_SERVICE_GET_SUBJECT_PROCEDURE,
            "AddSubject" => SUBJECT_SERVICE_ADD_SUBJECT_PROCEDURE,
            "SetSubjectActive" => SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE,
            "UpdateSubject" => SUBJECT_SERVICE_UPDATE_SUBJECT_PROCEDURE,
            "ListAuditEntries" => AUDIT_SERVICE_LIST_AUDIT_ENTRIES_PROCEDURE,
            "ApplyDirectoryChanges" => DIRECTORY_SERVICE_APPLY_DIRECTORY_CHANGES_PROCEDURE,
            "ReplaceDirectoryGroupMembers" => {
                DIRECTORY_SERVICE_REPLACE_DIRECTORY_GROUP_MEMBERS_PROCEDURE
            }
            _ => path,
        }
    } else {
        path
    }
}
