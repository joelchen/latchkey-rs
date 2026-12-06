//! Core authorization model (`engine/model.go`).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// `Action` is the one fixed vocabulary every product shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Read,
    Create,
    Update,
    Delete,
    Invoke,
    Use,
}

impl Action {
    pub const ALL: [Self; 6] = [
        Self::Read,
        Self::Create,
        Self::Update,
        Self::Delete,
        Self::Invoke,
        Self::Use,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Invoke => "invoke",
            Self::Use => "use",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Self::Read),
            "create" => Some(Self::Create),
            "update" => Some(Self::Update),
            "delete" => Some(Self::Delete),
            "invoke" => Some(Self::Invoke),
            "use" => Some(Self::Use),
            _ => None,
        }
    }

    pub const fn valid(self) -> bool {
        true
    }

    /// Reports whether `self` takes effect only through tenant-scoped bindings (`read` and `create`).
    pub const fn tenant_only(self) -> bool {
        matches!(self, Self::Read | Self::Create)
    }

    pub const fn to_proto(self) -> latchkey_proto::Action {
        match self {
            Self::Read => latchkey_proto::Action::Read,
            Self::Create => latchkey_proto::Action::Create,
            Self::Update => latchkey_proto::Action::Update,
            Self::Delete => latchkey_proto::Action::Delete,
            Self::Invoke => latchkey_proto::Action::Invoke,
            Self::Use => latchkey_proto::Action::Use,
        }
    }

    pub const fn from_proto(a: latchkey_proto::Action) -> Option<Self> {
        match a {
            latchkey_proto::Action::Read => Some(Self::Read),
            latchkey_proto::Action::Create => Some(Self::Create),
            latchkey_proto::Action::Update => Some(Self::Update),
            latchkey_proto::Action::Delete => Some(Self::Delete),
            latchkey_proto::Action::Invoke => Some(Self::Invoke),
            latchkey_proto::Action::Use => Some(Self::Use),
            latchkey_proto::Action::Unspecified | latchkey_proto::Action::Unknown(_) => None,
        }
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `SubjectType` is a user or a service.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum SubjectType {
    #[default]
    User,
    Service,
}

impl SubjectType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Service => "service",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "user" => Some(Self::User),
            "service" => Some(Self::Service),
            _ => None,
        }
    }

    pub const fn to_proto(self) -> latchkey_proto::SubjectType {
        match self {
            Self::User => latchkey_proto::SubjectType::User,
            Self::Service => latchkey_proto::SubjectType::Service,
        }
    }

    pub const fn from_proto(t: latchkey_proto::SubjectType) -> Option<Self> {
        match t {
            latchkey_proto::SubjectType::User => Some(Self::User),
            latchkey_proto::SubjectType::Service => Some(Self::Service),
            latchkey_proto::SubjectType::Unspecified => None,
        }
    }
}

impl std::fmt::Display for SubjectType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParseSubjectError {
    #[error("subject {0:?} has space around it")]
    HasWhitespace(String),
    #[error("subject {0:?} is not user:<id> or service:<id>")]
    InvalidFormat(String),
}

/// `Subject` is identified by its type and the ID the request path carries.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
pub struct Subject {
    pub r#type: SubjectType,
    pub id: String,
}

impl Subject {
    pub fn new(r#type: SubjectType, id: impl Into<String>) -> Self {
        Self {
            r#type,
            id: id.into(),
        }
    }

    pub fn user(id: impl Into<String>) -> Self {
        Self::new(SubjectType::User, id)
    }

    pub fn service(id: impl Into<String>) -> Self {
        Self::new(SubjectType::Service, id)
    }

    pub fn is_empty(&self) -> bool {
        self.id.is_empty()
    }

    pub fn to_proto(&self) -> latchkey_proto::Subject {
        latchkey_proto::Subject {
            r#type: self.r#type.to_proto(),
            id: self.id.clone(),
        }
    }

    pub fn from_proto(s: &latchkey_proto::Subject) -> Result<Self, String> {
        if s.id.is_empty() {
            return Err("subject needs an id".to_string());
        }
        let Some(typ) = SubjectType::from_proto(s.r#type) else {
            return Err(format!("subject {:?} needs a type, user or service", s.id));
        };
        Ok(Self {
            r#type: typ,
            id: s.id.clone(),
        })
    }
}

impl std::fmt::Display for Subject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.r#type, self.id)
    }
}

/// Parses a subject written as `type:id` (`user:<id>` or `service:<id>`).
pub fn parse_subject(s: &str) -> Result<Subject, ParseSubjectError> {
    if s.trim() != s {
        return Err(ParseSubjectError::HasWhitespace(s.to_string()));
    }
    let Some((typ_str, id)) = s.split_once(':') else {
        return Err(ParseSubjectError::InvalidFormat(s.to_string()));
    };
    let Some(typ) = SubjectType::parse(typ_str) else {
        return Err(ParseSubjectError::InvalidFormat(s.to_string()));
    };
    if id.is_empty() {
        return Err(ParseSubjectError::InvalidFormat(s.to_string()));
    }
    Ok(Subject {
        r#type: typ,
        id: id.to_string(),
    })
}

/// `Kind` is a domain's resource type, named `domain.type`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Kind {
    pub name: String,
    pub actions: Vec<Action>,
    pub admin_only: bool,
    pub resource_scoped: bool,
    pub parent_kind: String,
    pub retired: bool,
    pub display_name: String,
}

impl Kind {
    /// Returns the part of the kind's name before the dot.
    pub fn domain(&self) -> &str {
        self.name
            .split_once('.')
            .map_or(self.name.as_str(), |(d, _)| d)
    }

    /// Reports whether the kind declares `action`.
    pub fn supports(&self, action: Action) -> bool {
        self.actions.contains(&action)
    }

    /// Restricted kinds are reachable only through Admin: `admin_only` kinds and `latchkey.*` kinds.
    pub(crate) fn restricted(&self) -> bool {
        self.admin_only || self.domain() == "latchkey"
    }

    pub fn to_proto(&self) -> latchkey_proto::Kind {
        latchkey_proto::Kind {
            name: self.name.clone(),
            actions: self.actions.iter().copied().map(Action::to_proto).collect(),
            admin_only: self.admin_only,
            resource_scoped: self.resource_scoped,
            parent_kind: self.parent_kind.clone(),
            retired: self.retired,
            display_name: self.display_name.clone(),
            has_unknown_fields: false,
        }
    }
}

/// Built-in role IDs shared by every tenant.
pub const ADMIN_ROLE_ID: &str = "00000000-0000-0000-0000-000000000001";
pub const CREATOR_ROLE_ID: &str = "00000000-0000-0000-0000-000000000002";
pub const VIEWER_ROLE_ID: &str = "00000000-0000-0000-0000-000000000003";

/// `Permission` pairs a kind pattern with an action.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Permission {
    #[serde(rename = "KindPattern")]
    pub kind_pattern: String,
    #[serde(rename = "Action")]
    pub action: Action,
}

impl Permission {
    pub fn new(kind_pattern: impl Into<String>, action: Action) -> Self {
        Self {
            kind_pattern: kind_pattern.into(),
            action,
        }
    }

    pub(crate) fn matches(&self, kind: &str) -> bool {
        if let Some(domain) = self.kind_pattern.strip_suffix(".*") {
            return kind
                .strip_prefix(domain)
                .is_some_and(|rest| rest.starts_with('.'));
        }
        self.kind_pattern == kind
    }
}

/// `Role` is a named set of permissions. Built-in roles carry no stored permissions; theirs are computed from the kinds.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Role {
    pub id: String,
    pub name: String,
    pub permissions: Vec<Permission>,
}

impl Role {
    pub fn builtin(&self) -> bool {
        matches!(
            self.id.as_str(),
            ADMIN_ROLE_ID | CREATOR_ROLE_ID | VIEWER_ROLE_ID
        )
    }

    /// Reports whether `self` can grant anything on a single resource of `kind` (an action that is not tenant-only).
    pub fn grants_on_resource(&self, kind: &Kind) -> bool {
        kind.actions
            .iter()
            .copied()
            .any(|a| !a.tenant_only() && self.holds(kind, a))
    }

    /// Lists every kind and action `self` holds among `kinds`, sorted by kind name and then action order in `kind.actions`.
    pub fn grants(&self, kinds: &HashMap<String, Kind>) -> Vec<Permission> {
        let mut sorted_names: Vec<&String> = kinds.keys().collect();
        sorted_names.sort();
        let mut grants = Vec::new();
        for name in sorted_names {
            let Some(kind) = kinds.get(name) else {
                continue;
            };
            if kind.retired {
                continue;
            }
            for &action in &kind.actions {
                if self.holds(kind, action) {
                    grants.push(Permission {
                        kind_pattern: kind.name.clone(),
                        action,
                    });
                }
            }
        }
        grants
    }

    /// Reports whether the role grants `action` on `kind` (assuming `kind.supports(action)` was already checked).
    pub(crate) fn holds(&self, kind: &Kind, action: Action) -> bool {
        match self.id.as_str() {
            ADMIN_ROLE_ID => return true,
            CREATOR_ROLE_ID => return !kind.restricted(),
            VIEWER_ROLE_ID => return action == Action::Read && !kind.restricted(),
            _ => {}
        }
        if kind.restricted() {
            return false;
        }
        self.permissions
            .iter()
            .any(|p| p.action == action && p.matches(&kind.name))
    }
}

/// Returns the built-in roles map keyed by role ID.
pub fn builtin_roles() -> BTreeMap<String, Role> {
    let mut m = BTreeMap::new();
    m.insert(
        ADMIN_ROLE_ID.to_string(),
        Role {
            id: ADMIN_ROLE_ID.to_string(),
            name: "admin".to_string(),
            permissions: Vec::new(),
        },
    );
    m.insert(
        CREATOR_ROLE_ID.to_string(),
        Role {
            id: CREATOR_ROLE_ID.to_string(),
            name: "creator".to_string(),
            permissions: Vec::new(),
        },
    );
    m.insert(
        VIEWER_ROLE_ID.to_string(),
        Role {
            id: VIEWER_ROLE_ID.to_string(),
            name: "viewer".to_string(),
            permissions: Vec::new(),
        },
    );
    m
}

/// Maps `modules_identity::Role` to Latchkey's built-in role ID.
pub const fn modules_role_to_builtin_id(role: modules_identity::Role) -> Option<&'static str> {
    match role {
        modules_identity::Role::Admin => Some(ADMIN_ROLE_ID),
        modules_identity::Role::Creator => Some(CREATOR_ROLE_ID),
        modules_identity::Role::Viewer => Some(VIEWER_ROLE_ID),
        modules_identity::Role::Unspecified => None,
    }
}

/// `MemberType` is who a binding names (`user`, `service`, or `group`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum MemberType {
    #[default]
    User,
    Service,
    Group,
}

impl MemberType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Service => "service",
            Self::Group => "group",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "user" => Some(Self::User),
            "service" => Some(Self::Service),
            "group" => Some(Self::Group),
            _ => None,
        }
    }
}

impl From<SubjectType> for MemberType {
    fn from(value: SubjectType) -> Self {
        match value {
            SubjectType::User => Self::User,
            SubjectType::Service => Self::Service,
        }
    }
}

impl std::fmt::Display for MemberType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `Binding` gives a role to a member at a scope. Empty `kind` and `resource_id` mean tenant scope.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Binding {
    pub id: String,
    pub role_id: String,
    pub member_type: MemberType,
    pub member_id: String,
    pub kind: String,
    pub resource_id: String,
}

impl Binding {
    pub fn tenant_scoped(&self) -> bool {
        self.kind.is_empty() && self.resource_id.is_empty()
    }
}

/// `SubjectRecord` is a subject the tenant knows.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubjectRecord {
    pub subject: Subject,
    pub active: bool,
}

/// `Group` is a flat set of subjects.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub builtin: bool,
}

/// `Tenant` is one tenant's slice of the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tenant {
    pub id: String,
    pub revision: u64,
    pub subjects: HashMap<Subject, SubjectRecord>,
    pub groups: HashMap<String, Group>,
    pub memberships: HashMap<Subject, Vec<String>>,
    pub roles: HashMap<String, Role>,
    pub bindings: Vec<Binding>,
}

impl Tenant {
    pub fn new(id: impl Into<String>, revision: u64) -> Self {
        Self {
            id: id.into(),
            revision,
            subjects: HashMap::new(),
            groups: HashMap::new(),
            memberships: HashMap::new(),
            roles: HashMap::new(),
            bindings: Vec::new(),
        }
    }

    /// Returns the tenant's built-in `Everyone` group, if present.
    pub fn everyone(&self) -> Option<Group> {
        self.groups.values().find(|g| g.builtin).cloned()
    }

    /// Resolves a binding's role: a built-in role, or one of this tenant's own custom roles.
    pub(crate) fn role(&self, id: &str) -> Option<Role> {
        match id {
            ADMIN_ROLE_ID => Some(Role {
                id: ADMIN_ROLE_ID.to_string(),
                name: "admin".to_string(),
                permissions: Vec::new(),
            }),
            CREATOR_ROLE_ID => Some(Role {
                id: CREATOR_ROLE_ID.to_string(),
                name: "creator".to_string(),
                permissions: Vec::new(),
            }),
            VIEWER_ROLE_ID => Some(Role {
                id: VIEWER_ROLE_ID.to_string(),
                name: "viewer".to_string(),
                permissions: Vec::new(),
            }),
            _ => self.roles.get(id).cloned(),
        }
    }
}

/// `Snapshot` is everything a check reads: the shared kinds and each tenant's policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    pub kinds: HashMap<String, Kind>,
    pub tenants: HashMap<String, Tenant>,
    pub instance_revision: u64,
}
