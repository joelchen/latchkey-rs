//! Permission check evaluation (`engine/check.go`).

use std::collections::HashSet;

use thiserror::Error;

use crate::model::{
    Action, Binding, Kind, MemberType, Snapshot, Subject, SubjectRecord, SubjectType, Tenant,
};

/// Engine validation errors indicating a misconfigured product or request rather than a denied caller.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EngineError {
    #[error("tenant not provisioned: {0}")]
    TenantNotProvisioned(String),
    #[error("unknown kind: {0}")]
    UnknownKind(String),
    #[error("kind retired: {0}")]
    KindRetired(String),
    #[error("kind does not support action: {0} {1}")]
    ActionNotSupported(String, Action),
    #[error("resource id required: {0} {1}")]
    MissingResourceId(String, Action),
}

/// `DenyReason` says why a check denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(i32)]
pub enum DenyReason {
    #[default]
    NotDenied = 0,
    NoBinding = 1,
    SubjectUnknown = 2,
    SubjectInactive = 3,
    RevisionTimeout = 4,
    ImpersonationNotAllowed = 5,
}

impl DenyReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotDenied => "",
            Self::NoBinding => "no binding",
            Self::SubjectUnknown => "unknown subject",
            Self::SubjectInactive => "inactive subject",
            Self::RevisionTimeout => "revision timeout",
            Self::ImpersonationNotAllowed => "not allowed while impersonating",
        }
    }

    pub const fn to_proto(self) -> latchkey_proto::DenyReason {
        match self {
            Self::NotDenied => latchkey_proto::DenyReason::Unspecified,
            Self::NoBinding => latchkey_proto::DenyReason::NoBinding,
            Self::SubjectUnknown => latchkey_proto::DenyReason::SubjectUnknown,
            Self::SubjectInactive => latchkey_proto::DenyReason::SubjectInactive,
            Self::RevisionTimeout => latchkey_proto::DenyReason::RevisionTimeout,
            Self::ImpersonationNotAllowed => latchkey_proto::DenyReason::ImpersonationNotAllowed,
        }
    }

    pub const fn from_proto(r: latchkey_proto::DenyReason) -> Self {
        match r {
            latchkey_proto::DenyReason::Unspecified => Self::NotDenied,
            latchkey_proto::DenyReason::NoBinding => Self::NoBinding,
            latchkey_proto::DenyReason::SubjectUnknown => Self::SubjectUnknown,
            latchkey_proto::DenyReason::SubjectInactive => Self::SubjectInactive,
            latchkey_proto::DenyReason::RevisionTimeout => Self::RevisionTimeout,
            latchkey_proto::DenyReason::ImpersonationNotAllowed => Self::ImpersonationNotAllowed,
        }
    }
}

impl std::fmt::Display for DenyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `Request` is one authorization check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub tenant: String,
    pub subject: Subject,
    pub kind: String,
    pub action: Action,
    pub resource_id: String,
    pub actor: Option<Subject>,
}

/// `Decision` is a check's answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Decision {
    pub allowed: bool,
    pub revision: u64,
    pub binding_id: String,
    pub reason: DenyReason,
    pub instance_revision: u64,
    pub just_in_time: bool,
}

impl Snapshot {
    /// Answers whether `req.subject` may perform `req.action` on `req.kind` (and `req.resource_id`).
    pub fn check(&self, req: &Request) -> Result<Decision, EngineError> {
        let (tenant, kind) = self.validate(req)?;
        let mut d = Decision {
            allowed: false,
            revision: tenant.revision,
            binding_id: String::new(),
            reason: DenyReason::NotDenied,
            instance_revision: self.instance_revision,
            just_in_time: false,
        };

        let subject = match tenant.subjects.get(&req.subject) {
            Some(rec) if !rec.active => {
                d.reason = DenyReason::SubjectInactive;
                return Ok(d);
            }
            Some(rec) => rec.clone(),
            None if req.subject.r#type == SubjectType::User => {
                d.just_in_time = true;
                SubjectRecord {
                    subject: req.subject.clone(),
                    active: true,
                }
            }
            None => {
                d.reason = DenyReason::SubjectUnknown;
                return Ok(d);
            }
        };

        if req.actor.is_some() && req.action != Action::Read {
            d.reason = DenyReason::ImpersonationNotAllowed;
            return Ok(d);
        }

        let members = tenant.members_of(&subject.subject);
        // Tenant-scoped bindings first, then the resource's own, so the reported binding is stable.
        for b in &tenant.bindings {
            if b.tenant_scoped() && members.has(b) && tenant.grants(b, kind, req.action) {
                d.allowed = true;
                d.binding_id = b.id.clone();
                return Ok(d);
            }
        }
        if !req.action.tenant_only() {
            for b in &tenant.bindings {
                if b.kind == kind.name
                    && b.resource_id == req.resource_id
                    && members.has(b)
                    && tenant.grants(b, kind, req.action)
                {
                    d.allowed = true;
                    d.binding_id = b.id.clone();
                    return Ok(d);
                }
            }
        }
        d.reason = DenyReason::NoBinding;
        Ok(d)
    }

    /// Evaluates several requirements against one snapshot. `allowed` is true only when `reqs` is non-empty and every decision allows.
    pub fn check_all(&self, reqs: &[Request]) -> Result<(Vec<Decision>, bool), EngineError> {
        let mut decisions = Vec::with_capacity(reqs.len());
        let mut allowed = !reqs.is_empty();
        for r in reqs {
            let d = self.check(r)?;
            allowed = allowed && d.allowed;
            decisions.push(d);
        }
        Ok((decisions, allowed))
    }

    fn validate<'a>(&'a self, req: &Request) -> Result<(&'a Tenant, &'a Kind), EngineError> {
        let Some(tenant) = self.tenants.get(&req.tenant) else {
            return Err(EngineError::TenantNotProvisioned(req.tenant.clone()));
        };
        let Some(kind) = self.kinds.get(&req.kind) else {
            return Err(EngineError::UnknownKind(req.kind.clone()));
        };
        if kind.retired {
            return Err(EngineError::KindRetired(req.kind.clone()));
        }
        if !req.action.valid() || !kind.supports(req.action) {
            return Err(EngineError::ActionNotSupported(
                req.kind.clone(),
                req.action,
            ));
        }
        if !req.action.tenant_only() && req.resource_id.is_empty() {
            return Err(EngineError::MissingResourceId(req.kind.clone(), req.action));
        }
        Ok((tenant, kind))
    }
}

pub(crate) struct MemberSet<'a> {
    pub(crate) subject: &'a Subject,
    pub(crate) groups: HashSet<String>,
}

impl MemberSet<'_> {
    pub(crate) fn has(&self, b: &Binding) -> bool {
        match b.member_type {
            MemberType::Group => self.groups.contains(&b.member_id),
            MemberType::User => {
                self.subject.r#type == SubjectType::User && self.subject.id == b.member_id
            }
            MemberType::Service => {
                self.subject.r#type == SubjectType::Service && self.subject.id == b.member_id
            }
        }
    }
}

impl Tenant {
    pub(crate) fn grants(&self, b: &Binding, kind: &Kind, action: Action) -> bool {
        self.role(&b.role_id)
            .is_some_and(|role| role.holds(kind, action))
    }

    pub(crate) fn members_of<'a>(&self, s: &'a Subject) -> MemberSet<'a> {
        let mut groups = HashSet::new();
        if let Some(stored) = self.memberships.get(s) {
            for id in stored {
                groups.insert(id.clone());
            }
        }
        if s.r#type == SubjectType::User
            && let Some(all) = self.everyone()
        {
            groups.insert(all.id);
        }
        MemberSet { subject: s, groups }
    }
}
