//! Effective access explanation and admin admission (`engine/explain.go`).

use crate::check::EngineError;
use crate::model::{ADMIN_ROLE_ID, Binding, MemberType, Role, Snapshot, Subject, SubjectType};

/// `EffectiveBinding` is a binding that reaches a subject, directly or through a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveBinding {
    pub binding: Binding,
    pub role: Role,
    pub via_group_id: String,
}

/// `Explanation` is a subject's effective access in one tenant.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Explanation {
    pub known: bool,
    pub active: bool,
    pub group_ids: Vec<String>,
    pub bindings: Vec<EffectiveBinding>,
    pub revision: u64,
    pub instance_revision: u64,
}

impl Snapshot {
    /// Lists every binding that reaches `subject` in `tenant_id`.
    pub fn explain(&self, tenant_id: &str, subject: &Subject) -> Result<Explanation, EngineError> {
        let Some(tenant) = self.tenants.get(tenant_id) else {
            return Err(EngineError::TenantNotProvisioned(tenant_id.to_string()));
        };
        let (known, active) = match tenant.subjects.get(subject) {
            Some(rec) => (true, rec.active),
            None => (false, false),
        };
        let members = tenant.members_of(subject);
        let mut group_ids: Vec<String> = members.groups.iter().cloned().collect();
        group_ids.sort();
        let mut bindings = Vec::new();
        for b in &tenant.bindings {
            if !members.has(b) {
                continue;
            }
            let role = tenant.role(&b.role_id).unwrap_or_default();
            let via_group_id = if b.member_type == MemberType::Group {
                b.member_id.clone()
            } else {
                String::new()
            };
            bindings.push(EffectiveBinding {
                binding: b.clone(),
                role,
                via_group_id,
            });
        }
        Ok(Explanation {
            known,
            active,
            group_ids,
            bindings,
            revision: tenant.revision,
            instance_revision: self.instance_revision,
        })
    }

    /// Reports whether `subject` is a known, active subject of `tenant_id` that holds `Admin` at tenant scope,
    /// directly or through a group. An unseen user is never an Admin, even where `Everyone` holds `Admin`.
    pub fn is_admin(&self, tenant_id: &str, subject: &Subject) -> bool {
        let Some(tenant) = self.tenants.get(tenant_id) else {
            return false;
        };
        let Some(rec) = tenant.subjects.get(subject) else {
            return false;
        };
        if !rec.active {
            return false;
        }
        let members = tenant.members_of(subject);
        tenant
            .bindings
            .iter()
            .any(|b| b.role_id == ADMIN_ROLE_ID && b.tenant_scoped() && members.has(b))
    }

    /// Reports whether a check would evaluate `subject` in `tenant_id` rather than deny it outright:
    /// a known, active subject, or an unseen user, whom a check treats as both.
    pub fn admits(&self, tenant_id: &str, subject: &Subject) -> bool {
        let Some(tenant) = self.tenants.get(tenant_id) else {
            return false;
        };
        match tenant.subjects.get(subject) {
            Some(rec) => rec.active,
            None => subject.r#type == SubjectType::User,
        }
    }
}
