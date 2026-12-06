//! Policy builder turning database rows into `latchkey_engine` types (`datastore/internal/policy/builder.go`).

use std::collections::HashMap;

use latchkey_engine::{
    Action, Binding, Group, Kind, MemberType, Permission, Role, Subject, SubjectRecord,
    SubjectType, Tenant,
};

use crate::types::valid_tenant_id;

/// `Builder` collects one read's rows into provisioned `Tenant`s.
#[derive(Default)]
pub struct Builder {
    pub tenants: HashMap<String, Tenant>,
    role_tenant: HashMap<String, String>,
}

impl Builder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn tenant(&mut self, id: impl Into<String>, revision: i64) {
        let id = id.into();
        self.tenants
            .insert(id.clone(), Tenant::new(id, to_revision(revision)));
    }

    pub fn subject(&mut self, tenant: &str, subject_type: &str, id: &str, active: bool) {
        let Some(t) = self.tenants.get_mut(tenant) else {
            return;
        };
        let Some(typ) = SubjectType::parse(subject_type) else {
            return;
        };
        let s = Subject::new(typ, id);
        t.subjects
            .insert(s.clone(), SubjectRecord { subject: s, active });
    }

    pub fn group(&mut self, tenant: &str, id: &str, name: &str, builtin: bool) {
        let Some(t) = self.tenants.get_mut(tenant) else {
            return;
        };
        t.groups.insert(
            id.to_string(),
            Group {
                id: id.to_string(),
                name: name.to_string(),
                builtin,
            },
        );
    }

    pub fn member(&mut self, tenant: &str, group_id: &str, subject_type: &str, subject_id: &str) {
        let Some(t) = self.tenants.get_mut(tenant) else {
            return;
        };
        if !t.groups.contains_key(group_id) {
            return;
        }
        let Some(typ) = SubjectType::parse(subject_type) else {
            return;
        };
        let s = Subject::new(typ, subject_id);
        t.memberships
            .entry(s)
            .or_default()
            .push(group_id.to_string());
    }

    pub fn role(&mut self, tenant: &str, id: &str, name: &str) {
        let Some(t) = self.tenants.get_mut(tenant) else {
            return;
        };
        t.roles.insert(
            id.to_string(),
            Role {
                id: id.to_string(),
                name: name.to_string(),
                permissions: Vec::new(),
            },
        );
        self.role_tenant.insert(id.to_string(), tenant.to_string());
    }

    pub fn permission(&mut self, role_id: &str, kind_pattern: &str, action: &str) {
        let Some(tenant_id) = self.role_tenant.get(role_id) else {
            return;
        };
        let Some(t) = self.tenants.get_mut(tenant_id) else {
            return;
        };
        let Some(r) = t.roles.get_mut(role_id) else {
            return;
        };
        let Some(act) = Action::parse(action) else {
            return;
        };
        r.permissions
            .push(Permission::new(kind_pattern.to_string(), act));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn binding(
        &mut self,
        tenant: &str,
        id: &str,
        role_id: &str,
        member_type: &str,
        member_id: &str,
        kind: &str,
        resource_id: &str,
    ) {
        let Some(t) = self.tenants.get_mut(tenant) else {
            return;
        };
        let Some(mt) = MemberType::parse(member_type) else {
            return;
        };
        t.bindings.push(Binding {
            id: id.to_string(),
            role_id: role_id.to_string(),
            member_type: mt,
            member_id: member_id.to_string(),
            kind: kind.to_string(),
            resource_id: resource_id.to_string(),
        });
    }
}

pub fn build_kind(
    name: impl Into<String>,
    actions: &[String],
    admin_only: bool,
    resource_scoped: bool,
    parent_kind: impl Into<String>,
    display_name: impl Into<String>,
    retired: bool,
) -> Kind {
    let acts = actions
        .iter()
        .filter_map(|a| Action::parse(a))
        .collect::<Vec<_>>();
    Kind {
        name: name.into(),
        actions: acts,
        admin_only,
        resource_scoped,
        parent_kind: parent_kind.into(),
        retired,
        display_name: display_name.into(),
    }
}

pub fn to_revision(v: i64) -> u64 {
    if v < 0 { 0 } else { v as u64 }
}

pub fn valid_tenant_ids(ids: &[String]) -> Vec<String> {
    ids.iter()
        .filter(|id| valid_tenant_id(id))
        .cloned()
        .collect()
}
