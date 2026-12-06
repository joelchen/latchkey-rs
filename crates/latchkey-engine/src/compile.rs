//! Annotation compiler (`compile.go` and `display.go`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use latchkey_proto::{
    Action, Domain, FIRST_OPTION, FieldCardinality, FieldKind, FileDescriptor, Kind, LAST_OPTION,
    MessageDescriptor, MethodDescriptor, Requirement, ServiceDescriptor,
};

use crate::display::{MAX_DISPLAY_NAME, MAX_LOGO_URL, valid_display_name, valid_logo_url};
use crate::path::{FieldPath, PathStep};

pub fn valid_name_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Requires,
    Public,
    Authenticated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRequirement {
    pub kind: String,
    pub action: Action,
    pub id: Option<FieldPath>,
    pub resolve_parent: String,
    pub if_set: Option<FieldPath>,
    pub unless_set: Option<FieldPath>,
}

#[derive(Debug, Clone)]
pub struct CompiledMethod {
    pub procedure: String,
    pub desc: MethodDescriptor,
    pub access: Access,
    pub requirements: Vec<CompiledRequirement>,
}

#[derive(Debug, Clone, Default)]
pub struct RegistrationOptions {
    pub retired_kinds: Vec<String>,
    pub retired_actions: BTreeMap<String, Vec<Action>>,
}

impl RegistrationOptions {
    pub fn with_retired_kinds(
        mut self,
        kinds: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.retired_kinds.extend(kinds.into_iter().map(Into::into));
        self
    }

    pub fn with_retired_actions(
        mut self,
        kind: impl Into<String>,
        actions: impl IntoIterator<Item = Action>,
    ) -> Self {
        self.retired_actions
            .entry(kind.into())
            .or_default()
            .extend(actions);
        self
    }
}

pub struct Compiler {
    pub domain: String,
    pub kinds: BTreeMap<String, Kind>,
    pub refused: HashSet<String>,
    pub methods: BTreeMap<String, CompiledMethod>,
    pub problems: Vec<String>,
    pub display: Option<Domain>,
    pub display_from: String,
}

impl Compiler {
    pub fn new(domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            kinds: BTreeMap::new(),
            refused: HashSet::new(),
            methods: BTreeMap::new(),
            problems: Vec::new(),
            display: None,
            display_from: String::new(),
        }
    }

    pub fn fail(&mut self, at: &str, msg: impl Into<String>) {
        let m = msg.into();
        if at.is_empty() {
            self.problems.push(m);
        } else {
            self.problems.push(format!("{at}: {m}"));
        }
    }

    pub fn err(&self) -> Result<(), String> {
        if self.problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "latchkey annotations: {}",
                self.problems.join("; ")
            ))
        }
    }

    pub fn compile(&mut self, services: &[Option<ServiceDescriptor>]) {
        let mut unique: Vec<ServiceDescriptor> = Vec::with_capacity(services.len());
        let mut seen: HashMap<String, ServiceDescriptor> = HashMap::new();
        for (i, s_opt) in services.iter().enumerate() {
            let Some(s) = s_opt else {
                self.fail("", format!("service {i} is nil"));
                continue;
            };
            match seen.get(&s.full_name) {
                None => {
                    seen.insert(s.full_name.clone(), s.clone());
                    unique.push(s.clone());
                }
                Some(prev) if prev != s => {
                    self.fail(
                        "",
                        format!(
                            "two different descriptors of service {} were passed",
                            s.full_name
                        ),
                    );
                }
                Some(_) => {}
            }
        }
        let mut files: HashSet<String> = HashSet::new();
        for s in &unique {
            if let Some(f) = &s.parent_file
                && files.insert(f.path.clone())
                && self.check_new_options(
                    &f.path,
                    &f.options.unknown_options,
                    f.options.unreadable_wire,
                )
            {
                self.read_domain(f);
            }
            self.check_new_options(
                &s.full_name,
                &s.options.unknown_options,
                s.options.unreadable_wire,
            );
            self.read_kinds(s);
        }
        self.check_parents();
        for s in &unique {
            let first = s
                .options
                .kinds
                .first()
                .map(|k| k.name.clone())
                .unwrap_or_default();
            for md in &s.methods {
                self.compile_method(s, md, &first);
            }
        }
    }

    fn read_domain(&mut self, f: &Arc<FileDescriptor>) {
        let Some(d) = &f.options.domain else {
            return;
        };
        let at = &f.path;
        if d.has_unknown_fields {
            self.fail(
                at,
                "the domain option has fields this SDK does not know, so upgrade the SDK",
            );
            return;
        }
        if d.name != self.domain {
            self.fail(
                at,
                format!(
                    "the domain option names {:?}, not {:?}",
                    d.name, self.domain
                ),
            );
            return;
        }
        let mut bad = false;
        if !valid_display_name(&d.display_name) {
            self.fail(
                at,
                format!(
                    "domain display name {:?} has blank edges, invisible characters or more than {} characters",
                    d.display_name, MAX_DISPLAY_NAME
                ),
            );
            bad = true;
        }
        if !valid_logo_url(&d.logo_url) {
            self.fail(
                at,
                format!("domain logo is not an escaped https URL of at most {MAX_LOGO_URL} bytes"),
            );
            bad = true;
        }
        if bad {
            return;
        }
        match &self.display {
            None => {
                self.display = Some(d.clone());
                self.display_from = at.clone();
            }
            Some(prev) if prev != d => {
                self.fail(
                    at,
                    format!(
                        "the domain option differs from the one in {}",
                        self.display_from
                    ),
                );
            }
            Some(_) => {}
        }
    }

    fn read_kinds(&mut self, s: &ServiceDescriptor) {
        let at = &s.full_name;
        for raw_k in &s.options.kinds {
            let mut k = raw_k.clone();
            k.actions = sorted_actions(&k.actions);
            let name = k.name.clone();
            if k.has_unknown_fields {
                self.fail(
                    at,
                    format!("kind {name:?} has fields this SDK does not know, so upgrade the SDK"),
                );
                self.refused.insert(name);
                continue;
            }
            let prefix = format!("{}.", self.domain);
            let valid_type = name.strip_prefix(&prefix).is_some_and(valid_name_ident);
            if !valid_type {
                self.fail(at, format!("kind {name:?} is not {}.<type>", self.domain));
                self.refused.insert(name);
                continue;
            }
            let mut bad = false;
            if k.actions.is_empty() {
                self.fail(at, format!("kind {name} has no actions"));
                bad = true;
            }
            for &a in &k.actions {
                if !a.is_valid() {
                    self.fail(
                        at,
                        format!("kind {name} has action {a}, which is not in the vocabulary"),
                    );
                    bad = true;
                }
            }
            if !valid_display_name(&k.display_name) {
                self.fail(
                    at,
                    format!(
                        "kind {name} display name {:?} has blank edges, invisible characters or more than {MAX_DISPLAY_NAME} characters",
                        k.display_name
                    ),
                );
                bad = true;
            }
            if k.retired {
                self.fail(
                    at,
                    format!(
                        "kind {name} sets retired, which is output only (retire it with WithRetiredKinds)"
                    ),
                );
                bad = true;
            }
            if !k.parent_kind.is_empty() {
                if k.parent_kind == name {
                    self.fail(at, format!("kind {name} is its own parent"));
                    bad = true;
                }
                if k.resource_scoped {
                    self.fail(
                        at,
                        format!(
                            "child kind {name} cannot be resource scoped, since it is controlled through {}",
                            k.parent_kind
                        ),
                    );
                    bad = true;
                }
            }
            if bad {
                self.refused.insert(name);
                continue;
            }
            if let Some(prev) = self.kinds.get(&name) {
                if prev != &k {
                    self.fail(
                        at,
                        format!("kind {name} is declared again with different attributes"),
                    );
                }
                continue;
            }
            self.kinds.insert(name, k);
        }
    }

    fn check_parents(&mut self) {
        let names: Vec<String> = self.kinds.keys().cloned().collect();
        for name in names {
            let mut seen = HashSet::new();
            seen.insert(name.clone());
            let mut parent = self
                .kinds
                .get(&name)
                .map(|k| k.parent_kind.clone())
                .unwrap_or_default();
            while !parent.is_empty() && !self.refused.contains(&parent) {
                let Some(p) = self.kinds.get(&parent) else {
                    self.fail(
                        "",
                        format!("kind {name} has parent {parent}, which no service declares"),
                    );
                    break;
                };
                if !seen.insert(parent.clone()) {
                    self.fail("", format!("kind {name} has a parent loop"));
                    break;
                }
                parent = p.parent_kind.clone();
            }
        }
    }

    fn compile_method(&mut self, s: &ServiceDescriptor, md: &MethodDescriptor, first_kind: &str) {
        let procedure = format!("/{}/{}", s.full_name, md.name);
        if !self.check_new_options(
            &procedure,
            &md.options.unknown_options,
            md.options.unreadable_wire,
        ) {
            return;
        }
        let reqs = &md.options.requires;
        let public = md.options.public;
        let authenticated = md.options.authenticated;
        let mut count = 0;
        let mut access = Access::Requires;
        if !reqs.is_empty() {
            count += 1;
            access = Access::Requires;
        }
        if public {
            count += 1;
            access = Access::Public;
        }
        if authenticated {
            count += 1;
            access = Access::Authenticated;
        }
        match count {
            0 => {
                self.fail(&procedure, "has none of requires, public or authenticated");
                return;
            }
            1 => {}
            _ => {
                self.fail(
                    &procedure,
                    "has more than one of requires, public and authenticated",
                );
                return;
            }
        }
        let mut compiled_reqs = Vec::new();
        for (i, r) in reqs.iter().enumerate() {
            let at = if reqs.len() > 1 {
                format!("{procedure} requirement {}", i + 1)
            } else {
                procedure.clone()
            };
            if let Some(req) = self.compile_requirement(&at, r, &md.input, first_kind) {
                compiled_reqs.push(req);
            }
        }
        if access == Access::Requires && compiled_reqs.len() == reqs.len() {
            self.check_coverage(&procedure, md, &compiled_reqs);
        }
        self.methods.insert(
            procedure.clone(),
            CompiledMethod {
                procedure,
                desc: md.clone(),
                access,
                requirements: compiled_reqs,
            },
        );
    }

    fn check_coverage(
        &mut self,
        procedure: &str,
        md: &MethodDescriptor,
        reqs: &[CompiledRequirement],
    ) {
        let mut always = false;
        let mut if_set = HashSet::new();
        let mut unless_set = HashSet::new();
        for r in reqs {
            if let Some(p) = &r.if_set {
                if_set.insert(p.raw.clone());
            } else if let Some(p) = &r.unless_set {
                unless_set.insert(p.raw.clone());
            } else {
                always = true;
            }
        }
        let mut covered = always;
        for p in &if_set {
            covered = covered || unless_set.contains(p);
        }
        if !covered {
            self.fail(
                procedure,
                "every requirement is conditional, so a request could meet none (add one that always applies, or pair if_set and unless_set on one field)",
            );
        }
        if md.is_streaming_client
            && reqs
                .iter()
                .any(|r| r.id.is_some() || r.if_set.is_some() || r.unless_set.is_some())
        {
            self.fail(
                procedure,
                "is client streaming, so only its first message would be checked, and it can take no id_field, if_set or unless_set",
            );
        }
    }

    fn compile_requirement(
        &mut self,
        at: &str,
        r: &Requirement,
        in_msg: &Arc<MessageDescriptor>,
        first_kind: &str,
    ) -> Option<CompiledRequirement> {
        let start = self.problems.len();
        if r.has_unknown_fields {
            self.fail(at, "has fields this SDK does not know, so upgrade the SDK");
            return None;
        }
        let mut kind = r.kind.clone();
        if kind.is_empty() {
            if first_kind.is_empty() {
                self.fail(
                    at,
                    "names no kind, and its service declares none to default to",
                );
            }
            kind = first_kind.to_string();
        }
        let action = r.action;
        let resolve_parent = r.resolve_parent.clone();
        let k_opt = self.kinds.get(&kind).cloned();
        if !action.is_valid() {
            self.fail(at, format!("action {action} is not in the vocabulary"));
        } else if self.refused.contains(&kind) {
            // Reported with the kind.
        } else if !kind.is_empty() && k_opt.is_none() {
            self.fail(at, format!("names kind {kind}, which no service declares"));
        } else if let Some(k) = &k_opt {
            if !k.actions.contains(&action) {
                self.fail(
                    at,
                    format!("needs {action}, which kind {kind} does not support"),
                );
            } else if !k.parent_kind.is_empty() && !action.is_tenant_scoped() {
                let root = self.root(&kind);
                let id_kind = if self.descends(&resolve_parent, &root) {
                    resolve_parent.clone()
                } else {
                    kind.clone()
                };
                self.fail(
                    at,
                    format!(
                        "checks {action} on child kind {kind} directly (check {root} with resolve_parent: {id_kind} instead)"
                    ),
                );
            }
        }

        if action.is_valid() {
            if action.is_tenant_scoped() && !r.id_field.is_empty() {
                self.fail(
                    at,
                    format!("{action} is checked on the tenant, so it takes no id_field"),
                );
            } else if !action.is_tenant_scoped() && r.id_field.is_empty() {
                self.fail(
                    at,
                    format!("{action} is checked on one resource, so it needs an id_field"),
                );
            }
        }
        let id = if !r.id_field.is_empty() {
            self.path(at, "id_field", Some(in_msg), &r.id_field, true)
        } else {
            None
        };

        if !resolve_parent.is_empty() {
            if self.refused.contains(&resolve_parent) {
                // Reported with the kind.
            } else if !self.kinds.contains_key(&resolve_parent) {
                self.fail(
                    at,
                    format!(
                        "resolve_parent names kind {resolve_parent}, which no service declares"
                    ),
                );
            } else if !self.descends(&resolve_parent, &kind) {
                self.fail(
                    at,
                    format!(
                        "resolve_parent kind {resolve_parent} does not descend from the checked kind {kind}"
                    ),
                );
            }
            if action.is_tenant_scoped() {
                self.fail(
                    at,
                    format!("{action} is checked on the tenant, so resolve_parent does not apply"),
                );
            }
        }

        if !r.if_set.is_empty() && !r.unless_set.is_empty() {
            self.fail(at, "sets both if_set and unless_set");
        }
        let if_set = if !r.if_set.is_empty() {
            self.path(at, "if_set", Some(in_msg), &r.if_set, false)
        } else {
            None
        };
        let unless_set = if !r.unless_set.is_empty() {
            self.path(at, "unless_set", Some(in_msg), &r.unless_set, false)
        } else {
            None
        };

        if self.problems.len() == start {
            Some(CompiledRequirement {
                kind,
                action,
                id,
                resolve_parent,
                if_set,
                unless_set,
            })
        } else {
            None
        }
    }

    fn path(
        &mut self,
        at: &str,
        option: &str,
        mut msg: Option<&Arc<MessageDescriptor>>,
        raw: &str,
        id: bool,
    ) -> Option<FieldPath> {
        let mut steps = Vec::new();
        let parts: Vec<&str> = raw.split('.').collect();
        for (i, &part) in parts.iter().enumerate() {
            let last = i == parts.len() - 1;
            let (name, each) = match part.strip_suffix("[]") {
                Some(n) => (n, true),
                None => (part, false),
            };
            let Some(m) = msg else {
                self.fail(
                    at,
                    format!(
                        "{option} {raw:?}: {} is not a message, so it has no field {name}",
                        parts[i - 1]
                    ),
                );
                return None;
            };
            let Some(fd) = m.field_by_name(name) else {
                self.fail(
                    at,
                    format!("{option} {raw:?}: {} has no field {name}", m.full_name),
                );
                return None;
            };
            if each && !id {
                self.fail(at, format!("{option} {raw:?}: [] is only for id_field"));
                return None;
            } else if each && (fd.cardinality != FieldCardinality::Repeated || fd.is_map) {
                self.fail(
                    at,
                    format!("{option} {raw:?}: [] on {name}, which is not a list"),
                );
                return None;
            } else if !each {
                if fd.is_map && (id || !last) {
                    self.fail(
                        at,
                        format!("{option} {raw:?}: {name} is a map, which a path cannot enter"),
                    );
                    return None;
                }
                if fd.cardinality == FieldCardinality::Repeated && id {
                    self.fail(
                        at,
                        format!("{option} {raw:?}: {name} is repeated, so it needs []"),
                    );
                    return None;
                }
                if fd.cardinality == FieldCardinality::Repeated && !last {
                    self.fail(
                        at,
                        format!(
                            "{option} {raw:?}: {name} is repeated, which {option} cannot enter"
                        ),
                    );
                    return None;
                }
            }
            steps.push(PathStep {
                field: fd.clone(),
                each,
            });
            msg = fd.message.as_ref();
            if last && id && fd.kind != FieldKind::String {
                self.fail(
                    at,
                    format!("{option} {raw:?}: {name} is {}, not a string", fd.kind),
                );
                return None;
            }
        }
        Some(FieldPath {
            raw: raw.to_string(),
            steps,
        })
    }

    pub fn check_retired(&mut self, o: &RegistrationOptions) {
        for name in &o.retired_kinds {
            if !self.own_kind(name) {
                self.fail(
                    "",
                    format!("retired kind {name:?} is not {}.<type>", self.domain),
                );
            } else if self.kinds.contains_key(name) {
                self.fail("", format!("kind {name} is both declared and retired"));
            }
        }
        for (name, actions) in &o.retired_actions {
            if o.retired_kinds.contains(name) {
                self.fail(
                    "",
                    format!(
                        "kind {name} is given to both WithRetiredKinds and WithRetiredActions (retiring the kind is enough)"
                    ),
                );
                continue;
            }
            if !self.own_kind(name) {
                self.fail(
                    "",
                    format!(
                        "retired actions name kind {name:?}, which is not {}.<type>",
                        self.domain
                    ),
                );
                continue;
            }
            if actions.is_empty() {
                self.fail(
                    "",
                    format!("kind {name} is given to WithRetiredActions with no actions"),
                );
            }
            for &a in actions {
                if !a.is_valid() {
                    self.fail(
                        "",
                        format!("kind {name} retires action {a}, which is not in the vocabulary"),
                    );
                } else if let Some(k) = self.kinds.get(name)
                    && k.actions.contains(&a)
                {
                    self.fail("", format!("kind {name} both declares and retires {a}"));
                }
            }
        }
    }

    fn root<'a>(&'a self, mut name: &'a str) -> String {
        let mut seen = HashSet::new();
        while seen.insert(name) {
            let Some(k) = self.kinds.get(name) else {
                break;
            };
            let parent = k.parent_kind.as_str();
            if !self.kinds.contains_key(parent) {
                return name.to_string();
            }
            name = parent;
        }
        name.to_string()
    }

    fn descends(&self, child: &str, ancestor: &str) -> bool {
        let mut seen = HashSet::new();
        seen.insert(child);
        let mut cur = self
            .kinds
            .get(child)
            .map(|k| k.parent_kind.as_str())
            .unwrap_or("");
        while !cur.is_empty() && seen.insert(cur) {
            if cur == ancestor {
                return true;
            }
            cur = self
                .kinds
                .get(cur)
                .map(|k| k.parent_kind.as_str())
                .unwrap_or("");
        }
        false
    }

    fn own_kind(&self, name: &str) -> bool {
        let prefix = format!("{}.", self.domain);
        name.strip_prefix(&prefix).is_some_and(valid_name_ident)
    }

    fn check_new_options(&mut self, at: &str, unknown_options: &[u32], unreadable: bool) -> bool {
        if unreadable {
            self.fail(at, "has options this SDK cannot read, so upgrade the SDK");
            return false;
        }
        for &num in unknown_options {
            if (FIRST_OPTION..=LAST_OPTION).contains(&num) {
                self.fail(
                    at,
                    format!(
                        "has Latchkey option {num}, which this SDK does not know, so upgrade the SDK"
                    ),
                );
                return false;
            }
        }
        true
    }
}

pub fn sorted_actions(actions: &[Action]) -> Vec<Action> {
    let mut out = actions.to_vec();
    out.sort();
    out.dedup();
    out
}
