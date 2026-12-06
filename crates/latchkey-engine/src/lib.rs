#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! `latchkey-engine`: Core RBAC/ABAC authorization model, policy evaluation, lock-free snapshot holder, and product SDK.

pub mod cache;
pub mod check;
pub mod compile;
pub mod display;
pub mod explain;
pub mod mode;
pub mod model;
pub mod path;
pub mod sdk;
pub mod semver;
pub mod snapshot;

pub use cache::{CachedDecision, CheckItem, DecisionCache, MAX_CACHED_DECISIONS};
pub use check::{Decision, DenyReason, EngineError, Request};
pub use compile::{Access, CompiledMethod, CompiledRequirement, Compiler, RegistrationOptions};
pub use display::{MAX_DISPLAY_NAME, MAX_LOGO_URL, valid_display_name, valid_logo_url};
pub use explain::{EffectiveBinding, Explanation};
pub use mode::{Config, ConfigError, Mode, config_from_env};
pub use model::{
    ADMIN_ROLE_ID, Action, Binding, CREATOR_ROLE_ID, Group, Kind, MemberType, ParseSubjectError,
    Permission, Role, Snapshot, Subject, SubjectRecord, SubjectType, Tenant, VIEWER_ROLE_ID,
    builtin_roles, modules_role_to_builtin_id, parse_subject,
};
pub use path::{FieldPath, PathStep};
pub use sdk::{
    AdmittedDecision, Authorizer, CallerFunc, DEFAULT_CHECK_TIMEOUT, DEFAULT_DECISION_CACHE_TTL,
    DEFAULT_RECHECK_INTERVAL, DomainRegistrar, FIRST_PUSH_WAIT, Interceptor, InterceptorOptions,
    LONGEST_PUSH_WAIT, MAX_CHECKS, MAX_DECISION_CACHE_TTL, MAX_PURGE_ATTEMPTS, MAX_QUEUED_PURGES,
    MAX_RECHECK_INTERVAL, PUSH_ATTEMPT_TIMEOUT, ParentResolver, Purger, Registration, Remote,
    caller_from_modules_identity,
};
pub use semver::{Semver, canonical_version, compare_versions, is_semver};
pub use snapshot::{
    Holder, ReloadObserver, Revisions, SCOPE_FULL, SCOPE_KINDS, SCOPE_TENANT, SnapshotError,
    SnapshotReader,
};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    use latchkey_proto::{
        DynamicMessage, FieldDescriptor, FieldValue, FileDescriptor, MessageDescriptor,
        MethodDescriptor, MethodOptions, ServiceDescriptor, ServiceOptions,
    };

    use super::*;

    fn sample_snapshot() -> Snapshot {
        let mut kinds = HashMap::new();
        kinds.insert(
            "filament.pipeline".to_string(),
            Kind {
                name: "filament.pipeline".to_string(),
                actions: vec![
                    Action::Read,
                    Action::Create,
                    Action::Update,
                    Action::Delete,
                    Action::Invoke,
                ],
                admin_only: false,
                resource_scoped: true,
                parent_kind: String::new(),
                retired: false,
                display_name: "Pipeline".to_string(),
            },
        );
        kinds.insert(
            "filament.host".to_string(),
            Kind {
                name: "filament.host".to_string(),
                actions: vec![Action::Read, Action::Update],
                admin_only: true,
                resource_scoped: true,
                parent_kind: String::new(),
                retired: false,
                display_name: String::new(),
            },
        );
        kinds.insert(
            "filament.legacy".to_string(),
            Kind {
                name: "filament.legacy".to_string(),
                actions: vec![Action::Read],
                admin_only: false,
                resource_scoped: true,
                parent_kind: String::new(),
                retired: true,
                display_name: String::new(),
            },
        );

        let mut acme = Tenant::new("acme", 42);
        let derek = Subject::user("derek");
        let rick = Subject::user("rick");
        let former = Subject::user("former");
        let ci = Subject::service("ci");

        acme.subjects.insert(
            derek.clone(),
            SubjectRecord {
                subject: derek.clone(),
                active: true,
            },
        );
        acme.subjects.insert(
            rick.clone(),
            SubjectRecord {
                subject: rick.clone(),
                active: true,
            },
        );
        acme.subjects.insert(
            former.clone(),
            SubjectRecord {
                subject: former,
                active: false,
            },
        );
        acme.subjects.insert(
            ci.clone(),
            SubjectRecord {
                subject: ci,
                active: true,
            },
        );

        let everyone_id = "99999999-0000-0000-0000-000000000001".to_string();
        acme.groups.insert(
            everyone_id.clone(),
            Group {
                id: everyone_id.clone(),
                name: "Everyone".to_string(),
                builtin: true,
            },
        );
        let editor_role_id = "cccccccc-0000-0000-0000-000000000001".to_string();
        acme.roles.insert(
            editor_role_id.clone(),
            Role {
                id: editor_role_id.clone(),
                name: "editor".to_string(),
                permissions: vec![
                    Permission::new("filament.pipeline", Action::Invoke),
                    Permission::new("filament.pipeline", Action::Update),
                ],
            },
        );

        acme.bindings = vec![
            Binding {
                id: "b-viewer".to_string(),
                role_id: VIEWER_ROLE_ID.to_string(),
                member_type: MemberType::Group,
                member_id: everyone_id,
                kind: String::new(),
                resource_id: String::new(),
            },
            Binding {
                id: "b-derek-p1".to_string(),
                role_id: editor_role_id,
                member_type: MemberType::User,
                member_id: "derek".to_string(),
                kind: "filament.pipeline".to_string(),
                resource_id: "p1".to_string(),
            },
            Binding {
                id: "b-rick-admin".to_string(),
                role_id: ADMIN_ROLE_ID.to_string(),
                member_type: MemberType::User,
                member_id: "rick".to_string(),
                kind: String::new(),
                resource_id: String::new(),
            },
        ];

        let mut tenants = HashMap::new();
        tenants.insert("acme".to_string(), acme);
        Snapshot {
            kinds,
            tenants,
            instance_revision: 9,
        }
    }

    #[test]
    fn test_check_and_explain_semantics() {
        let snap = sample_snapshot();

        // Derek reads via Everyone -> Viewer
        let d = snap
            .check(&Request {
                tenant: "acme".to_string(),
                subject: Subject::user("derek"),
                kind: "filament.pipeline".to_string(),
                action: Action::Read,
                resource_id: String::new(),
                actor: None,
            })
            .unwrap();
        assert!(d.allowed);
        assert_eq!(d.binding_id, "b-viewer");
        assert_eq!(d.revision, 42);
        assert_eq!(d.instance_revision, 9);

        // Derek updates p1 via resource binding
        let d = snap
            .check(&Request {
                tenant: "acme".to_string(),
                subject: Subject::user("derek"),
                kind: "filament.pipeline".to_string(),
                action: Action::Update,
                resource_id: "p1".to_string(),
                actor: None,
            })
            .unwrap();
        assert!(d.allowed);
        assert_eq!(d.binding_id, "b-derek-p1");

        // Impersonation denies non-read
        let d = snap
            .check(&Request {
                tenant: "acme".to_string(),
                subject: Subject::user("derek"),
                kind: "filament.pipeline".to_string(),
                action: Action::Update,
                resource_id: "p1".to_string(),
                actor: Some(Subject::user("staff")),
            })
            .unwrap();
        assert!(!d.allowed);
        assert_eq!(d.reason, DenyReason::ImpersonationNotAllowed);

        // Unseen user gets JIT admission and Everyone -> Viewer
        let d = snap
            .check(&Request {
                tenant: "acme".to_string(),
                subject: Subject::user("newcomer"),
                kind: "filament.pipeline".to_string(),
                action: Action::Read,
                resource_id: String::new(),
                actor: None,
            })
            .unwrap();
        assert!(d.allowed);
        assert!(d.just_in_time);

        // Unseen service is denied as SubjectUnknown
        let d = snap
            .check(&Request {
                tenant: "acme".to_string(),
                subject: Subject::service("unknown-svc"),
                kind: "filament.pipeline".to_string(),
                action: Action::Read,
                resource_id: String::new(),
                actor: None,
            })
            .unwrap();
        assert!(!d.allowed);
        assert_eq!(d.reason, DenyReason::SubjectUnknown);

        // Inactive user is denied
        let d = snap
            .check(&Request {
                tenant: "acme".to_string(),
                subject: Subject::user("former"),
                kind: "filament.pipeline".to_string(),
                action: Action::Read,
                resource_id: String::new(),
                actor: None,
            })
            .unwrap();
        assert!(!d.allowed);
        assert_eq!(d.reason, DenyReason::SubjectInactive);

        // Admin-only kind is allowed to Rick (Admin) and denied to Derek
        let d_rick = snap
            .check(&Request {
                tenant: "acme".to_string(),
                subject: Subject::user("rick"),
                kind: "filament.host".to_string(),
                action: Action::Update,
                resource_id: "h1".to_string(),
                actor: None,
            })
            .unwrap();
        assert!(d_rick.allowed);
        assert!(snap.is_admin("acme", &Subject::user("rick")));
        assert!(!snap.is_admin("acme", &Subject::user("derek")));

        let exp = snap.explain("acme", &Subject::user("derek")).unwrap();
        assert!(exp.known);
        assert!(exp.active);
        assert_eq!(exp.bindings.len(), 2);
    }

    #[test]
    fn test_compiler_and_path_extraction() {
        let node_msg = MessageDescriptor::new(
            "filament.v1.Node",
            vec![FieldDescriptor::string_field("connection_id")],
        );
        let graph_msg = MessageDescriptor::new(
            "filament.v1.Graph",
            vec![FieldDescriptor::repeated_message_field("nodes", node_msg)],
        );
        let req_msg = MessageDescriptor::new(
            "filament.v1.UpdatePipelineRequest",
            vec![
                FieldDescriptor::string_field("pipeline_id"),
                FieldDescriptor::message_field("graph", graph_msg),
            ],
        );

        let file = FileDescriptor::with_domain(
            "filament/v1/service.proto",
            latchkey_proto::Domain {
                name: "filament".to_string(),
                display_name: "Filament".to_string(),
                logo_url: "https://cdn.example.com/logo.svg".to_string(),
                has_unknown_fields: false,
            },
        );

        let svc = ServiceDescriptor::new(
            "filament.v1.PipelineService",
            Some(file),
            ServiceOptions {
                kinds: vec![
                    latchkey_proto::Kind {
                        name: "filament.pipeline".to_string(),
                        actions: vec![latchkey_proto::Action::Read, latchkey_proto::Action::Update],
                        resource_scoped: true,
                        display_name: "Pipeline".to_string(),
                        ..Default::default()
                    },
                    latchkey_proto::Kind {
                        name: "filament.connection".to_string(),
                        actions: vec![latchkey_proto::Action::Use],
                        resource_scoped: true,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            vec![MethodDescriptor::unary(
                "UpdatePipeline",
                req_msg,
                MethodOptions {
                    requires: vec![
                        latchkey_proto::Requirement {
                            action: latchkey_proto::Action::Update,
                            id_field: "pipeline_id".to_string(),
                            ..Default::default()
                        },
                        latchkey_proto::Requirement {
                            kind: "filament.connection".to_string(),
                            action: latchkey_proto::Action::Use,
                            id_field: "graph.nodes[].connection_id".to_string(),
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            )],
        );

        let reg = Registration::new(
            "filament",
            "1.2.0",
            &[Some(svc)],
            RegistrationOptions::default(),
        )
        .unwrap();
        assert_eq!(reg.domain(), "filament");
        assert_eq!(
            reg.procedures(),
            vec!["/filament.v1.PipelineService/UpdatePipeline".to_string()]
        );

        let m = &reg.methods["/filament.v1.PipelineService/UpdatePipeline"];
        let mut n1 = DynamicMessage::new();
        n1.set_str("connection_id", "c1");
        let mut n2 = DynamicMessage::new();
        n2.set_str("connection_id", "c2");
        let mut g = DynamicMessage::new();
        g.set_list(
            "nodes",
            vec![FieldValue::Message(n1), FieldValue::Message(n2)],
        );
        let mut msg = DynamicMessage::new();
        msg.set_str("pipeline_id", "p1");
        msg.set_msg("graph", g);

        assert_eq!(
            m.requirements[0].id.as_ref().unwrap().values(&msg),
            vec!["p1".to_string()]
        );
        assert_eq!(
            m.requirements[1].id.as_ref().unwrap().values(&msg),
            vec!["c1".to_string(), "c2".to_string()]
        );
    }

    #[test]
    fn test_decision_cache_revision_invalidation() {
        let cache = DecisionCache::new(Duration::from_secs(5));
        let now = Instant::now();
        let subj = latchkey_proto::Subject::user("alice");
        let chk = CheckItem {
            kind: "filament.pipeline".to_string(),
            action: latchkey_proto::Action::Read,
            id: String::new(),
        };
        cache.put_at(
            "acme",
            &subj,
            &chk,
            true,
            latchkey_proto::DenyReason::Unspecified,
            10,
            2,
            now,
        );
        assert!(cache.get_at("acme", &subj, &chk, now).is_some());

        // Seeing a newer tenant revision invalidates the cached decision
        cache.seen("acme", 11, 2);
        assert!(cache.get_at("acme", &subj, &chk, now).is_none());
    }

    #[test]
    fn test_semver_display_mode_and_modules_identity_bridge() {
        assert_eq!(canonical_version("1.2.3"), Some("v1.2.3".to_string()));
        assert_eq!(
            compare_versions("v1.2.0", "v1.10.0"),
            std::cmp::Ordering::Less
        );
        assert!(valid_display_name("Filament Data Platform"));
        assert!(!valid_display_name(" bad leading space"));
        assert!(valid_logo_url("https://example.com/logo.svg"));
        assert!(!valid_logo_url("http://insecure.example.com/logo.svg"));

        let cfg = config_from_env(
            |k| match k {
                "LATCHKEY_MODE" => "remote".to_string(),
                "LATCHKEY_ADDR" => "https://latchkey.internal:8080".to_string(),
                _ => String::new(),
            },
            true,
        )
        .unwrap();
        assert_eq!(cfg.mode, Mode::Remote);

        assert_eq!(
            modules_role_to_builtin_id(modules_identity::Role::Admin),
            Some(ADMIN_ROLE_ID)
        );

        let mut ext = http::Extensions::new();
        modules_identity::insert_caller(
            &mut ext,
            modules_identity::Caller {
                user_id: "u-99".to_string(),
                tenant_external_id: "org-1".to_string(),
                ..Default::default()
            },
        );
        let cf = caller_from_modules_identity();
        let (tenant, subj) = cf(&ext).unwrap();
        assert_eq!(tenant, "org-1");
        assert_eq!(subj, latchkey_proto::Subject::user("u-99"));
    }
}
