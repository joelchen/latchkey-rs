#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Persistence layer (`Store`/`Reader`/`Writer` traits, `SqliteStore`, `PostgresStore`, and `export::copy`).

pub mod audit;
pub mod export;
pub mod policy;
pub mod postgres;
pub mod sqlite;
pub mod types;
pub mod write;

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;
use tokio::sync::broadcast;

use latchkey_engine::{
    Kind as EngineKind, Snapshot, SnapshotReader, Subject as EngineSubject, Tenant,
};
use latchkey_proto::DirectoryChange;

pub use postgres::{INSTALL_SQL, NOTIFY_CHANNEL, PostgresStore};
pub use sqlite::{LATEST_MIGRATION_VERSION, SqliteStore, extract_goose_up};
pub use types::{
    Actor, AuditEntry, AuditFilter, Binding, BindingFilter, BindingSpec, Change, DatastoreError,
    DirectoryOutcome, Domain, DomainSpec, Group, GroupSource, Notification, Page,
    RegisterDomainOutcome, Role, RoleSpec, Subject, SubjectSource, SubjectSpec, ascii_lower,
    canonical_id, valid_tenant_id,
};

/// Unified persistence interface implemented by `SqliteStore` and `PostgresStore`.
#[async_trait]
pub trait Store: SnapshotReader + Send + Sync {
    // Notifications
    fn subscribe(&self) -> broadcast::Receiver<Notification>;

    // Snapshot & domain reads
    async fn store_read_all(&self) -> Result<Snapshot, DatastoreError>;
    async fn store_read_tenant(&self, tenant_id: &str) -> Result<Tenant, DatastoreError>;
    async fn store_read_kinds(&self) -> Result<(HashMap<String, EngineKind>, u64), DatastoreError>;
    async fn store_list_revisions(&self) -> Result<(HashMap<String, u64>, u64), DatastoreError>;
    async fn list_domains(&self) -> Result<(Vec<Domain>, u64), DatastoreError>;
    async fn domain_owners(&self) -> Result<(HashMap<String, EngineSubject>, u64), DatastoreError>;

    // Tenant & bootstrap
    async fn ensure_tenant(
        &self,
        tenant_id: &str,
        first_admin: Option<&EngineSubject>,
        actor: &Actor,
    ) -> Result<(bool, u64), DatastoreError>;
    async fn ensure_admin(
        &self,
        tenant_id: &str,
        admin: &EngineSubject,
        actor: &Actor,
    ) -> Result<(bool, u64), DatastoreError>;
    async fn save_jit_subject(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
    ) -> Result<bool, DatastoreError>;
    async fn is_admin(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
    ) -> Result<(bool, u64), DatastoreError>;
    async fn has_admin(&self, tenant_id: &str) -> Result<(bool, u64), DatastoreError>;

    // Roles
    async fn create_role(
        &self,
        tenant_id: &str,
        spec: &RoleSpec,
        actor: &Actor,
    ) -> Result<(Role, u64), DatastoreError>;
    async fn update_role(
        &self,
        tenant_id: &str,
        name: &str,
        spec: &RoleSpec,
        etag: &str,
        actor: &Actor,
    ) -> Result<(Role, u64), DatastoreError>;
    async fn delete_role(
        &self,
        tenant_id: &str,
        name: &str,
        actor: &Actor,
    ) -> Result<u64, DatastoreError>;
    async fn get_role(&self, tenant_id: &str, name: &str) -> Result<(Role, u64), DatastoreError>;
    async fn list_roles(
        &self,
        tenant_id: &str,
        p: Page,
    ) -> Result<(Vec<Role>, usize, u64), DatastoreError>;

    // Bindings
    async fn create_binding(
        &self,
        tenant_id: &str,
        spec: &BindingSpec,
        actor: &Actor,
    ) -> Result<(Binding, u64), DatastoreError>;
    async fn delete_binding(
        &self,
        tenant_id: &str,
        binding_id: &str,
        actor: &Actor,
    ) -> Result<u64, DatastoreError>;
    async fn purge_resource(
        &self,
        tenant_id: &str,
        owner: &EngineSubject,
        kind: &str,
        resource_id: &str,
        actor: &Actor,
    ) -> Result<(usize, u64), DatastoreError>;
    async fn list_bindings(
        &self,
        tenant_id: &str,
        f: &BindingFilter,
        p: Page,
    ) -> Result<(Vec<Binding>, usize, u64), DatastoreError>;

    // Groups & members
    async fn create_group(
        &self,
        tenant_id: &str,
        name: &str,
        actor: &Actor,
    ) -> Result<(Group, u64), DatastoreError>;
    async fn rename_group(
        &self,
        tenant_id: &str,
        group_id: &str,
        name: &str,
        actor: &Actor,
    ) -> Result<(Group, u64), DatastoreError>;
    async fn delete_group(
        &self,
        tenant_id: &str,
        group_id: &str,
        actor: &Actor,
    ) -> Result<u64, DatastoreError>;
    async fn list_groups(
        &self,
        tenant_id: &str,
        search: &str,
        p: Page,
    ) -> Result<(Vec<Group>, usize, u64), DatastoreError>;
    async fn add_members(
        &self,
        tenant_id: &str,
        group_id: &str,
        subjects: &[EngineSubject],
        actor: &Actor,
    ) -> Result<u64, DatastoreError>;
    async fn remove_members(
        &self,
        tenant_id: &str,
        group_id: &str,
        subjects: &[EngineSubject],
        actor: &Actor,
    ) -> Result<u64, DatastoreError>;
    async fn list_members(
        &self,
        tenant_id: &str,
        group_id: &str,
        p: Page,
    ) -> Result<(Vec<EngineSubject>, usize, u64), DatastoreError>;

    // Subjects
    async fn add_subject(
        &self,
        tenant_id: &str,
        spec: &SubjectSpec,
        actor: &Actor,
    ) -> Result<(Subject, u64), DatastoreError>;
    async fn set_subject_active(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
        active: bool,
        actor: &Actor,
    ) -> Result<(Subject, u64), DatastoreError>;
    async fn update_subject(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
        display_name: Option<&str>,
        email: Option<&str>,
        actor: &Actor,
    ) -> Result<(Subject, u64), DatastoreError>;
    async fn get_subject(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
    ) -> Result<(Subject, u64), DatastoreError>;
    async fn list_subjects(
        &self,
        tenant_id: &str,
        search: &str,
        p: Page,
    ) -> Result<(Vec<Subject>, usize, u64), DatastoreError>;

    // Audit
    async fn list_audit(
        &self,
        tenant_id: &str,
        f: &AuditFilter,
        p: Page,
    ) -> Result<(Vec<AuditEntry>, usize), DatastoreError>;
    async fn list_instance_audit(
        &self,
        f: &AuditFilter,
        p: Page,
    ) -> Result<(Vec<AuditEntry>, usize), DatastoreError>;

    // Domains & kinds
    async fn set_domain_owners(
        &self,
        owners: &BTreeMap<String, EngineSubject>,
        actor: &Actor,
    ) -> Result<u64, DatastoreError>;
    async fn set_domain_owners_and_db_roles(
        &self,
        owners: &BTreeMap<String, EngineSubject>,
        db_roles: &BTreeMap<String, String>,
        actor: &Actor,
    ) -> Result<u64, DatastoreError>;
    async fn set_domain_db_role(
        &self,
        domain: &str,
        role: &str,
        actor: &Actor,
    ) -> Result<u64, DatastoreError>;
    async fn register_domain(
        &self,
        d: &DomainSpec,
        actor: &Actor,
    ) -> Result<RegisterDomainOutcome, DatastoreError>;
    async fn set_kind_retired(
        &self,
        kind: &str,
        retired: bool,
        actor: &Actor,
    ) -> Result<u64, DatastoreError>;

    // Directory sync
    async fn apply_directory_changes(
        &self,
        tenant_id: &str,
        changes: &[DirectoryChange],
        actor: &Actor,
    ) -> Result<(u32, u32, u32, u64), DatastoreError>;
    async fn replace_directory_group_members(
        &self,
        tenant_id: &str,
        group_external_id: &str,
        subjects: &[EngineSubject],
        source_version: i64,
        actor: &Actor,
    ) -> Result<(u32, u32, bool, u64), DatastoreError>;
}

macro_rules! impl_store {
    ($ty:ty) => {
        #[async_trait]
        impl Store for $ty {
            fn subscribe(&self) -> broadcast::Receiver<Notification> {
                <$ty>::subscribe(self)
            }

            async fn store_read_all(&self) -> Result<Snapshot, DatastoreError> {
                <$ty>::read_all(self).await
            }

            async fn store_read_tenant(&self, tenant_id: &str) -> Result<Tenant, DatastoreError> {
                <$ty>::read_tenant(self, tenant_id).await
            }

            async fn store_read_kinds(
                &self,
            ) -> Result<(HashMap<String, EngineKind>, u64), DatastoreError> {
                <$ty>::read_kinds(self).await
            }

            async fn store_list_revisions(
                &self,
            ) -> Result<(HashMap<String, u64>, u64), DatastoreError> {
                <$ty>::list_revisions(self).await
            }

            async fn list_domains(&self) -> Result<(Vec<Domain>, u64), DatastoreError> {
                <$ty>::list_domains(self).await
            }

            async fn domain_owners(
                &self,
            ) -> Result<(HashMap<String, EngineSubject>, u64), DatastoreError> {
                <$ty>::domain_owners(self).await
            }

            async fn ensure_tenant(
                &self,
                tenant_id: &str,
                first_admin: Option<&EngineSubject>,
                actor: &Actor,
            ) -> Result<(bool, u64), DatastoreError> {
                <$ty>::ensure_tenant(self, tenant_id, first_admin, actor).await
            }

            async fn ensure_admin(
                &self,
                tenant_id: &str,
                admin: &EngineSubject,
                actor: &Actor,
            ) -> Result<(bool, u64), DatastoreError> {
                <$ty>::ensure_admin(self, tenant_id, admin, actor).await
            }

            async fn save_jit_subject(
                &self,
                tenant_id: &str,
                s: &EngineSubject,
            ) -> Result<bool, DatastoreError> {
                <$ty>::save_jit_subject(self, tenant_id, s).await
            }

            async fn is_admin(
                &self,
                tenant_id: &str,
                s: &EngineSubject,
            ) -> Result<(bool, u64), DatastoreError> {
                <$ty>::is_admin(self, tenant_id, s).await
            }

            async fn has_admin(&self, tenant_id: &str) -> Result<(bool, u64), DatastoreError> {
                <$ty>::has_admin(self, tenant_id).await
            }

            async fn create_role(
                &self,
                tenant_id: &str,
                spec: &RoleSpec,
                actor: &Actor,
            ) -> Result<(Role, u64), DatastoreError> {
                <$ty>::create_role(self, tenant_id, spec, actor).await
            }

            async fn update_role(
                &self,
                tenant_id: &str,
                name: &str,
                spec: &RoleSpec,
                etag: &str,
                actor: &Actor,
            ) -> Result<(Role, u64), DatastoreError> {
                <$ty>::update_role(self, tenant_id, name, spec, etag, actor).await
            }

            async fn delete_role(
                &self,
                tenant_id: &str,
                name: &str,
                actor: &Actor,
            ) -> Result<u64, DatastoreError> {
                <$ty>::delete_role(self, tenant_id, name, actor).await
            }

            async fn get_role(
                &self,
                tenant_id: &str,
                name: &str,
            ) -> Result<(Role, u64), DatastoreError> {
                <$ty>::get_role(self, tenant_id, name).await
            }

            async fn list_roles(
                &self,
                tenant_id: &str,
                p: Page,
            ) -> Result<(Vec<Role>, usize, u64), DatastoreError> {
                <$ty>::list_roles(self, tenant_id, p).await
            }

            async fn create_binding(
                &self,
                tenant_id: &str,
                spec: &BindingSpec,
                actor: &Actor,
            ) -> Result<(Binding, u64), DatastoreError> {
                <$ty>::create_binding(self, tenant_id, spec, actor).await
            }

            async fn delete_binding(
                &self,
                tenant_id: &str,
                binding_id: &str,
                actor: &Actor,
            ) -> Result<u64, DatastoreError> {
                <$ty>::delete_binding(self, tenant_id, binding_id, actor).await
            }

            async fn purge_resource(
                &self,
                tenant_id: &str,
                owner: &EngineSubject,
                kind: &str,
                resource_id: &str,
                actor: &Actor,
            ) -> Result<(usize, u64), DatastoreError> {
                <$ty>::purge_resource(self, tenant_id, owner, kind, resource_id, actor).await
            }

            async fn list_bindings(
                &self,
                tenant_id: &str,
                f: &BindingFilter,
                p: Page,
            ) -> Result<(Vec<Binding>, usize, u64), DatastoreError> {
                <$ty>::list_bindings(self, tenant_id, f, p).await
            }

            async fn create_group(
                &self,
                tenant_id: &str,
                name: &str,
                actor: &Actor,
            ) -> Result<(Group, u64), DatastoreError> {
                <$ty>::create_group(self, tenant_id, name, actor).await
            }

            async fn rename_group(
                &self,
                tenant_id: &str,
                group_id: &str,
                name: &str,
                actor: &Actor,
            ) -> Result<(Group, u64), DatastoreError> {
                <$ty>::rename_group(self, tenant_id, group_id, name, actor).await
            }

            async fn delete_group(
                &self,
                tenant_id: &str,
                group_id: &str,
                actor: &Actor,
            ) -> Result<u64, DatastoreError> {
                <$ty>::delete_group(self, tenant_id, group_id, actor).await
            }

            async fn list_groups(
                &self,
                tenant_id: &str,
                search: &str,
                p: Page,
            ) -> Result<(Vec<Group>, usize, u64), DatastoreError> {
                <$ty>::list_groups(self, tenant_id, search, p).await
            }

            async fn add_members(
                &self,
                tenant_id: &str,
                group_id: &str,
                subjects: &[EngineSubject],
                actor: &Actor,
            ) -> Result<u64, DatastoreError> {
                <$ty>::add_members(self, tenant_id, group_id, subjects, actor).await
            }

            async fn remove_members(
                &self,
                tenant_id: &str,
                group_id: &str,
                subjects: &[EngineSubject],
                actor: &Actor,
            ) -> Result<u64, DatastoreError> {
                <$ty>::remove_members(self, tenant_id, group_id, subjects, actor).await
            }

            async fn list_members(
                &self,
                tenant_id: &str,
                group_id: &str,
                p: Page,
            ) -> Result<(Vec<EngineSubject>, usize, u64), DatastoreError> {
                <$ty>::list_members(self, tenant_id, group_id, p).await
            }

            async fn add_subject(
                &self,
                tenant_id: &str,
                spec: &SubjectSpec,
                actor: &Actor,
            ) -> Result<(Subject, u64), DatastoreError> {
                <$ty>::add_subject(self, tenant_id, spec, actor).await
            }

            async fn set_subject_active(
                &self,
                tenant_id: &str,
                s: &EngineSubject,
                active: bool,
                actor: &Actor,
            ) -> Result<(Subject, u64), DatastoreError> {
                <$ty>::set_subject_active(self, tenant_id, s, active, actor).await
            }

            async fn update_subject(
                &self,
                tenant_id: &str,
                s: &EngineSubject,
                display_name: Option<&str>,
                email: Option<&str>,
                actor: &Actor,
            ) -> Result<(Subject, u64), DatastoreError> {
                <$ty>::update_subject(self, tenant_id, s, display_name, email, actor).await
            }

            async fn get_subject(
                &self,
                tenant_id: &str,
                s: &EngineSubject,
            ) -> Result<(Subject, u64), DatastoreError> {
                <$ty>::get_subject(self, tenant_id, s).await
            }

            async fn list_subjects(
                &self,
                tenant_id: &str,
                search: &str,
                p: Page,
            ) -> Result<(Vec<Subject>, usize, u64), DatastoreError> {
                <$ty>::list_subjects(self, tenant_id, search, p).await
            }

            async fn list_audit(
                &self,
                tenant_id: &str,
                f: &AuditFilter,
                p: Page,
            ) -> Result<(Vec<AuditEntry>, usize), DatastoreError> {
                <$ty>::list_audit(self, tenant_id, f, p).await
            }

            async fn list_instance_audit(
                &self,
                f: &AuditFilter,
                p: Page,
            ) -> Result<(Vec<AuditEntry>, usize), DatastoreError> {
                <$ty>::list_instance_audit(self, f, p).await
            }

            async fn set_domain_owners(
                &self,
                owners: &BTreeMap<String, EngineSubject>,
                actor: &Actor,
            ) -> Result<u64, DatastoreError> {
                <$ty>::set_domain_owners(self, owners, actor).await
            }

            async fn set_domain_owners_and_db_roles(
                &self,
                owners: &BTreeMap<String, EngineSubject>,
                db_roles: &BTreeMap<String, String>,
                actor: &Actor,
            ) -> Result<u64, DatastoreError> {
                <$ty>::set_domain_owners_and_db_roles(self, owners, db_roles, actor).await
            }

            async fn set_domain_db_role(
                &self,
                domain: &str,
                role: &str,
                actor: &Actor,
            ) -> Result<u64, DatastoreError> {
                <$ty>::set_domain_db_role(self, domain, role, actor).await
            }

            async fn register_domain(
                &self,
                d: &DomainSpec,
                actor: &Actor,
            ) -> Result<RegisterDomainOutcome, DatastoreError> {
                <$ty>::register_domain(self, d, actor).await
            }

            async fn set_kind_retired(
                &self,
                kind: &str,
                retired: bool,
                actor: &Actor,
            ) -> Result<u64, DatastoreError> {
                <$ty>::set_kind_retired(self, kind, retired, actor).await
            }

            async fn apply_directory_changes(
                &self,
                tenant_id: &str,
                changes: &[DirectoryChange],
                actor: &Actor,
            ) -> Result<(u32, u32, u32, u64), DatastoreError> {
                <$ty>::apply_directory_changes(self, tenant_id, changes, actor).await
            }

            async fn replace_directory_group_members(
                &self,
                tenant_id: &str,
                group_external_id: &str,
                subjects: &[EngineSubject],
                source_version: i64,
                actor: &Actor,
            ) -> Result<(u32, u32, bool, u64), DatastoreError> {
                <$ty>::replace_directory_group_members(
                    self,
                    tenant_id,
                    group_external_id,
                    subjects,
                    source_version,
                    actor,
                )
                .await
            }
        }
    };
}

impl_store!(SqliteStore);
impl_store!(PostgresStore);

#[cfg(test)]
mod tests {
    use super::*;
    use latchkey_engine::{Action, MemberType, Permission, Request};
    use latchkey_proto::{
        DirectoryChangeVariant, DirectoryGroup, GroupMemberChange, Subject as ProtoSubject,
        SubjectRecord as ProtoSubjectRecord, SubjectSource as ProtoSubjectSource,
        SubjectType as ProtoSubjectType,
    };

    const WORKED_EXAMPLE_SQL: &str = include_str!("../migrations/sqlite/worked_example.sql");

    #[tokio::test]
    async fn test_sqlite_schema_and_worked_example() {
        let store = SqliteStore::open(":memory:").await.unwrap();
        assert!(matches!(
            store.check_schema().await,
            Err(DatastoreError::SchemaBehind(_))
        ));
        store.migrate().await.unwrap();
        store.check_schema().await.unwrap();

        sqlx::raw_sql(WORKED_EXAMPLE_SQL)
            .execute(store.pool())
            .await
            .unwrap();

        let snap = store.read_all().await.unwrap();
        assert_eq!(snap.instance_revision, 9);
        assert_eq!(snap.kinds.len(), 5);
        assert_eq!(snap.tenants.len(), 2);

        let acme = "aaaaaaaa-0000-0000-0000-000000000001";
        // rickastley is admin in acme
        let dec = snap
            .check(&Request {
                tenant: acme.to_string(),
                subject: EngineSubject::user("rickastley"),
                kind: "filament.host".to_string(),
                action: Action::Update,
                resource_id: "h1".to_string(),
                actor: None,
            })
            .unwrap();
        assert!(dec.allowed);

        // derek has Pipeline editor on pipeline abc123
        let dec = snap
            .check(&Request {
                tenant: acme.to_string(),
                subject: EngineSubject::user("derek"),
                kind: "filament.pipeline".to_string(),
                action: Action::Invoke,
                resource_id: "abc123".to_string(),
                actor: None,
            })
            .unwrap();
        assert!(dec.allowed);
    }

    #[tokio::test]
    async fn test_sqlite_crud_roles_bindings_groups_subjects_audit() {
        let store = SqliteStore::open(":memory:").await.unwrap();
        store.migrate().await.unwrap();
        let actor = Actor::new("user:alice");

        // Domain registration
        let mut owners = BTreeMap::new();
        owners.insert("filament".to_string(), EngineSubject::service("filament"));
        store.set_domain_owners(&owners, &actor).await.unwrap();
        let outcome = store
            .register_domain(
                &DomainSpec {
                    name: "filament".to_string(),
                    version: "v1.0.0".to_string(),
                    kinds: vec![EngineKind {
                        name: "filament.pipeline".to_string(),
                        actions: vec![Action::Read, Action::Create, Action::Update, Action::Delete],
                        admin_only: false,
                        resource_scoped: true,
                        parent_kind: String::new(),
                        retired: false,
                        display_name: "Pipeline".to_string(),
                    }],
                    retired_kinds: Vec::new(),
                    retired_actions: BTreeMap::new(),
                    display_name: "Filament".to_string(),
                    logo_url: "https://example.com/logo.svg".to_string(),
                },
                &actor,
            )
            .await
            .unwrap();
        assert!(outcome.changed);
        assert_eq!(outcome.newest_version, "v1.0.0");

        // Provision tenant
        let alice = EngineSubject::user("alice");
        let (created, rev) = store
            .ensure_tenant("acme", Some(&alice), &actor)
            .await
            .unwrap();
        assert!(created);
        assert_eq!(rev, 1);

        // Custom role CRUD with ETag
        let (role, _) = store
            .create_role(
                "acme",
                &RoleSpec {
                    name: "Pipeline Editor".to_string(),
                    description: "Edits pipelines".to_string(),
                    permissions: vec![Permission {
                        kind_pattern: "filament.pipeline".to_string(),
                        action: Action::Update,
                    }],
                },
                &actor,
            )
            .await
            .unwrap();
        let etag = role.etag();
        assert_eq!(etag.len(), 16);

        // Stale ETag rejected
        assert!(matches!(
            store
                .update_role(
                    "acme",
                    "Pipeline Editor",
                    &RoleSpec {
                        name: "Pipeline Editor".to_string(),
                        description: "Updated".to_string(),
                        permissions: vec![Permission {
                            kind_pattern: "filament.pipeline".to_string(),
                            action: Action::Update,
                        }],
                    },
                    "0000000000000000",
                    &actor,
                )
                .await,
            Err(DatastoreError::Stale(_))
        ));

        let (updated_role, _) = store
            .update_role(
                "acme",
                "Pipeline Editor",
                &RoleSpec {
                    name: "Pipeline Editor".to_string(),
                    description: "Updated".to_string(),
                    permissions: vec![Permission {
                        kind_pattern: "filament.pipeline".to_string(),
                        action: Action::Update,
                    }],
                },
                &etag,
                &actor,
            )
            .await
            .unwrap();
        assert_eq!(updated_role.description, "Updated");

        // Subject & group & binding
        let bob = EngineSubject::user("bob");
        store
            .add_subject(
                "acme",
                &SubjectSpec {
                    subject: bob.clone(),
                    display_name: "Bob".to_string(),
                    email: "bob@example.com".to_string(),
                },
                &actor,
            )
            .await
            .unwrap();
        let (grp, _) = store.create_group("acme", "devs", &actor).await.unwrap();
        store
            .add_members("acme", &grp.group.id, std::slice::from_ref(&bob), &actor)
            .await
            .unwrap();

        let (binding, _) = store
            .create_binding(
                "acme",
                &BindingSpec {
                    role: "Pipeline Editor".to_string(),
                    member_type: MemberType::Group,
                    member_id: grp.group.id.clone(),
                    kind: "filament.pipeline".to_string(),
                    resource_id: "p-1".to_string(),
                },
                &actor,
            )
            .await
            .unwrap();
        assert_eq!(binding.role, "Pipeline Editor");

        // LastAdmin protection when deactivating alice
        assert!(matches!(
            store
                .set_subject_active("acme", &alice, false, &actor)
                .await,
            Err(DatastoreError::LastAdmin(_))
        ));

        // Directory sync
        let dir_changes = vec![
            DirectoryChange {
                source_version: 1,
                change: Some(DirectoryChangeVariant::UpsertSubject(ProtoSubjectRecord {
                    subject: Some(ProtoSubject {
                        r#type: ProtoSubjectType::User,
                        id: "carol".to_string(),
                    }),
                    source: ProtoSubjectSource::Directory,
                    active: true,
                    display_name: "Carol".to_string(),
                    email: "carol@example.com".to_string(),
                })),
            },
            DirectoryChange {
                source_version: 1,
                change: Some(DirectoryChangeVariant::UpsertGroup(DirectoryGroup {
                    external_id: "ext-g1".to_string(),
                    name: "ext-devs".to_string(),
                })),
            },
            DirectoryChange {
                source_version: 2,
                change: Some(DirectoryChangeVariant::AddMember(GroupMemberChange {
                    group_external_id: "ext-g1".to_string(),
                    subject: Some(ProtoSubject {
                        r#type: ProtoSubjectType::User,
                        id: "carol".to_string(),
                    }),
                })),
            },
        ];
        let (applied, skipped, stale, _) = store
            .apply_directory_changes("acme", &dir_changes, &actor)
            .await
            .unwrap();
        assert_eq!((applied, skipped, stale), (3, 0, 0));

        // Audit log check
        let (audits, total) = store
            .list_audit(
                "acme",
                &AuditFilter::default(),
                Page {
                    offset: 0,
                    limit: 50,
                },
            )
            .await
            .unwrap();
        assert!(total >= 5);
        assert!(!audits.is_empty());
    }
}
