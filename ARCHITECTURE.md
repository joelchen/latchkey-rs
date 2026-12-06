# Latchkey-RS (`latchkey-rs`) System Architecture

> **Source Repository**: `galaxy-io/latchkey` (Go)
> **Rust Edition / MSRV**: Rust `2024` edition (`rustc 1.85+`)
> **Architectural Objectives**: RBAC/ABAC evaluation over a shared in-memory policy snapshot, ConnectRPC HTTP/JSON for nine `latchkey.v1` services, SQLite and PostgreSQL persistence with revision notifications, and an embedded in-process mode that shares the same engine.

---

## 1. Go-to-Rust Package & Module Mapping

Every package and subsystem in `galaxy-io/latchkey` that this workspace implements maps to a crate and module that exists in the `latchkey-rs` Cargo workspace:

| Go Package / File (`galaxy-io/latchkey`) | Responsibility in Go | Rust Crate & Module (`latchkey-rs`) |
|---|---|---|
| `protos/latchkey/v1/*.proto` | `latchkey.v1` messages, enums, and custom options `50001`–`50005` (reserved range through `50099`) | `latchkey-proto` (`lib`, `descriptors`, `connect`) — hand-written `serde` types |
| `engine/` (`model.go`, `check.go`, `explain.go`) | `Snapshot::check` / `check_all` / `explain` / `is_admin` / `admits`, built-in Admin/Creator/Viewer roles, `admin_only` and `latchkey.*` restricted kinds | `latchkey-engine` (`model`, `check`, `explain`) |
| `snapshot/` (`holder.go`) | Current snapshot, per-tenant and kinds reloads, revision catch-up, read-your-writes | `latchkey-engine::snapshot` (`Holder`, `SnapshotReader`) |
| Root SDK (`compile.go`, `path.go`, `display.go`, `semver.go`, `cache.go`, `mode.go`, `sdk.go`) | Proto-option `Compiler`, `FieldPath`, display and logo validation, `DecisionCache`, `Mode`, `Registration`, `Interceptor`, `Remote` | `latchkey-engine` (`compile`, `path`, `display`, `semver`, `cache`, `mode`, `sdk`) |
| `datastore/` (`store.go`, `policy.go`, `write.go`, `audit.go`, `export.go`) | `Store`, `policy::Builder`, shared transactional writes, ETag updates, `LastAdmin`, SQLite-to-Postgres `export::copy` | `latchkey-datastore` (`lib`, `types`, `policy`, `write`, `audit`, `export`) |
| `datastore/sqlite/` + `datastore/postgres/` | SQLite pool and Goose-formatted migrations; PostgreSQL pool, `pg_notify('latchkey', …)`, `PgListener`, monthly `audit_log_YYYY_MM` partitions | `latchkey-datastore` (`sqlite`, `postgres`, `migrations/{sqlite,postgres}`) |
| `server/` (`server.go`, `jit.go`, `pagination.go`, `config.go`, `health.go`) | Axum ConnectRPC router, `Authority` / `AccessLevel`, in-process `Local` caller, `JitSaver`, `/livez` `/startupz` `/readyz` `/version` | `latchkey-server` (`server`, `jit`, `pagination`, `config`, `health`) |
| `identity/` + `embedded/` + `ui/` | `Authenticator`, `ModulesAuthenticatorAdapter`, `StaticAuthenticator`, `oidc::OidcAuthenticator`, `embedded::Latchkey`, SPA handler and CSP | `latchkey-server` (`identity`, `embedded`, `ui`) |
| `cmd/server/main.go` | Standalone server (`--migrate` / `-m`, `--version` / `-v`) | `latchkey-server` (`src/bin/latchkey-server.rs`) |
| `cmd/latchkey/` | Operator CLI (`members`, `groups`, `bindings`, `roles`, `explain`, `check`, `audit`, `register`, `tenants`, `export`, `context`, `auth`), `0600` writes, `boxed` / `plain` tables | `latchkey-cli` (`main`, `lib`, `auth`, `client`, `contexts`, `lockfile`, `style`) |
| `latchkeytest/` | In-memory SQLite harness (`Engine`, `grant`, `revoke`, `purged`, `assert_mux_covered`) | `latchkeytest` |

`latchkey-engine` and `latchkey-server` depend on the external `modules-identity` crate for `Caller`, `Authenticator`, and `Role` (`Admin`, `Creator`, `Viewer`). `modules_role_to_builtin_id` maps those roles onto `ADMIN_ROLE_ID`, `CREATOR_ROLE_ID`, and `VIEWER_ROLE_ID`.

---

## 2. Rust Architecture & Dependency Graph

### 2.1 Crate Dependency Graph

Edges are direct `[dependencies]` from each crate's `Cargo.toml`. `A --> B` means A depends on B.

```mermaid
flowchart TD
    CLI["latchkey-cli\n(latchkey binary)"]
    SRV["latchkey-server\n(ConnectRPC, embedded Latchkey, OIDC, UI, latchkey-server)"]
    TEST["latchkeytest\n(In-memory SQLite harness)"]
    DS["latchkey-datastore\n(SqliteStore, PostgresStore, audit, export)"]
    ENG["latchkey-engine\n(RBAC/ABAC, Holder, Compiler, DecisionCache, SDK)"]
    PROTO["latchkey-proto\n(serde latchkey.v1 types, options, Connect paths)"]
    MID["modules-identity\n(Caller, Authenticator, Role)"]

    CLI --> DS
    CLI --> ENG
    CLI --> PROTO

    TEST --> SRV
    TEST --> DS
    TEST --> ENG
    TEST --> PROTO
    TEST --> MID

    SRV --> DS
    SRV --> ENG
    SRV --> PROTO
    SRV --> MID

    DS --> ENG
    DS --> PROTO

    ENG --> PROTO
    ENG --> MID
```

`latchkey-cli` calls a running server over HTTP. Local SQLite and PostgreSQL access in the CLI (`export`, audit prune) goes through `latchkey-datastore`.

### 2.2 Workspace Directory Tree

```text
latchkey-rs/
├── Cargo.toml                                  # Workspace root: edition 2024, unsafe_code = "forbid"
├── README.md
├── ARCHITECTURE.md
├── LICENSE
├── .github/assets/                             # README wordmark SVGs
├── protos/latchkey/v1/                         # Source protobuf schemas
│   ├── options.proto                           # File/service/method options 50005, 50001–50004
│   ├── common.proto
│   ├── authorization.proto
│   ├── domain.proto
│   ├── tenants.proto
│   ├── roles.proto
│   ├── bindings.proto
│   ├── groups.proto
│   ├── subjects.proto
│   ├── directory.proto
│   ├── audit.proto
│   ├── pagination.proto
│   └── service.proto
└── crates/
    ├── latchkey-proto/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs                          # Action, Subject, Scope, Member, Domain, Role, Binding, Group, audit, directory messages
    │       ├── descriptors.rs                  # FIRST_OPTION 50001, LAST_OPTION 50099, DynamicMessage
    │       └── connect.rs                      # ConnectCode, ConnectError, ALL_PROCEDURES, normalize_procedure
    ├── latchkey-engine/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs
    │       ├── model.rs                        # Snapshot, Tenant, Kind, Role, Binding, Group, Subject, Action
    │       ├── check.rs                        # Decision, DenyReason, Request, EngineError, Snapshot::check / check_all
    │       ├── explain.rs                      # Explanation, EffectiveBinding, Snapshot::explain / is_admin / admits
    │       ├── snapshot.rs                     # Holder, SnapshotReader, Revisions, ReloadObserver
    │       ├── compile.rs                      # Compiler, CompiledMethod, RegistrationOptions
    │       ├── path.rs                         # FieldPath, PathStep
    │       ├── display.rs                      # valid_display_name, valid_logo_url
    │       ├── semver.rs                       # Semver, is_semver, compare_versions
    │       ├── cache.rs                        # DecisionCache, MAX_CACHED_DECISIONS = 10_000
    │       ├── mode.rs                         # Mode (Off, Shadow, Remote, Embedded), config_from_env
    │       └── sdk.rs                          # Authorizer, DomainRegistrar, Purger, Registration, Interceptor, Remote
    ├── latchkey-datastore/
    │   ├── Cargo.toml
    │   ├── migrations/
    │   │   ├── postgres/                       # install.sql, 00001_initial_migration.sql
    │   │   └── sqlite/                         # 00001_initial_migration.sql, worked_example.sql
    │   └── src/
    │       ├── lib.rs                          # Store
    │       ├── types.rs                        # DatastoreError, Notification, Actor, specs and filters
    │       ├── policy.rs                       # policy::Builder
    │       ├── write.rs                        # Queries, transactional ops, LastAdmin checks
    │       ├── audit.rs                        # Audit payload builders
    │       ├── sqlite.rs                       # SqliteStore
    │       ├── postgres.rs                     # PostgresStore, PgListener, audit partitions
    │       └── export.rs                       # export::copy
    ├── latchkey-server/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── lib.rs
    │       ├── bin/latchkey-server.rs          # --migrate, --version
    │       ├── server.rs                       # Server, Authority, AccessLevel, Local, Connect router
    │       ├── embedded.rs                     # Latchkey, NotSelfAuthenticator
    │       ├── identity.rs                     # Authenticator, ModulesAuthenticatorAdapter, StaticAuthenticator, OidcAuthenticator
    │       ├── jit.rs                          # JitSaver
    │       ├── pagination.rs                   # page_of, base64 URL-safe cursors
    │       ├── health.rs                       # /livez, /startupz, /readyz, /version
    │       ├── ui.rs                           # Embedded console HTML, /ui-config.json, CSP
    │       └── config.rs                       # ServerConfig
    ├── latchkey-cli/
    │   ├── Cargo.toml
    │   └── src/
    │       ├── main.rs
    │       ├── lib.rs                          # clap Commands and dispatch
    │       ├── auth.rs                         # credentials.yaml, PKCE, client credentials, bearer resolution
    │       ├── client.rs                       # ConnectRPC HTTP/JSON client
    │       ├── contexts.rs                     # config.yaml context store
    │       ├── lockfile.rs                     # atomic_write_0600
    │       └── style.rs                        # boxed / plain tables
    └── latchkeytest/
        ├── Cargo.toml
        └── src/lib.rs                          # Engine over :memory: SQLite
```

---

## 3. Go-to-Rust Idiom, Memory & Concurrency Mapping

| Go Construct (`galaxy-io/latchkey`) | Rust Idiom (`latchkey-rs`) | Architectural Justification |
|---|---|---|
| Snapshot pointer swapped for readers | `Holder.cur: parking_lot::RwLock<Option<Arc<Snapshot>>>` | `current()` clones the `Arc` under a read lock. `check` and `explain` run on that `Arc` after the lock is released. Reloads take a `tokio::sync::Semaphore` of one permit so tenant and kinds swaps do not interleave. |
| Read-your-writes (`AtLeast`) | `Holder::at_least(tenant, rev, instance_rev, timeout)` | Retries `catch_up` with backoff from `100ms` to `1s` until the held tenant revision and instance revision meet the caller's minimums or the timeout elapses. |
| `LISTEN latchkey` / `pg_notify` | `sqlx::postgres::PgListener` plus `tokio::sync::broadcast` | `PostgresStore::subscribe` listens on channel `latchkey`. Reconnect backoff runs from `250ms` to `5s`. After the first successful connection, a reconnect sends `Notification { resync: true }`. Payload text is `tenant:revision` or `instance:revision`. SQLite has no listener; `SqliteStore::subscribe` is the same in-process broadcast, fed when a write commits. |
| Decision cache | `DecisionCache` with `parking_lot::Mutex<CacheState>` | `MAX_CACHED_DECISIONS` is `10_000`. `get` drops an entry that is expired or older than the newest tenant revision or instance revision recorded by `seen`. `put` clears the map when it is already at the cap. |
| Protobuf custom options and field paths | `descriptors::{FileDescriptor, DynamicMessage, MethodOptions}` and `FieldPath` | Option numbers are `EXT_KIND = 50001`, `EXT_REQUIRES = 50002`, `EXT_PUBLIC = 50003`, `EXT_AUTHENTICATED = 50004`, `EXT_DOMAIN = 50005`. Unknown numbers inside `50001..=50099` fail compilation. `FieldPath::values` walks `DynamicMessage` for resource ids. |
| Embedded SQL and the console page | `include_str!` on `migrations/**/*.sql`; `ui.rs` holds the console HTML in a string constant | `extract_goose_up` keeps the `-- +goose Up` section and drops `-- +goose Down` and statement markers. |
| Sentinel errors (`ErrLastAdmin`, conflict, not found, stale) | `DatastoreError` and `EngineError` (`thiserror::Error`) | `DatastoreError::to_connect_error` maps `LastAdmin` / `InUse` / `ReadOnly` to `FailedPrecondition`, `Stale` to `Aborted`, `Conflict` to `AlreadyExists`, `NotFound` to `NotFound`, and `NotOwner` to `PermissionDenied`. |

`Mode::Embedded` does not install a `DecisionCache`. `Mode::Remote` and `Mode::Shadow` do. `Mode::Off` skips enforcement. `Mode::enforces` is true only for `Remote` and `Embedded`.

---

## 4. Core Rust Trait & Type Signatures

```rust
#[async_trait]
pub trait SnapshotReader: Send + Sync {
    async fn load_snapshot(&self) -> Result<Snapshot, SnapshotError>;
    async fn load_tenant(&self, tenant_id: &str) -> Result<Tenant, SnapshotError>;
    async fn load_kinds(&self) -> Result<(HashMap<String, Kind>, u64), SnapshotError>;
    async fn revisions(&self, tenant_ids: &[String]) -> Result<Revisions, SnapshotError>;
}

#[async_trait]
pub trait Authorizer: Send + Sync {
    async fn check_batch(
        &self,
        req: ConnectRequest<CheckBatchRequest>,
    ) -> Result<ConnectResponse<CheckBatchResponse>, ConnectError>;
}

#[async_trait]
pub trait DomainRegistrar: Send + Sync {
    async fn register_domain(
        &self,
        req: ConnectRequest<RegisterDomainRequest>,
    ) -> Result<ConnectResponse<RegisterDomainResponse>, ConnectError>;
}

#[async_trait]
pub trait Purger: Send + Sync {
    async fn purge_resource(
        &self,
        req: ConnectRequest<PurgeResourceRequest>,
    ) -> Result<ConnectResponse<PurgeResourceResponse>, ConnectError>;
}

#[async_trait]
pub trait ParentResolver: Send + Sync {
    async fn resolve_parent(&self, tenant: &str, child_id: &str) -> Result<String, String>;
}

#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Caller, AuthError>;
}

#[async_trait]
pub trait Store: SnapshotReader + Send + Sync {
    fn subscribe(&self) -> broadcast::Receiver<Notification>;
    async fn store_read_all(&self) -> Result<Snapshot, DatastoreError>;
    async fn store_read_tenant(&self, tenant_id: &str) -> Result<Tenant, DatastoreError>;
    async fn store_read_kinds(&self) -> Result<(HashMap<String, EngineKind>, u64), DatastoreError>;
    async fn store_list_revisions(&self) -> Result<(HashMap<String, u64>, u64), DatastoreError>;
    async fn list_domains(&self) -> Result<(Vec<Domain>, u64), DatastoreError>;
    async fn domain_owners(&self) -> Result<(HashMap<String, EngineSubject>, u64), DatastoreError>;
    async fn ensure_tenant(&self, tenant_id: &str, first_admin: Option<&EngineSubject>, actor: &Actor) -> Result<(bool, u64), DatastoreError>;
    async fn ensure_admin(&self, tenant_id: &str, admin: &EngineSubject, actor: &Actor) -> Result<(bool, u64), DatastoreError>;
    async fn save_jit_subject(&self, tenant_id: &str, s: &EngineSubject) -> Result<bool, DatastoreError>;
    async fn is_admin(&self, tenant_id: &str, s: &EngineSubject) -> Result<(bool, u64), DatastoreError>;
    async fn has_admin(&self, tenant_id: &str) -> Result<(bool, u64), DatastoreError>;
    async fn create_role(&self, tenant_id: &str, spec: &RoleSpec, actor: &Actor) -> Result<(Role, u64), DatastoreError>;
    async fn update_role(&self, tenant_id: &str, name: &str, spec: &RoleSpec, etag: &str, actor: &Actor) -> Result<(Role, u64), DatastoreError>;
    async fn delete_role(&self, tenant_id: &str, name: &str, actor: &Actor) -> Result<u64, DatastoreError>;
    async fn get_role(&self, tenant_id: &str, name: &str) -> Result<(Role, u64), DatastoreError>;
    async fn list_roles(&self, tenant_id: &str, p: Page) -> Result<(Vec<Role>, usize, u64), DatastoreError>;
    async fn create_binding(&self, tenant_id: &str, spec: &BindingSpec, actor: &Actor) -> Result<(Binding, u64), DatastoreError>;
    async fn delete_binding(&self, tenant_id: &str, binding_id: &str, actor: &Actor) -> Result<u64, DatastoreError>;
    async fn purge_resource(&self, tenant_id: &str, owner: &EngineSubject, kind: &str, resource_id: &str, actor: &Actor) -> Result<(usize, u64), DatastoreError>;
    async fn list_bindings(&self, tenant_id: &str, f: &BindingFilter, p: Page) -> Result<(Vec<Binding>, usize, u64), DatastoreError>;
    async fn create_group(&self, tenant_id: &str, name: &str, actor: &Actor) -> Result<(Group, u64), DatastoreError>;
    async fn rename_group(&self, tenant_id: &str, group_id: &str, name: &str, actor: &Actor) -> Result<(Group, u64), DatastoreError>;
    async fn delete_group(&self, tenant_id: &str, group_id: &str, actor: &Actor) -> Result<u64, DatastoreError>;
    async fn list_groups(&self, tenant_id: &str, search: &str, p: Page) -> Result<(Vec<Group>, usize, u64), DatastoreError>;
    async fn add_members(&self, tenant_id: &str, group_id: &str, subjects: &[EngineSubject], actor: &Actor) -> Result<u64, DatastoreError>;
    async fn remove_members(&self, tenant_id: &str, group_id: &str, subjects: &[EngineSubject], actor: &Actor) -> Result<u64, DatastoreError>;
    async fn list_members(&self, tenant_id: &str, group_id: &str, p: Page) -> Result<(Vec<EngineSubject>, usize, u64), DatastoreError>;
    async fn add_subject(&self, tenant_id: &str, spec: &SubjectSpec, actor: &Actor) -> Result<(Subject, u64), DatastoreError>;
    async fn set_subject_active(&self, tenant_id: &str, s: &EngineSubject, active: bool, actor: &Actor) -> Result<(Subject, u64), DatastoreError>;
    async fn update_subject(&self, tenant_id: &str, s: &EngineSubject, display_name: Option<&str>, email: Option<&str>, actor: &Actor) -> Result<(Subject, u64), DatastoreError>;
    async fn get_subject(&self, tenant_id: &str, s: &EngineSubject) -> Result<(Subject, u64), DatastoreError>;
    async fn list_subjects(&self, tenant_id: &str, search: &str, p: Page) -> Result<(Vec<Subject>, usize, u64), DatastoreError>;
    async fn list_audit(&self, tenant_id: &str, f: &AuditFilter, p: Page) -> Result<(Vec<AuditEntry>, usize), DatastoreError>;
    async fn list_instance_audit(&self, f: &AuditFilter, p: Page) -> Result<(Vec<AuditEntry>, usize), DatastoreError>;
    async fn set_domain_owners(&self, owners: &BTreeMap<String, EngineSubject>, actor: &Actor) -> Result<u64, DatastoreError>;
    async fn set_domain_owners_and_db_roles(&self, owners: &BTreeMap<String, EngineSubject>, db_roles: &BTreeMap<String, String>, actor: &Actor) -> Result<u64, DatastoreError>;
    async fn set_domain_db_role(&self, domain: &str, role: &str, actor: &Actor) -> Result<u64, DatastoreError>;
    async fn register_domain(&self, d: &DomainSpec, actor: &Actor) -> Result<RegisterDomainOutcome, DatastoreError>;
    async fn set_kind_retired(&self, kind: &str, retired: bool, actor: &Actor) -> Result<u64, DatastoreError>;
    async fn apply_directory_changes(&self, tenant_id: &str, changes: &[DirectoryChange], actor: &Actor) -> Result<(u32, u32, u32, u64), DatastoreError>;
    async fn replace_directory_group_members(&self, tenant_id: &str, group_external_id: &str, subjects: &[EngineSubject], source_version: i64, actor: &Actor) -> Result<(u32, u32, bool, u64), DatastoreError>;
}
```

Evaluation types on `Snapshot`:

```rust
impl Snapshot {
    pub fn check(&self, req: &Request) -> Result<Decision, EngineError>;
    pub fn check_all(&self, reqs: &[Request]) -> Result<(Vec<Decision>, bool), EngineError>;
    pub fn explain(&self, tenant_id: &str, subject: &Subject) -> Result<Explanation, EngineError>;
    pub fn is_admin(&self, tenant_id: &str, subject: &Subject) -> bool;
    pub fn admits(&self, tenant_id: &str, subject: &Subject) -> bool;
}
```

`Kind::restricted` is true when `admin_only` is set or the kind's domain is `latchkey`. Built-in Creator grants every non-restricted action. Built-in Viewer grants `read` on non-restricted kinds. Built-in Admin grants every action. A custom role never grants a restricted kind. `is_admin` requires a known, active subject and a tenant-scoped Admin binding (direct or through a group). `admits` is true for a known active subject, or for an unseen user, whom `check` treats as just-in-time.

`Remote`, `embedded::Latchkey`, and `latchkeytest::Engine` implement the SDK traits. `Latchkey` also implements `DomainRegistrar`. `NotSelfAuthenticator` rejects a caller whose subject is `service:<domain>`, so the host identity cannot authenticate over the embedded HTTP router. `caller_from_modules_identity` reads `modules_identity::Caller` from request extensions or the task-local scope and returns `(tenant, Subject)`.

`Queries` is the backend port both stores implement inside a transaction: revision lock and bump, `insert_audits`, `notify`, and the domain, kind, role, binding, group, subject, directory, and list queries that `op_*` functions in `write.rs` call. Deactivating or removing the last admin returns `DatastoreError::LastAdmin`.

---

## 5. Wire Compatibility, Protocols & Persistence

1. **ConnectRPC over Axum (`latchkey-server`).** `ALL_PROCEDURES` lists 33 canonical paths across `DomainService` (5), `TenantService` (1), `AuthorizationService` (3), `RoleService` (5), `BindingService` (4), `GroupService` (7), `SubjectService` (5), `AuditService` (1), and `DirectoryService` (2). `Server::router` mounts each path and the alias `/latchkey.v1.LatchkeyService/<Method>`. `normalize_procedure` rewrites the alias to the canonical path before dispatch. Accepted `Content-Type` values are `application/json`, `application/connect+json`, and `application/proto`; any other type returns HTTP 415. Request and response bodies are JSON (`serde_json`), including when the media type is `application/proto`. Bodies larger than `MAX_MESSAGE_BYTES` (`4 * 1024 * 1024`) return `ResourceExhausted`. `CheckBatch` is capped at `MAX_BATCH_CHECKS` (`1000`). `rule_for_procedure` assigns `Services`, `Caller`, `DomainOwner`, `Provisioner`, `TenantMember`, `TenantAdmin`, or `DirectorySync`.
2. **PostgreSQL (`PostgresStore`).** `connect` uses a pool with `max_connections(16)`. `migrate` requires roles `latchkey_owner` and `latchkey_service`, schema `latchkey` owned by `latchkey_owner`, and `SET ROLE latchkey_owner`. It applies `migrations/postgres/00001_initial_migration.sql` through `extract_goose_up` and records Goose version `1` in `latchkey.goose_db_version`. `ensure_audit_partitions` creates the current and next month's `audit_log_YYYY_MM` partitions of `latchkey.audit_log`. `prune_audit` drops partitions whose month starts on or before the cutoff. Writes call `SELECT pg_notify('latchkey', $payload)`. `install.sql` is a separate superuser script: it creates `latchkey_owner`, `latchkey_app`, and `latchkey_purger` and schema `latchkey`. The migration SQL grants and revokes against `latchkey_app` and grants `purge_resource` to `latchkey_purger`.
3. **SQLite (`SqliteStore`).** `open` sets `foreign_keys(true)`, `busy_timeout` of `5000ms`, and `max_connections(1)`. File paths also set `journal_mode` WAL and `synchronous` NORMAL. `:memory:` opens use `sqlite::memory:` with the same foreign-key and busy-timeout settings. `migrate` applies `migrations/sqlite/00001_initial_migration.sql` the same Goose-up way and tracks `goose_db_version`. `LATEST_MIGRATION_VERSION` is `1` for both backends.
4. **Export.** `export::copy(sqlite_path, postgres_dsn)` reads a migrated SQLite file read-only and inserts policy into PostgreSQL in one transaction, then notifies `latchkey`. The destination must already be migrated and empty of domains, tenants, custom roles, and audit rows.
5. **CLI stores.** Contexts live in `config.yaml` (`LATCHKEY_CONFIG`, or `$XDG_CONFIG_HOME/latchkey/config.yaml`). Credentials live in `credentials.yaml` (`LATCHKEY_CREDENTIALS`, or the same directory). Both are written by `atomic_write_0600`. `CliClient` POSTs JSON to `{base_url}{procedure}` with a bearer token. Token resolution order is `LATCHKEY_TOKEN`, the stored credential, then client credentials (`LATCHKEY_CLIENT_ID` and `LATCHKEY_CLIENT_SECRET`). `latchkey auth login` uses OIDC discovery and PKCE.

`JitSaver` queues first-seen users (`JIT_QUEUE_SIZE` 1024) and calls `save_jit_subject`, then `Holder::reload_tenant`. Pagination cursors are base64 URL-safe JSON `{"o": offset}` with a default page size of 50 and a maximum of 200. The health router serves `/livez`, `/startupz`, `/readyz`, and `/version`. The UI router serves the console page, `/ui-config.json`, and a `Content-Security-Policy` built from the OIDC issuer origin.

---

## 6. Testing & Verification Strategy

The workspace contains 17 `#[test]` / `#[tokio::test]` functions.

| Crate | Tests | What they cover |
|---|---|---|
| `latchkey-proto` | 3 | `Action` serde names, `normalize_procedure` for split paths and `/latchkey.v1.LatchkeyService/Check`, JSON round-trips of `Scope`, `Member`, and `DirectoryChange` |
| `latchkey-engine` | 4 | `check` / `explain` including `admin_only`, retired kinds, and group membership; `Compiler` and `FieldPath`; `DecisionCache` revision invalidation; semver, display-name rules, `Mode` / `config_from_env`, and `caller_from_modules_identity` |
| `latchkey-datastore` | 2 | SQLite migrate plus `worked_example.sql` snapshot checks; role, binding (ETag), group, subject, `LastAdmin`, and audit CRUD on `:memory:` SQLite |
| `latchkey-server` | 3 | Embedded `Latchkey` Connect routes including the `LatchkeyService` alias and `NotSelfAuthenticator`; OIDC, `ModulesAuthenticatorAdapter`, and health routes; UI CSP |
| `latchkey-cli` | 4 | Clap subcommands and aliases, `boxed` and `plain` tables, PKCE and retention parsing, YAML context and credential stores |
| `latchkeytest` | 1 | `Engine` grant, revoke, and purge, then `assert_mux_covered` expecting HTTP 415 for a mounted procedure with an unsupported media type |

Lint configuration that ships with the workspace:

- `[workspace.lints.rust] unsafe_code = "forbid"`. Every member sets `[lints] workspace = true`.
- These roots carry `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`: `latchkey-proto`, `latchkey-engine`, `latchkey-datastore`, `latchkey-server` (library and `latchkey-server` binary), `latchkey-cli` (library and `latchkey` binary), and `latchkeytest`.

No GitHub Actions workflow is present in this repository.
