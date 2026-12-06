#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! `latchkey` CLI library: subcommands, ConnectRPC client, context/credential stores, and table rendering.

pub mod auth;
pub mod client;
pub mod contexts;
pub mod lockfile;
pub mod style;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

use latchkey_datastore::{PostgresStore, SqliteStore};
use latchkey_engine::{Action, SubjectType, parse_subject};
use latchkey_proto::{
    AUDIT_SERVICE_LIST_AUDIT_ENTRIES_PROCEDURE, AUTHORIZATION_SERVICE_CHECK_PROCEDURE,
    AUTHORIZATION_SERVICE_EXPLAIN_ACCESS_PROCEDURE, ActionList, AddMembersRequest,
    AddMembersResponse, AddSubjectRequest, AddSubjectResponse,
    BINDING_SERVICE_CREATE_BINDING_PROCEDURE, BINDING_SERVICE_DELETE_BINDING_PROCEDURE,
    BINDING_SERVICE_LIST_BINDINGS_PROCEDURE, CheckRequest, CheckResponse, CreateBindingRequest,
    CreateBindingResponse, CreateGroupRequest, CreateGroupResponse, CreateRoleRequest,
    CreateRoleResponse, DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE, DeleteBindingRequest,
    DeleteBindingResponse, DeleteGroupRequest, DeleteGroupResponse, DeleteRoleRequest,
    DeleteRoleResponse, EnsureTenantRequest, EnsureTenantResponse, ExplainAccessRequest,
    ExplainAccessResponse, GROUP_SERVICE_ADD_MEMBERS_PROCEDURE,
    GROUP_SERVICE_CREATE_GROUP_PROCEDURE, GROUP_SERVICE_DELETE_GROUP_PROCEDURE,
    GROUP_SERVICE_LIST_GROUPS_PROCEDURE, GROUP_SERVICE_LIST_MEMBERS_PROCEDURE,
    GROUP_SERVICE_REMOVE_MEMBERS_PROCEDURE, GROUP_SERVICE_UPDATE_GROUP_PROCEDURE, GetRoleRequest,
    GetRoleResponse, GetSubjectRequest, GetSubjectResponse, Kind as ProtoKind,
    ListAuditEntriesRequest, ListAuditEntriesResponse, ListBindingsRequest, ListBindingsResponse,
    ListGroupsRequest, ListGroupsResponse, ListMembersRequest, ListMembersResponse,
    ListRolesRequest, ListRolesResponse, ListSubjectsRequest, ListSubjectsResponse, Member,
    MemberVariant, Permission, ROLE_SERVICE_CREATE_ROLE_PROCEDURE,
    ROLE_SERVICE_DELETE_ROLE_PROCEDURE, ROLE_SERVICE_GET_ROLE_PROCEDURE,
    ROLE_SERVICE_LIST_ROLES_PROCEDURE, ROLE_SERVICE_UPDATE_ROLE_PROCEDURE, RegisterDomainRequest,
    RegisterDomainResponse, RemoveMembersRequest, RemoveMembersResponse,
    SUBJECT_SERVICE_ADD_SUBJECT_PROCEDURE, SUBJECT_SERVICE_GET_SUBJECT_PROCEDURE,
    SUBJECT_SERVICE_LIST_SUBJECTS_PROCEDURE, SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE,
    SUBJECT_SERVICE_UPDATE_SUBJECT_PROCEDURE, Scope, ScopeVariant, SetSubjectActiveRequest,
    SetSubjectActiveResponse, Subject as ProtoSubject, TENANT_SERVICE_ENSURE_TENANT_PROCEDURE,
    UpdateGroupRequest, UpdateGroupResponse, UpdateRoleRequest, UpdateRoleResponse,
    UpdateSubjectRequest, UpdateSubjectResponse,
};

use crate::auth::{
    CredentialsFile, StoredCredential, credentials_path, decode_jwt_claims, load_credentials_file,
    resolve_bearer_token, save_credentials_file,
};
use crate::client::CliClient;
use crate::contexts::{
    ContextConfig, config_path, load_context_file, resolve_context, save_context_file,
};
use crate::style::{TableLayout, format_active, render_table};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Top-level `latchkey` CLI parser (`cmd/latchkey/main.go`).
#[derive(Debug, Parser)]
#[command(
    name = "latchkey",
    about = "Latchkey RBAC/ABAC access control CLI",
    version = VERSION
)]
pub struct Cli {
    /// Named context to use (overrides LATCHKEY_CONTEXT and current_context)
    #[arg(long = "context", global = true)]
    pub context: Option<String>,

    /// Table output layout: `boxed` or `plain`
    #[arg(long = "layout", global = true, default_value = "boxed")]
    pub layout: String,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage tenant subjects (users and service principals)
    #[command(visible_alias = "service-account")]
    Members {
        #[command(subcommand)]
        sub: MembersCmd,
    },
    /// Manage tenant groups and group memberships
    Groups {
        #[command(subcommand)]
        sub: GroupsCmd,
    },
    /// Manage role bindings (grants)
    #[command(visible_alias = "grant")]
    Bindings {
        #[command(subcommand)]
        sub: BindingsCmd,
    },
    /// Manage roles and permissions
    #[command(visible_aliases = ["role", "policy"])]
    Roles {
        #[command(subcommand)]
        sub: RolesCmd,
    },
    /// Explain effective bindings and permissions for a subject
    Explain {
        /// Subject (`user:<id>` or `service:<id>`); defaults to caller
        subject: Option<String>,
        /// Optional resource scope (`<kind>:<id>`)
        #[arg(long = "on")]
        on: Option<String>,
    },
    /// Evaluate a single authorization check
    Check {
        /// Subject (`user:<id>` or `service:<id>`)
        subject: String,
        /// Action (`read`, `create`, `update`, `delete`, `invoke`, `use`)
        action: String,
        /// Resource kind (`<domain>.<type>`) or `<domain>.<type>:<id>`
        target: String,
        /// Tenant ID (optional when caller token is tenant-scoped)
        #[arg(long = "tenant")]
        tenant: Option<String>,
    },
    /// List or prune the audit log
    Audit {
        #[command(subcommand)]
        sub: Option<AuditSubCmd>,
        /// Query the instance audit log instead of the tenant audit log
        #[arg(long = "instance")]
        instance: bool,
        /// Filter entries created at or after RFC3339 timestamp
        #[arg(long = "since")]
        since: Option<String>,
        /// Filter by actor or impersonator
        #[arg(long = "actor")]
        actor: Option<String>,
        /// Filter by entity ID, name, member, or resource
        #[arg(long = "entity")]
        entity: Option<String>,
    },
    /// Register a domain schema from a JSON registration file
    #[command(visible_alias = "schema")]
    Register {
        /// Path to the JSON domain registration file
        file: String,
    },
    /// Provision tenants
    Tenants {
        #[command(subcommand)]
        sub: TenantsCmd,
    },
    /// Copy policy from an embedded SQLite database to PostgreSQL
    Export {
        /// Source SQLite file path
        #[arg(long = "from")]
        from: String,
        /// Destination PostgreSQL DSN (defaults to LATCHKEY_POSTGRES_DSN)
        #[arg(long = "to")]
        to: Option<String>,
    },
    /// Manage CLI contexts
    #[command(visible_alias = "ctx")]
    Context {
        #[command(subcommand)]
        sub: ContextCmd,
    },
    /// Manage OIDC authentication and stored tokens
    #[command(visible_aliases = ["login", "token"])]
    Auth {
        #[command(subcommand)]
        sub: Option<AuthCmd>,
    },
    /// Print CLI version information
    Version,
}

#[derive(Debug, Subcommand)]
pub enum MembersCmd {
    /// List subjects in the tenant
    List {
        /// Case-insensitive substring filter
        #[arg(long = "search", default_value = "")]
        search: String,
    },
    /// Get a single subject (`user:<id>` or `service:<id>`)
    Get { subject: String },
    /// Add a subject (`user:<id>` or `service:<id>`)
    Add {
        subject: String,
        #[arg(long = "name", default_value = "")]
        name: String,
        #[arg(long = "email", default_value = "")]
        email: String,
    },
    /// Update a subject's display name or email
    Update {
        subject: String,
        #[arg(long = "name")]
        name: Option<String>,
        #[arg(long = "email")]
        email: Option<String>,
    },
    /// Deactivate a subject
    Deactivate { subject: String },
    /// Reactivate a subject
    Reactivate { subject: String },
}

#[derive(Debug, Subcommand)]
pub enum GroupsCmd {
    /// List groups in the tenant
    List {
        #[arg(long = "search", default_value = "")]
        search: String,
    },
    /// Create a manual group
    Create { name: String },
    /// Rename a manual group
    Rename { group_id: String, name: String },
    /// Delete a manual group
    Delete { group_id: String },
    /// List members of a group
    Members { group_id: String },
    /// Add members to a manual group
    AddMember {
        group_id: String,
        #[arg(required = true)]
        subjects: Vec<String>,
    },
    /// Remove members from a manual group
    RemoveMember {
        group_id: String,
        #[arg(required = true)]
        subjects: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum BindingsCmd {
    /// List bindings in the tenant
    List {
        #[arg(long = "role", default_value = "")]
        role: String,
        #[arg(long = "member")]
        member: Option<String>,
        #[arg(long = "on")]
        on: Option<String>,
        #[arg(long = "tenant-scope")]
        tenant_scope: bool,
    },
    /// Grant a role to a member (`user:<id>`, `service:<id>`, or `group:<uuid>`)
    #[command(visible_alias = "create")]
    Grant {
        #[arg(long = "role")]
        role: String,
        #[arg(long = "to")]
        to: String,
        /// Optional resource scope (`<kind>:<id>`)
        #[arg(long = "on")]
        on: Option<String>,
    },
    /// Revoke a binding by ID
    #[command(visible_alias = "delete")]
    Revoke { binding_id: String },
}

#[derive(Debug, Subcommand)]
pub enum RolesCmd {
    /// List roles in the tenant
    List,
    /// Get details of a role
    Get { name: String },
    /// Create a custom role
    Create {
        name: String,
        #[arg(long = "description", default_value = "")]
        description: String,
        /// Permissions in `<kind_pattern>:<action>` format
        #[arg(long = "allow")]
        allow: Vec<String>,
    },
    /// Update a custom role
    Update {
        name: String,
        #[arg(long = "description", default_value = "")]
        description: String,
        /// Permissions in `<kind_pattern>:<action>` format
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Optional ETag (if omitted, fetched automatically via GetRole)
        #[arg(long = "etag")]
        etag: Option<String>,
    },
    /// Delete a custom role
    Delete { name: String },
}

#[derive(Debug, Subcommand)]
pub enum AuditSubCmd {
    /// Prune audit log entries older than retention window (`90d`, `24h`, etc.)
    Prune {
        #[arg(long = "older-than")]
        older_than: String,
        #[arg(long = "postgres-dsn")]
        postgres_dsn: Option<String>,
        #[arg(long = "sqlite")]
        sqlite: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum TenantsCmd {
    /// Ensure a tenant is provisioned
    Ensure {
        tenant_id: String,
        #[arg(long = "first-admin")]
        first_admin: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ContextCmd {
    /// List configured contexts
    List,
    /// Print the active context name
    Current,
    /// Switch the active context
    Use { name: String },
    /// Create or update a context
    Set {
        name: String,
        #[arg(long = "url")]
        url: Option<String>,
        #[arg(long = "issuer")]
        issuer: Option<String>,
        #[arg(long = "client-id")]
        client_id: Option<String>,
        #[arg(long = "audience")]
        audience: Option<String>,
    },
    /// Delete a context
    Delete { name: String },
}

#[derive(Debug, Subcommand)]
pub enum AuthCmd {
    /// Store or acquire a token for the active context
    Login {
        /// Directly store a bearer token for the active context
        #[arg(long = "token")]
        token: Option<String>,
    },
    /// Show the current authentication status
    Status,
    /// Remove stored credentials for the active context
    Logout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationFileJson {
    pub domain: String,
    pub version: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub logo_url: String,
    #[serde(default)]
    pub kinds: Vec<RegistrationKindJson>,
    #[serde(default)]
    pub retired_kinds: Vec<String>,
    #[serde(default)]
    pub retired_actions: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationKindJson {
    pub name: String,
    pub actions: Vec<String>,
    #[serde(default)]
    pub admin_only: bool,
    #[serde(default)]
    pub resource_scoped: bool,
    #[serde(default)]
    pub parent_kind: String,
    #[serde(default)]
    pub display_name: String,
}

/// Executes a parsed `Cli` command and returns the formatted stdout output.
pub async fn execute(cli: Cli) -> Result<String, String> {
    let layout = TableLayout::parse(&cli.layout).ok_or_else(|| {
        format!(
            "unknown --layout {:?} (expected boxed or plain)",
            cli.layout
        )
    })?;
    let cfg_path = config_path();
    let creds_path = credentials_path();

    match cli.command {
        Commands::Version => Ok(format!("latchkey v{VERSION}\n")),
        Commands::Context { sub } => execute_context(&cfg_path, layout, sub),
        Commands::Auth { sub } => {
            execute_auth(
                &cfg_path,
                &creds_path,
                cli.context.as_deref(),
                sub.unwrap_or(AuthCmd::Status),
            )
            .await
        }
        Commands::Export { from, to } => {
            let dsn = to
                .or_else(|| std::env::var("LATCHKEY_POSTGRES_DSN").ok())
                .unwrap_or_default();
            if dsn.trim().is_empty() {
                return Err("--to or LATCHKEY_POSTGRES_DSN is required".to_string());
            }
            latchkey_datastore::export::copy(&from, dsn.trim())
                .await
                .map_err(|e| e.to_string())?;
            Ok(format!("exported policy from {from} to postgres\n"))
        }
        Commands::Audit {
            sub:
                Some(AuditSubCmd::Prune {
                    older_than,
                    postgres_dsn,
                    sqlite,
                }),
            ..
        } => execute_audit_prune(&older_than, postgres_dsn, sqlite).await,
        other => {
            let (ctx_name, ctx_cfg) = resolve_context(&cfg_path, cli.context.as_deref())?;
            let token = resolve_bearer_token(&creds_path, &ctx_name, &ctx_cfg).await?;
            let client = CliClient::new(&ctx_cfg.url, token)?;
            execute_rpc_command(&client, layout, other).await
        }
    }
}

fn execute_context(
    cfg_path: &Path,
    layout: TableLayout,
    sub: ContextCmd,
) -> Result<String, String> {
    match sub {
        ContextCmd::List => {
            let file = load_context_file(cfg_path)?;
            let mut rows = Vec::new();
            for (name, c) in &file.contexts {
                let marker = if name == &file.current_context {
                    "*"
                } else {
                    ""
                };
                rows.push(vec![
                    marker.to_string(),
                    name.clone(),
                    c.url.clone(),
                    c.issuer.clone(),
                    c.client_id.clone(),
                ]);
            }
            Ok(render_table(
                layout,
                &["CURRENT", "NAME", "URL", "ISSUER", "CLIENT ID"],
                &rows,
            ))
        }
        ContextCmd::Current => {
            let (name, _) = resolve_context(cfg_path, None)?;
            Ok(format!("{name}\n"))
        }
        ContextCmd::Use { name } => {
            let mut file = load_context_file(cfg_path)?;
            if !file.contexts.contains_key(&name) {
                return Err(format!("context {name:?} does not exist"));
            }
            file.current_context = name.clone();
            save_context_file(cfg_path, &file)?;
            Ok(format!("switched to context {name:?}\n"))
        }
        ContextCmd::Set {
            name,
            url,
            issuer,
            client_id,
            audience,
        } => {
            let mut file = load_context_file(cfg_path)?;
            let entry = file.contexts.entry(name.clone()).or_default();
            if let Some(u) = url {
                entry.url = u;
            }
            if let Some(i) = issuer {
                entry.issuer = i;
            }
            if let Some(c) = client_id {
                entry.client_id = c;
            }
            if let Some(a) = audience {
                entry.audience = a;
            }
            if file.current_context.is_empty() {
                file.current_context = name.clone();
            }
            save_context_file(cfg_path, &file)?;
            Ok(format!("updated context {name:?}\n"))
        }
        ContextCmd::Delete { name } => {
            let mut file = load_context_file(cfg_path)?;
            file.contexts.remove(&name);
            if file.current_context == name {
                file.current_context.clear();
            }
            save_context_file(cfg_path, &file)?;
            Ok(format!("deleted context {name:?}\n"))
        }
    }
}

async fn execute_auth(
    cfg_path: &Path,
    creds_path: &Path,
    ctx_override: Option<&str>,
    sub: AuthCmd,
) -> Result<String, String> {
    let (ctx_name, ctx_cfg) = resolve_context(cfg_path, ctx_override)?;
    match sub {
        AuthCmd::Login { token } => {
            let tok = match token {
                Some(t) if !t.trim().is_empty() => t.trim().to_string(),
                _ => resolve_bearer_token(creds_path, &ctx_name, &ctx_cfg).await?,
            };
            let mut creds: CredentialsFile = load_credentials_file(creds_path)?;
            creds.credentials.insert(
                ctx_name.clone(),
                StoredCredential {
                    access_token: tok,
                    refresh_token: String::new(),
                    expires_at: String::new(),
                },
            );
            save_credentials_file(creds_path, &creds)?;
            Ok(format!("logged in to context {ctx_name:?}\n"))
        }
        AuthCmd::Status => {
            let tok = resolve_bearer_token(creds_path, &ctx_name, &ctx_cfg).await?;
            if let Some(claims) = decode_jwt_claims(&tok) {
                let sub = claims
                    .get("sub")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let iss = claims
                    .get("iss")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                Ok(format!(
                    "context: {ctx_name}\nsubject: {sub}\nissuer:  {iss}\n"
                ))
            } else {
                Ok(format!(
                    "context: {ctx_name}\nauthenticated (opaque token)\n"
                ))
            }
        }
        AuthCmd::Logout => {
            let mut creds = load_credentials_file(creds_path)?;
            creds.credentials.remove(&ctx_name);
            save_credentials_file(creds_path, &creds)?;
            Ok(format!("logged out of context {ctx_name:?}\n"))
        }
    }
}

async fn execute_audit_prune(
    older_than: &str,
    postgres_dsn: Option<String>,
    sqlite: Option<String>,
) -> Result<String, String> {
    let dur = parse_retention_duration(older_than)?;
    let cutoff = Utc::now() - dur;
    let pg = postgres_dsn
        .or_else(|| std::env::var("LATCHKEY_POSTGRES_DSN").ok())
        .unwrap_or_default()
        .trim()
        .to_string();
    let sq = sqlite.unwrap_or_default().trim().to_string();

    if !pg.is_empty() && !sq.is_empty() {
        return Err("specify either --postgres-dsn or --sqlite, not both".to_string());
    }
    if !sq.is_empty() {
        let store = SqliteStore::open(&sq).await.map_err(|e| e.to_string())?;
        let deleted = store.prune_audit(cutoff).await.map_err(|e| e.to_string())?;
        return Ok(format!("deleted {deleted} audit rows\n"));
    }
    if !pg.is_empty() {
        let store = PostgresStore::connect(&pg)
            .await
            .map_err(|e| e.to_string())?;
        let dropped = store.prune_audit(cutoff).await.map_err(|e| e.to_string())?;
        return Ok(format!(
            "dropped {} partitions: {:?}\n",
            dropped.len(),
            dropped
        ));
    }
    Err("either --postgres-dsn (or LATCHKEY_POSTGRES_DSN) or --sqlite is required".to_string())
}

pub fn parse_retention_duration(raw: &str) -> Result<ChronoDuration, String> {
    let s = raw.trim();
    if let Some(days) = s.strip_suffix('d') {
        let d: i64 = days
            .parse()
            .map_err(|_| format!("invalid duration {raw:?}"))?;
        if d > 0 {
            return Ok(ChronoDuration::days(d));
        }
    } else if let Some(hours) = s.strip_suffix('h') {
        let h: i64 = hours
            .parse()
            .map_err(|_| format!("invalid duration {raw:?}"))?;
        if h > 0 {
            return Ok(ChronoDuration::hours(h));
        }
    } else if let Some(mins) = s.strip_suffix('m') {
        let m: i64 = mins
            .parse()
            .map_err(|_| format!("invalid duration {raw:?}"))?;
        if m > 0 {
            return Ok(ChronoDuration::minutes(m));
        }
    }
    Err(format!(
        "invalid --older-than duration {raw:?} (expected e.g. 90d or 24h)"
    ))
}

async fn execute_rpc_command(
    client: &CliClient,
    layout: TableLayout,
    cmd: Commands,
) -> Result<String, String> {
    match cmd {
        Commands::Members { sub } => execute_members_rpc(client, layout, sub).await,
        Commands::Groups { sub } => execute_groups_rpc(client, layout, sub).await,
        Commands::Bindings { sub } => execute_bindings_rpc(client, layout, sub).await,
        Commands::Roles { sub } => execute_roles_rpc(client, layout, sub).await,
        Commands::Explain { subject, on } => {
            let subj = match subject {
                Some(s) => Some(parse_cli_subject(&s)?),
                None => None,
            };
            let (kind, resource_id) = match on {
                Some(s) => {
                    let sc = parse_cli_scope(&s)?;
                    if let Some(r) = sc.as_resource() {
                        (r.kind.clone(), r.id.clone())
                    } else {
                        (String::new(), String::new())
                    }
                }
                None => (String::new(), String::new()),
            };
            let resp: ExplainAccessResponse = client
                .call(
                    AUTHORIZATION_SERVICE_EXPLAIN_ACCESS_PROCEDURE,
                    &ExplainAccessRequest {
                        tenant: String::new(),
                        subject: subj,
                        kind,
                        action: latchkey_proto::Action::Unspecified,
                        resource_id,
                    },
                )
                .await?;
            let rows: Vec<Vec<String>> = resp
                .bindings
                .into_iter()
                .map(|eb| {
                    let b = eb.binding.unwrap_or_default();
                    let via = if eb.via_group_id.is_empty() {
                        "direct".to_string()
                    } else {
                        format!("group:{}", eb.via_group_id)
                    };
                    vec![b.id, b.role, via, format_proto_scope(b.scope.as_ref())]
                })
                .collect();
            Ok(render_table(
                layout,
                &["BINDING ID", "ROLE", "VIA", "SCOPE"],
                &rows,
            ))
        }
        Commands::Check {
            subject,
            action,
            target,
            tenant,
        } => {
            let subj = parse_cli_subject(&subject)?;
            let act = Action::parse(&action).ok_or_else(|| format!("invalid action {action:?}"))?;
            let (kind, resource_id) = match target.split_once(':') {
                Some((k, id)) => (k.to_string(), id.to_string()),
                None => (target, String::new()),
            };
            let resp: CheckResponse = client
                .call(
                    AUTHORIZATION_SERVICE_CHECK_PROCEDURE,
                    &CheckRequest {
                        tenant: tenant.unwrap_or_default(),
                        subject: Some(subj),
                        kind,
                        action: act.to_proto(),
                        resource_id,
                        min_revision: 0,
                        actor: None,
                        min_instance_revision: 0,
                    },
                )
                .await?;
            if resp.allowed {
                Ok(format!("ALLOWED (binding {})\n", resp.binding_id))
            } else {
                Ok(format!("DENIED ({})\n", resp.reason.as_short_name()))
            }
        }
        Commands::Audit {
            since,
            actor,
            entity,
            ..
        } => {
            let since_dt = match since {
                Some(s) if !s.is_empty() => Some(
                    DateTime::parse_from_rfc3339(&s)
                        .map(|dt| dt.with_timezone(&Utc))
                        .map_err(|e| format!("invalid --since {s:?}: {e}"))?,
                ),
                _ => None,
            };
            let resp: ListAuditEntriesResponse = client
                .call(
                    AUDIT_SERVICE_LIST_AUDIT_ENTRIES_PROCEDURE,
                    &ListAuditEntriesRequest {
                        tenant: String::new(),
                        since: since_dt,
                        actor: actor.unwrap_or_default(),
                        entity: entity.unwrap_or_default(),
                        pagination: None,
                    },
                )
                .await?;
            let rows: Vec<Vec<String>> = resp
                .entries
                .into_iter()
                .map(|e| {
                    let ts = e.created_at.map_or_else(String::new, |t| t.to_rfc3339());
                    let details = e
                        .after
                        .or(e.before)
                        .map_or_else(String::new, |v| v.to_string());
                    vec![ts, e.revision.to_string(), e.actor, e.operation, details]
                })
                .collect();
            Ok(render_table(
                layout,
                &["TIME", "REV", "ACTOR", "OPERATION", "DETAILS"],
                &rows,
            ))
        }
        Commands::Register { file } => {
            let raw = fs::read_to_string(&file).map_err(|e| format!("read {file}: {e}"))?;
            let parsed: RegistrationFileJson =
                serde_json::from_str(&raw).map_err(|e| format!("parse {file}: {e}"))?;
            let mut kinds = Vec::with_capacity(parsed.kinds.len());
            for k in parsed.kinds {
                let mut acts = Vec::with_capacity(k.actions.len());
                for a_str in k.actions {
                    let a = Action::parse(&a_str)
                        .ok_or_else(|| format!("kind {}: invalid action {a_str:?}", k.name))?;
                    acts.push(a.to_proto());
                }
                kinds.push(ProtoKind {
                    name: k.name,
                    actions: acts,
                    admin_only: k.admin_only,
                    resource_scoped: k.resource_scoped,
                    parent_kind: k.parent_kind,
                    retired: false,
                    display_name: k.display_name,
                    has_unknown_fields: false,
                });
            }
            let retired_actions = parsed
                .retired_actions
                .into_iter()
                .map(|(k, acts)| {
                    (
                        k,
                        ActionList {
                            actions: acts
                                .into_iter()
                                .filter_map(|s| Action::parse(&s))
                                .map(|a| a.to_proto())
                                .collect(),
                        },
                    )
                })
                .collect();
            let resp: RegisterDomainResponse = client
                .call(
                    DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE,
                    &RegisterDomainRequest {
                        domain: parsed.domain.clone(),
                        version: parsed.version,
                        kinds,
                        retired_kinds: parsed.retired_kinds,
                        retired_actions,
                        display_name: parsed.display_name,
                        logo_url: parsed.logo_url,
                        validate_only: false,
                    },
                )
                .await?;
            Ok(format!(
                "domain {} at {} (changed={}, instance_revision={})\n",
                parsed.domain, resp.newest_version, resp.changed, resp.instance_revision
            ))
        }
        Commands::Tenants {
            sub:
                TenantsCmd::Ensure {
                    tenant_id,
                    first_admin,
                },
        } => {
            let admin = match first_admin {
                Some(a) => Some(parse_cli_subject(&a)?),
                None => None,
            };
            let resp: EnsureTenantResponse = client
                .call(
                    TENANT_SERVICE_ENSURE_TENANT_PROCEDURE,
                    &EnsureTenantRequest {
                        tenant: tenant_id.clone(),
                        first_admin: admin,
                    },
                )
                .await?;
            Ok(format!(
                "tenant {tenant_id} (created={}, revision={})\n",
                resp.created, resp.revision
            ))
        }
        _ => Err("unreachable command".to_string()),
    }
}

async fn execute_members_rpc(
    client: &CliClient,
    layout: TableLayout,
    sub: MembersCmd,
) -> Result<String, String> {
    match sub {
        MembersCmd::List { search } => {
            let resp: ListSubjectsResponse = client
                .call(
                    SUBJECT_SERVICE_LIST_SUBJECTS_PROCEDURE,
                    &ListSubjectsRequest {
                        tenant: String::new(),
                        search,
                        pagination: None,
                    },
                )
                .await?;
            let rows: Vec<Vec<String>> = resp
                .subjects
                .into_iter()
                .map(|s| {
                    vec![
                        format_proto_subject(s.subject.as_ref()),
                        s.display_name,
                        s.email,
                        format_active(s.active).to_string(),
                    ]
                })
                .collect();
            Ok(render_table(
                layout,
                &["SUBJECT", "NAME", "EMAIL", "STATUS"],
                &rows,
            ))
        }
        MembersCmd::Get { subject } => {
            let subj = parse_cli_subject(&subject)?;
            let resp: GetSubjectResponse = client
                .call(
                    SUBJECT_SERVICE_GET_SUBJECT_PROCEDURE,
                    &GetSubjectRequest {
                        tenant: String::new(),
                        subject: Some(subj),
                    },
                )
                .await?;
            let s = resp.subject.unwrap_or_default();
            Ok(render_table(
                layout,
                &["SUBJECT", "NAME", "EMAIL", "STATUS"],
                &[vec![
                    format_proto_subject(s.subject.as_ref()),
                    s.display_name,
                    s.email,
                    format_active(s.active).to_string(),
                ]],
            ))
        }
        MembersCmd::Add {
            subject,
            name,
            email,
        } => {
            let subj = parse_cli_subject(&subject)?;
            let resp: AddSubjectResponse = client
                .call(
                    SUBJECT_SERVICE_ADD_SUBJECT_PROCEDURE,
                    &AddSubjectRequest {
                        tenant: String::new(),
                        subject: Some(subj),
                        display_name: name,
                        email,
                    },
                )
                .await?;
            Ok(format!("added {subject} (revision {})\n", resp.revision))
        }
        MembersCmd::Update {
            subject,
            name,
            email,
        } => {
            let subj = parse_cli_subject(&subject)?;
            let resp: UpdateSubjectResponse = client
                .call(
                    SUBJECT_SERVICE_UPDATE_SUBJECT_PROCEDURE,
                    &UpdateSubjectRequest {
                        tenant: String::new(),
                        subject: Some(subj),
                        display_name: name,
                        email,
                    },
                )
                .await?;
            Ok(format!("updated {subject} (revision {})\n", resp.revision))
        }
        MembersCmd::Deactivate { subject } => {
            let subj = parse_cli_subject(&subject)?;
            let resp: SetSubjectActiveResponse = client
                .call(
                    SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE,
                    &SetSubjectActiveRequest {
                        tenant: String::new(),
                        subject: Some(subj),
                        active: false,
                    },
                )
                .await?;
            Ok(format!(
                "deactivated {subject} (revision {})\n",
                resp.revision
            ))
        }
        MembersCmd::Reactivate { subject } => {
            let subj = parse_cli_subject(&subject)?;
            let resp: SetSubjectActiveResponse = client
                .call(
                    SUBJECT_SERVICE_SET_SUBJECT_ACTIVE_PROCEDURE,
                    &SetSubjectActiveRequest {
                        tenant: String::new(),
                        subject: Some(subj),
                        active: true,
                    },
                )
                .await?;
            Ok(format!(
                "reactivated {subject} (revision {})\n",
                resp.revision
            ))
        }
    }
}

async fn execute_groups_rpc(
    client: &CliClient,
    layout: TableLayout,
    sub: GroupsCmd,
) -> Result<String, String> {
    match sub {
        GroupsCmd::List { search } => {
            let resp: ListGroupsResponse = client
                .call(
                    GROUP_SERVICE_LIST_GROUPS_PROCEDURE,
                    &ListGroupsRequest {
                        tenant: String::new(),
                        search,
                        pagination: None,
                    },
                )
                .await?;
            let rows: Vec<Vec<String>> = resp
                .groups
                .into_iter()
                .map(|g| vec![g.id, g.name, g.external_id])
                .collect();
            Ok(render_table(layout, &["ID", "NAME", "EXTERNAL ID"], &rows))
        }
        GroupsCmd::Create { name } => {
            let resp: CreateGroupResponse = client
                .call(
                    GROUP_SERVICE_CREATE_GROUP_PROCEDURE,
                    &CreateGroupRequest {
                        tenant: String::new(),
                        name,
                    },
                )
                .await?;
            let g = resp.group.unwrap_or_default();
            Ok(format!("created group {} ({})\n", g.name, g.id))
        }
        GroupsCmd::Rename { group_id, name } => {
            let resp: UpdateGroupResponse = client
                .call(
                    GROUP_SERVICE_UPDATE_GROUP_PROCEDURE,
                    &UpdateGroupRequest {
                        tenant: String::new(),
                        group_id,
                        name,
                    },
                )
                .await?;
            let g = resp.group.unwrap_or_default();
            Ok(format!("renamed group {} -> {}\n", g.id, g.name))
        }
        GroupsCmd::Delete { group_id } => {
            let resp: DeleteGroupResponse = client
                .call(
                    GROUP_SERVICE_DELETE_GROUP_PROCEDURE,
                    &DeleteGroupRequest {
                        tenant: String::new(),
                        group_id: group_id.clone(),
                    },
                )
                .await?;
            Ok(format!(
                "deleted group {group_id} (revision {})\n",
                resp.revision
            ))
        }
        GroupsCmd::Members { group_id } => {
            let resp: ListMembersResponse = client
                .call(
                    GROUP_SERVICE_LIST_MEMBERS_PROCEDURE,
                    &ListMembersRequest {
                        tenant: String::new(),
                        group_id,
                        pagination: None,
                    },
                )
                .await?;
            let rows: Vec<Vec<String>> = resp
                .subjects
                .into_iter()
                .map(|s| vec![format_proto_subject(Some(&s))])
                .collect();
            Ok(render_table(layout, &["MEMBER"], &rows))
        }
        GroupsCmd::AddMember { group_id, subjects } => {
            let parsed = subjects
                .iter()
                .map(|s| parse_cli_subject(s))
                .collect::<Result<Vec<_>, _>>()?;
            let resp: AddMembersResponse = client
                .call(
                    GROUP_SERVICE_ADD_MEMBERS_PROCEDURE,
                    &AddMembersRequest {
                        tenant: String::new(),
                        group_id: group_id.clone(),
                        subjects: parsed,
                    },
                )
                .await?;
            Ok(format!(
                "added members to {group_id} (revision {})\n",
                resp.revision
            ))
        }
        GroupsCmd::RemoveMember { group_id, subjects } => {
            let parsed = subjects
                .iter()
                .map(|s| parse_cli_subject(s))
                .collect::<Result<Vec<_>, _>>()?;
            let resp: RemoveMembersResponse = client
                .call(
                    GROUP_SERVICE_REMOVE_MEMBERS_PROCEDURE,
                    &RemoveMembersRequest {
                        tenant: String::new(),
                        group_id: group_id.clone(),
                        subjects: parsed,
                    },
                )
                .await?;
            Ok(format!(
                "removed members from {group_id} (revision {})\n",
                resp.revision
            ))
        }
    }
}

async fn execute_bindings_rpc(
    client: &CliClient,
    layout: TableLayout,
    sub: BindingsCmd,
) -> Result<String, String> {
    match sub {
        BindingsCmd::List {
            role,
            member,
            on,
            tenant_scope,
        } => {
            let member_proto = match member {
                Some(m) => Some(parse_cli_member(&m)?),
                None => None,
            };
            let scope_proto = if tenant_scope {
                Some(Scope::tenant())
            } else if let Some(s) = on {
                Some(parse_cli_scope(&s)?)
            } else {
                None
            };
            let resp: ListBindingsResponse = client
                .call(
                    BINDING_SERVICE_LIST_BINDINGS_PROCEDURE,
                    &ListBindingsRequest {
                        tenant: String::new(),
                        role,
                        member: member_proto,
                        scope: scope_proto,
                        pagination: None,
                    },
                )
                .await?;
            let rows: Vec<Vec<String>> = resp
                .bindings
                .into_iter()
                .map(|b| {
                    vec![
                        b.id,
                        b.role,
                        format_proto_member(b.member.as_ref()),
                        format_proto_scope(b.scope.as_ref()),
                    ]
                })
                .collect();
            Ok(render_table(
                layout,
                &["ID", "ROLE", "MEMBER", "SCOPE"],
                &rows,
            ))
        }
        BindingsCmd::Grant { role, to, on } => {
            let member = parse_cli_member(&to)?;
            let scope = match on {
                Some(s) => parse_cli_scope(&s)?,
                None => Scope::tenant(),
            };
            let resp: CreateBindingResponse = client
                .call(
                    BINDING_SERVICE_CREATE_BINDING_PROCEDURE,
                    &CreateBindingRequest {
                        tenant: String::new(),
                        role,
                        member: Some(member),
                        scope: Some(scope),
                    },
                )
                .await?;
            let b = resp.binding.unwrap_or_default();
            Ok(format!("created binding {}\n", b.id))
        }
        BindingsCmd::Revoke { binding_id } => {
            let resp: DeleteBindingResponse = client
                .call(
                    BINDING_SERVICE_DELETE_BINDING_PROCEDURE,
                    &DeleteBindingRequest {
                        tenant: String::new(),
                        binding_id: binding_id.clone(),
                    },
                )
                .await?;
            Ok(format!(
                "revoked binding {binding_id} (revision {})\n",
                resp.revision
            ))
        }
    }
}

async fn execute_roles_rpc(
    client: &CliClient,
    layout: TableLayout,
    sub: RolesCmd,
) -> Result<String, String> {
    match sub {
        RolesCmd::List => {
            let resp: ListRolesResponse = client
                .call(
                    ROLE_SERVICE_LIST_ROLES_PROCEDURE,
                    &ListRolesRequest {
                        tenant: String::new(),
                        pagination: None,
                    },
                )
                .await?;
            let rows: Vec<Vec<String>> = resp
                .roles
                .into_iter()
                .map(|r| {
                    vec![
                        r.name,
                        if r.builtin { "builtin" } else { "custom" }.to_string(),
                        r.description,
                    ]
                })
                .collect();
            Ok(render_table(
                layout,
                &["NAME", "TYPE", "DESCRIPTION"],
                &rows,
            ))
        }
        RolesCmd::Get { name } => {
            let resp: GetRoleResponse = client
                .call(
                    ROLE_SERVICE_GET_ROLE_PROCEDURE,
                    &GetRoleRequest {
                        tenant: String::new(),
                        role: name,
                    },
                )
                .await?;
            let r = resp.role.unwrap_or_default();
            let rows: Vec<Vec<String>> = r
                .permissions
                .into_iter()
                .map(|p| vec![p.kind_pattern, p.action.as_short_name().to_string()])
                .collect();
            Ok(render_table(layout, &["KIND PATTERN", "ACTION"], &rows))
        }
        RolesCmd::Create {
            name,
            description,
            allow,
        } => {
            let permissions = parse_cli_permissions(&allow)?;
            let resp: CreateRoleResponse = client
                .call(
                    ROLE_SERVICE_CREATE_ROLE_PROCEDURE,
                    &CreateRoleRequest {
                        tenant: String::new(),
                        name: name.clone(),
                        description,
                        permissions,
                    },
                )
                .await?;
            Ok(format!(
                "created role {name} (revision {})\n",
                resp.revision
            ))
        }
        RolesCmd::Update {
            name,
            description,
            allow,
            etag,
        } => {
            let resolved_etag = match etag {
                Some(e) if !e.is_empty() => e,
                _ => {
                    let current: GetRoleResponse = client
                        .call(
                            ROLE_SERVICE_GET_ROLE_PROCEDURE,
                            &GetRoleRequest {
                                tenant: String::new(),
                                role: name.clone(),
                            },
                        )
                        .await?;
                    current.role.unwrap_or_default().etag
                }
            };
            let permissions = parse_cli_permissions(&allow)?;
            let resp: UpdateRoleResponse = client
                .call(
                    ROLE_SERVICE_UPDATE_ROLE_PROCEDURE,
                    &UpdateRoleRequest {
                        tenant: String::new(),
                        role: name.clone(),
                        description,
                        permissions,
                        etag: resolved_etag,
                    },
                )
                .await?;
            Ok(format!(
                "updated role {name} (revision {})\n",
                resp.revision
            ))
        }
        RolesCmd::Delete { name } => {
            let resp: DeleteRoleResponse = client
                .call(
                    ROLE_SERVICE_DELETE_ROLE_PROCEDURE,
                    &DeleteRoleRequest {
                        tenant: String::new(),
                        role: name.clone(),
                    },
                )
                .await?;
            Ok(format!(
                "deleted role {name} (revision {})\n",
                resp.revision
            ))
        }
    }
}

pub fn parse_cli_subject(s: &str) -> Result<ProtoSubject, String> {
    let parsed = parse_subject(s).map_err(|e| e.to_string())?;
    Ok(parsed.to_proto())
}

pub fn parse_cli_member(s: &str) -> Result<Member, String> {
    if let Some(gid) = s.strip_prefix("group:") {
        if gid.is_empty() {
            return Err("group:<id> requires a non-empty id".to_string());
        }
        return Ok(Member::group_id(gid));
    }
    let subj = parse_subject(s).map_err(|e| e.to_string())?;
    match subj.r#type {
        SubjectType::User => Ok(Member::subject(ProtoSubject::user(subj.id))),
        SubjectType::Service => Ok(Member::subject(ProtoSubject::service(subj.id))),
    }
}

pub fn parse_cli_scope(s: &str) -> Result<Scope, String> {
    let Some((kind, id)) = s.split_once(':') else {
        return Err(format!("scope {s:?} must be <kind>:<id>"));
    };
    if kind.is_empty() || id.is_empty() {
        return Err(format!("scope {s:?} must have non-empty kind and id"));
    }
    Ok(Scope::resource(kind, id))
}

pub fn parse_cli_permissions(allow: &[String]) -> Result<Vec<Permission>, String> {
    let mut out = Vec::with_capacity(allow.len());
    for entry in allow {
        let Some((kp, act_str)) = entry.split_once(':') else {
            return Err(format!(
                "permission {entry:?} must be <kind_pattern>:<action>"
            ));
        };
        let act = Action::parse(act_str)
            .ok_or_else(|| format!("invalid action {act_str:?} in {entry:?}"))?;
        out.push(Permission {
            kind_pattern: kp.to_string(),
            action: act.to_proto(),
        });
    }
    Ok(out)
}

fn format_proto_subject(s: Option<&ProtoSubject>) -> String {
    let Some(s) = s else {
        return String::new();
    };
    match latchkey_engine::Subject::from_proto(s) {
        Ok(subj) => subj.to_string(),
        Err(_) => s.id.clone(),
    }
}

fn format_proto_member(m: Option<&Member>) -> String {
    let Some(m) = m else {
        return String::new();
    };
    match &m.member {
        Some(MemberVariant::Subject(s)) => format_proto_subject(Some(s)),
        Some(MemberVariant::GroupId(gid)) => format!("group:{gid}"),
        None => String::new(),
    }
}

fn format_proto_scope(s: Option<&Scope>) -> String {
    let Some(s) = s else {
        return "tenant".to_string();
    };
    match &s.scope {
        Some(ScopeVariant::Resource(r)) => format!("{}:{}", r.kind, r.id),
        _ => "tenant".to_string(),
    }
}

#[allow(dead_code)]
fn _keep_unused(c: ContextConfig) -> ContextConfig {
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::generate_pkce_pair;
    use clap::Parser;

    #[test]
    fn test_cli_subcommands_and_aliases() {
        // Go canonical subcommands
        let c1 = Cli::try_parse_from(["latchkey", "members", "list"]).unwrap();
        assert!(matches!(c1.command, Commands::Members { .. }));

        // Aliases: role, grant, policy, token, service-account, check, explain, schema, context, login, version
        let c2 = Cli::try_parse_from(["latchkey", "role", "list"]).unwrap();
        assert!(matches!(c2.command, Commands::Roles { .. }));

        let c3 = Cli::try_parse_from([
            "latchkey",
            "grant",
            "create",
            "--role",
            "viewer",
            "--to",
            "user:alice",
        ])
        .unwrap();
        assert!(matches!(c3.command, Commands::Bindings { .. }));

        let c4 = Cli::try_parse_from(["latchkey", "policy", "list"]).unwrap();
        assert!(matches!(c4.command, Commands::Roles { .. }));

        let c5 = Cli::try_parse_from(["latchkey", "token", "status"]).unwrap();
        assert!(matches!(c5.command, Commands::Auth { .. }));

        let c6 = Cli::try_parse_from(["latchkey", "service-account", "list"]).unwrap();
        assert!(matches!(c6.command, Commands::Members { .. }));

        let c7 = Cli::try_parse_from([
            "latchkey",
            "check",
            "user:alice",
            "read",
            "filament.pipeline:p1",
        ])
        .unwrap();
        assert!(matches!(c7.command, Commands::Check { .. }));

        let c8 = Cli::try_parse_from(["latchkey", "explain", "user:alice"]).unwrap();
        assert!(matches!(c8.command, Commands::Explain { .. }));

        let c9 = Cli::try_parse_from(["latchkey", "schema", "domain.json"]).unwrap();
        assert!(matches!(c9.command, Commands::Register { .. }));

        let c10 = Cli::try_parse_from(["latchkey", "ctx", "current"]).unwrap();
        assert!(matches!(c10.command, Commands::Context { .. }));

        let c11 = Cli::try_parse_from(["latchkey", "login"]).unwrap();
        assert!(matches!(c11.command, Commands::Auth { .. }));

        let c12 = Cli::try_parse_from(["latchkey", "version"]).unwrap();
        assert!(matches!(c12.command, Commands::Version));
    }

    #[test]
    fn test_table_rendering_boxed_and_plain() {
        let rows = vec![
            vec!["user:alice".to_string(), "active".to_string()],
            vec!["service:ci".to_string(), "inactive".to_string()],
        ];
        let boxed = render_table(TableLayout::Boxed, &["SUBJECT", "STATUS"], &rows);
        assert!(boxed.contains("╭────────────┬──────────╮"));
        assert!(boxed.contains("│ SUBJECT    │ STATUS   │"));
        assert!(boxed.contains("│ user:alice │ active   │"));
        assert!(boxed.contains("╰────────────┴──────────╯"));

        let plain = render_table(TableLayout::Plain, &["SUBJECT", "STATUS"], &rows);
        assert_eq!(plain, "user:alice  active\nservice:ci  inactive\n");
    }

    #[test]
    fn test_pkce_and_retention_parsing() {
        let (v, c) = generate_pkce_pair();
        assert!(!v.is_empty());
        assert!(!c.is_empty());
        assert_ne!(v, c);

        let d = parse_retention_duration("90d").unwrap();
        assert_eq!(d.num_days(), 90);
    }

    #[tokio::test]
    async fn test_context_and_auth_stores() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.yaml");
        let creds_path = dir.path().join("credentials.yaml");

        execute_context(
            &cfg_path,
            TableLayout::Plain,
            ContextCmd::Set {
                name: "prod".to_string(),
                url: Some("https://latchkey.example.com".to_string()),
                issuer: Some("https://idp.example.com".to_string()),
                client_id: Some("cli".to_string()),
                audience: Some("latchkey".to_string()),
            },
        )
        .unwrap();

        let cur = execute_context(&cfg_path, TableLayout::Plain, ContextCmd::Current).unwrap();
        assert_eq!(cur, "prod\n");

        execute_auth(
            &cfg_path,
            &creds_path,
            Some("prod"),
            AuthCmd::Login {
                token: Some("test-bearer-token".to_string()),
            },
        )
        .await
        .unwrap();

        let status = execute_auth(&cfg_path, &creds_path, Some("prod"), AuthCmd::Status)
            .await
            .unwrap();
        assert!(status.contains("context: prod"));

        execute_auth(&cfg_path, &creds_path, Some("prod"), AuthCmd::Logout)
            .await
            .unwrap();
    }
}
