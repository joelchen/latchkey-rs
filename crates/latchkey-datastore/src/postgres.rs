//! PostgreSQL datastore implementation (`datastore/postgres/*.go`).

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, NaiveDate, TimeZone, Utc};
use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::{PgPool, Postgres, Row, Transaction};
use tokio::sync::broadcast;
use uuid::Uuid;

use latchkey_engine::{
    Action, Binding as EngineBinding, Group as EngineGroup, Kind as EngineKind, MemberType,
    Permission, Role as EngineRole, Snapshot, SnapshotError, SnapshotReader,
    Subject as EngineSubject, SubjectRecord as EngineSubjectRecord, SubjectType, Tenant,
};
use latchkey_proto::DirectoryChange;

use crate::audit::StoredDomain;
use crate::policy::{Builder as PolicyBuilder, to_revision};
use crate::sqlite::extract_goose_up;
use crate::types::{
    Actor, AuditEntry, AuditFilter, Binding, BindingFilter, BindingSpec, DatastoreError, Domain,
    DomainSpec, Group, GroupSource, Notification, Page, RegisterDomainOutcome, Role, RoleSpec,
    Subject, SubjectSource, SubjectSpec, valid_tenant_id,
};
use crate::write::{
    AuditInsert, DirectoryGroup, DirectorySubject, Membership, Queries,
    check_provisioned_tenant_read, finish_instance_write, finish_tenant_write,
    lock_provisioned_tenant, op_add_members, op_add_subject, op_apply_directory_changes,
    op_create_binding, op_create_group, op_create_role, op_delete_binding, op_delete_group,
    op_delete_role, op_purge_resource, op_register_domain, op_remove_members, op_rename_group,
    op_replace_directory_group_members, op_set_domain_db_role, op_set_domain_owners_and_db_roles,
    op_set_kind_retired_by_name, op_set_subject_active, op_update_role, op_update_subject,
    read_get_role, read_get_subject, read_list_bindings, read_list_groups, read_list_members,
    read_list_subjects, tx_ensure_admin, tx_ensure_tenant, tx_save_jit_subject,
};

pub const LATEST_MIGRATION_VERSION: i64 = 1;
pub const NOTIFY_CHANNEL: &str = "latchkey";
const INITIAL_MIGRATION_SQL: &str =
    include_str!("../migrations/postgres/00001_initial_migration.sql");
pub const INSTALL_SQL: &str = include_str!("../migrations/postgres/install.sql");

fn map_pg_err(err: sqlx::Error) -> DatastoreError {
    if let sqlx::Error::Database(db_err) = &err
        && db_err.code().as_deref() == Some("42501")
    {
        return DatastoreError::NotOwner(db_err.message().to_string());
    }
    DatastoreError::Backend(format!("postgres: {err}"))
}

pub fn parse_pg_notification(payload: &str) -> Option<Notification> {
    let (target, rev_str) = payload.split_once(':')?;
    let rev: u64 = rev_str.parse().ok()?;
    if target == "instance" {
        Some(Notification {
            tenant: String::new(),
            revision: rev,
            resync: false,
        })
    } else {
        Some(Notification {
            tenant: target.to_string(),
            revision: rev,
            resync: false,
        })
    }
}

fn month_start(t: DateTime<Utc>) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(t.year(), t.month(), 1, 0, 0, 0)
        .single()
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

fn add_months(t: DateTime<Utc>, months: i32) -> DateTime<Utc> {
    let total_months = t.year() * 12 + (t.month() as i32 - 1) + months;
    let year = total_months.div_euclid(12);
    let month = (total_months.rem_euclid(12) + 1) as u32;
    Utc.with_ymd_and_hms(year, month, 1, 0, 0, 0)
        .single()
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

fn parse_partition_month(name: &str) -> Option<DateTime<Utc>> {
    let rest = name.strip_prefix("audit_log_")?;
    if rest.len() != 7 || rest.as_bytes().get(4) != Some(&b'_') {
        return None;
    }
    let year: i32 = rest[..4].parse().ok()?;
    let month: u32 = rest[5..7].parse().ok()?;
    NaiveDate::from_ymd_opt(year, month, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|dt| dt.and_utc())
}

/// PostgreSQL-backed Latchkey `Store`.
#[derive(Clone)]
pub struct PostgresStore {
    pool: PgPool,
    dsn: String,
    notify_tx: broadcast::Sender<Notification>,
}

impl PostgresStore {
    /// Connects to a PostgreSQL database and returns a `PostgresStore`.
    pub async fn connect(dsn: &str) -> Result<Self, DatastoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(dsn)
            .await
            .map_err(map_pg_err)?;
        let (notify_tx, _) = broadcast::channel(256);
        Ok(Self {
            pool,
            dsn: dsn.to_string(),
            notify_tx,
        })
    }

    /// Creates a `PostgresStore` wrapping an existing `PgPool`.
    pub fn new(pool: PgPool, dsn: impl Into<String>) -> Self {
        let (notify_tx, _) = broadcast::channel(256);
        Self {
            pool,
            dsn: dsn.into(),
            notify_tx,
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn dsn(&self) -> &str {
        &self.dsn
    }

    /// Pings the PostgreSQL connection pool for readiness checks.
    pub async fn ping(&self) -> Result<(), DatastoreError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(map_pg_err)
    }

    /// Subscribes to in-process notifications and starts a background `PgListener` on `LISTEN latchkey`
    /// with exponential backoff (`250ms..5s`) and `Resync: true` on reconnect.
    pub fn subscribe(&self) -> broadcast::Receiver<Notification> {
        let rx = self.notify_tx.subscribe();
        let pool = self.pool.clone();
        let tx = self.notify_tx.clone();
        tokio::spawn(async move {
            let mut wait = Duration::from_millis(250);
            let max_wait = Duration::from_secs(5);
            let mut connected_once = false;
            loop {
                if tx.receiver_count() == 0 {
                    break;
                }
                if let Ok(mut listener) = PgListener::connect_with(&pool).await
                    && listener.listen(NOTIFY_CHANNEL).await.is_ok()
                {
                    wait = Duration::from_millis(250);
                    if connected_once {
                        let _ = tx.send(Notification {
                            tenant: String::new(),
                            revision: 0,
                            resync: true,
                        });
                    }
                    connected_once = true;
                    while let Ok(notif) = listener.recv().await {
                        if let Some(parsed) = parse_pg_notification(notif.payload()) {
                            let _ = tx.send(parsed);
                        }
                        if tx.receiver_count() == 0 {
                            return;
                        }
                    }
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(max_wait);
            }
        });
        rx
    }

    /// Applies embedded PostgreSQL migrations inside the `latchkey` schema.
    pub async fn migrate(&self) -> Result<(), DatastoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        Self::check_boundary(&mut tx).await?;
        sqlx::query("SET LOCAL ROLE latchkey_owner")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        sqlx::query("SET LOCAL search_path = latchkey")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        Self::grant_defaults(&mut tx).await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS latchkey.goose_db_version (
                id integer PRIMARY KEY GENERATED BY DEFAULT AS IDENTITY,
                version_id bigint NOT NULL,
                is_applied boolean NOT NULL,
                tstamp timestamp without time zone DEFAULT now() NOT NULL
            )",
        )
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let current: i64 = sqlx::query_scalar(
            "SELECT coalesce(max(version_id), 0) FROM latchkey.goose_db_version WHERE is_applied",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        if current == 0 {
            let has_zero: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM latchkey.goose_db_version WHERE version_id = 0",
            )
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
            if has_zero == 0 {
                sqlx::query(
                    "INSERT INTO latchkey.goose_db_version (version_id, is_applied) VALUES (0, true)",
                )
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
            }
            let up_sql = extract_goose_up(INITIAL_MIGRATION_SQL);
            sqlx::raw_sql(&up_sql)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
            sqlx::query(
                "INSERT INTO latchkey.goose_db_version (version_id, is_applied) VALUES (1, true)",
            )
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        }

        Self::ensure_audit_partitions(&mut tx, Utc::now()).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn check_boundary(conn: &mut sqlx::PgConnection) -> Result<(), DatastoreError> {
        let row = sqlx::query(
            "SELECT
                EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'latchkey_owner') AS has_owner,
                EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'latchkey_service') AS has_service,
                coalesce((SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'latchkey'), '') AS schema_owner,
                pg_has_role(current_user, 'latchkey_owner', 'USAGE') AS can_set",
        )
        .fetch_one(conn)
        .await
        .map_err(map_pg_err)?;

        let has_owner: bool = row.try_get("has_owner").map_err(map_pg_err)?;
        let has_service: bool = row.try_get("has_service").map_err(map_pg_err)?;
        let schema_owner: String = row.try_get("schema_owner").map_err(map_pg_err)?;
        let can_set: bool = row.try_get("can_set").map_err(map_pg_err)?;

        if !has_owner {
            return Err(DatastoreError::Boundary(
                "role latchkey_owner does not exist".to_string(),
            ));
        }
        if !has_service {
            return Err(DatastoreError::Boundary(
                "role latchkey_service does not exist".to_string(),
            ));
        }
        if schema_owner.is_empty() {
            return Err(DatastoreError::Boundary(
                "schema latchkey does not exist".to_string(),
            ));
        }
        if schema_owner != "latchkey_owner" {
            return Err(DatastoreError::Boundary(format!(
                "schema latchkey is owned by {schema_owner}, not latchkey_owner"
            )));
        }
        if !can_set {
            return Err(DatastoreError::Boundary(
                "current user cannot SET ROLE latchkey_owner".to_string(),
            ));
        }
        Ok(())
    }

    async fn grant_defaults(conn: &mut sqlx::PgConnection) -> Result<(), DatastoreError> {
        sqlx::raw_sql(
            "GRANT USAGE ON SCHEMA latchkey TO latchkey_service;
             ALTER DEFAULT PRIVILEGES FOR ROLE latchkey_owner IN SCHEMA latchkey
                 GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO latchkey_service;
             ALTER DEFAULT PRIVILEGES FOR ROLE latchkey_owner IN SCHEMA latchkey
                 GRANT USAGE, SELECT ON SEQUENCES TO latchkey_service;",
        )
        .execute(conn)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn ensure_audit_partitions(
        conn: &mut sqlx::PgConnection,
        now: DateTime<Utc>,
    ) -> Result<(), DatastoreError> {
        let base = month_start(now);
        for offset in 0..=1 {
            let start = add_months(base, offset);
            let end = add_months(base, offset + 1);
            let name = format!("audit_log_{:04}_{:02}", start.year(), start.month());
            let from_str = start.format("%Y-%m-%d").to_string();
            let to_str = end.format("%Y-%m-%d").to_string();
            let create_sql = format!(
                "CREATE TABLE IF NOT EXISTS latchkey.{name}
                 PARTITION OF latchkey.audit_log
                 FOR VALUES FROM ('{from_str}') TO ('{to_str}')"
            );
            sqlx::query(&create_sql)
                .execute(&mut *conn)
                .await
                .map_err(map_pg_err)?;
            let revoke_sql =
                format!("REVOKE UPDATE, DELETE, TRUNCATE ON latchkey.{name} FROM latchkey_service");
            sqlx::query(&revoke_sql)
                .execute(&mut *conn)
                .await
                .map_err(map_pg_err)?;
        }
        Ok(())
    }

    /// Verifies that every embedded migration has been applied.
    pub async fn check_schema(&self) -> Result<(), DatastoreError> {
        let res: Result<i64, sqlx::Error> = sqlx::query_scalar(
            "SELECT coalesce(max(version_id), 0) FROM latchkey.goose_db_version WHERE is_applied",
        )
        .fetch_one(&self.pool)
        .await;
        let got = match res {
            Ok(v) => v,
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42P01") => 0,
            Err(e) => return Err(map_pg_err(e)),
        };
        if got < LATEST_MIGRATION_VERSION {
            return Err(DatastoreError::SchemaBehind(format!(
                "database is at migration {got}, binary is at {LATEST_MIGRATION_VERSION}"
            )));
        }
        Ok(())
    }

    /// Ensures the current and next month's `audit_log` partitions exist.
    pub async fn maintain_audit(&self, now: DateTime<Utc>) -> Result<(), DatastoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        sqlx::query("SET LOCAL ROLE latchkey_owner")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let base = month_start(now);
        for offset in 0..=1 {
            let start = add_months(base, offset);
            let end = add_months(base, offset + 1);
            let name = format!("audit_log_{:04}_{:02}", start.year(), start.month());
            let from_str = start.format("%Y-%m-%d").to_string();
            let to_str = end.format("%Y-%m-%d").to_string();
            let create_sql = format!(
                "CREATE TABLE IF NOT EXISTS latchkey.{name}
                 PARTITION OF latchkey.audit_log
                 FOR VALUES FROM ('{from_str}') TO ('{to_str}')"
            );
            sqlx::query(&create_sql)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
            let revoke_sql =
                format!("REVOKE UPDATE, DELETE, TRUNCATE ON latchkey.{name} FROM latchkey_service");
            sqlx::query(&revoke_sql)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    /// Drops `audit_log_YYYY_MM` partitions whose upper bound is on or before `cutoff`.
    pub async fn prune_audit(&self, cutoff: DateTime<Utc>) -> Result<Vec<String>, DatastoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        Self::check_boundary(&mut tx).await?;
        sqlx::query("SET LOCAL ROLE latchkey_owner")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let rows = sqlx::query(
            "SELECT c.relname
             FROM pg_inherits i
             JOIN pg_class c ON c.oid = i.inhrelid
             JOIN pg_class p ON p.oid = i.inhparent
             JOIN pg_namespace n ON n.oid = p.relnamespace
             WHERE n.nspname = 'latchkey' AND p.relname = 'audit_log'
             ORDER BY c.relname",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;

        let mut candidates = Vec::new();
        for row in rows {
            let relname: String = row.try_get("relname").map_err(map_pg_err)?;
            if let Some(start) = parse_partition_month(&relname)
                && add_months(start, 1) <= cutoff
            {
                candidates.push(relname);
            }
        }
        let mut dropped = Vec::new();
        for name in candidates {
            let drop_sql = format!("DROP TABLE latchkey.{name}");
            sqlx::raw_sql(&drop_sql)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
            dropped.push(name);
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(dropped)
    }

    /// Calls `latchkey.purge_resource(tenant, kind, resource_id)` directly on the database.
    pub async fn purge_resource_by_db_role(
        &self,
        tenant: &str,
        kind: &str,
        resource_id: &str,
    ) -> Result<usize, DatastoreError> {
        if !valid_tenant_id(tenant) {
            return Err(DatastoreError::TenantNotProvisioned(format!("{tenant:?}")));
        }
        let n: i64 = sqlx::query_scalar("SELECT latchkey.purge_resource($1, $2, $3)")
            .bind(tenant)
            .bind(kind)
            .bind(resource_id)
            .fetch_one(&self.pool)
            .await
            .map_err(map_pg_err)?;
        Ok(n as usize)
    }

    async fn run_tx<F, R>(&self, f: F) -> Result<R, DatastoreError>
    where
        F: for<'c> FnOnce(
            &'c mut PostgresTxQueries<'_>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<R, DatastoreError>> + Send + 'c>,
        >,
    {
        let tx = self.pool.begin().await.map_err(map_pg_err)?;
        let mut q = PostgresTxQueries {
            tx,
            notifications: Vec::new(),
        };
        let result = f(&mut q).await?;
        let notifications = std::mem::take(&mut q.notifications);
        q.tx.commit().await.map_err(map_pg_err)?;
        for n in notifications {
            let _ = self.notify_tx.send(n);
        }
        Ok(result)
    }

    // ========================================================================
    // Snapshot & Policy Reader
    // ========================================================================

    pub async fn read_all(&self) -> Result<Snapshot, DatastoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        let inst_rev = Self::query_instance_revision(&mut tx).await?;
        let kinds = Self::query_kinds(&mut tx).await?;

        let tenant_rows = sqlx::query("SELECT tenant_id, revision FROM latchkey.access_revision")
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let mut builder = PolicyBuilder::new();
        for row in tenant_rows {
            let tid: String = row.try_get("tenant_id").map_err(map_pg_err)?;
            let rev: i64 = row.try_get("revision").map_err(map_pg_err)?;
            builder.tenant(tid, rev);
        }

        let role_rows = sqlx::query(
            "SELECT r.tenant_id, r.id::text AS id, r.name, p.kind_pattern, p.action
             FROM latchkey.roles r
             LEFT JOIN latchkey.role_permissions p ON p.role_id = r.id
             WHERE NOT r.builtin AND r.tenant_id IS NOT NULL
             ORDER BY r.tenant_id, r.id, p.kind_pattern, p.action",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        for row in role_rows {
            let tid: String = row.try_get("tenant_id").map_err(map_pg_err)?;
            let id: String = row.try_get("id").map_err(map_pg_err)?;
            let name: String = row.try_get("name").map_err(map_pg_err)?;
            let kp: Option<String> = row.try_get("kind_pattern").map_err(map_pg_err)?;
            let act: Option<String> = row.try_get("action").map_err(map_pg_err)?;
            if !builder
                .tenants
                .get(&tid)
                .is_some_and(|t| t.roles.contains_key(&id))
            {
                builder.role(&tid, &id, &name);
            }
            if let (Some(k), Some(a)) = (kp.as_deref(), act.as_deref()) {
                builder.permission(&id, k, a);
            }
        }

        let subj_rows = sqlx::query("SELECT tenant_id, type, id, active FROM latchkey.subjects")
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        for row in subj_rows {
            let tid: String = row.try_get("tenant_id").map_err(map_pg_err)?;
            let stype: String = row.try_get("type").map_err(map_pg_err)?;
            let sid: String = row.try_get("id").map_err(map_pg_err)?;
            let active: bool = row.try_get("active").map_err(map_pg_err)?;
            builder.subject(&tid, &stype, &sid, active);
        }

        let grp_rows = sqlx::query(
            "SELECT tenant_id, id::text AS id, name, source FROM latchkey.groups WHERE deleted_at IS NULL",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        for row in grp_rows {
            let tid: String = row.try_get("tenant_id").map_err(map_pg_err)?;
            let gid: String = row.try_get("id").map_err(map_pg_err)?;
            let name: String = row.try_get("name").map_err(map_pg_err)?;
            let source: String = row.try_get("source").map_err(map_pg_err)?;
            builder.group(
                &tid,
                &gid,
                &name,
                GroupSource::parse(&source) == GroupSource::Builtin,
            );
        }

        let gm_rows = sqlx::query(
            "SELECT gm.tenant_id, gm.group_id::text AS group_id, gm.subject_type, gm.subject_id
             FROM latchkey.group_members gm
             JOIN latchkey.groups g ON g.tenant_id = gm.tenant_id AND g.id = gm.group_id
             WHERE g.deleted_at IS NULL",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        for row in gm_rows {
            let tid: String = row.try_get("tenant_id").map_err(map_pg_err)?;
            let gid: String = row.try_get("group_id").map_err(map_pg_err)?;
            let stype: String = row.try_get("subject_type").map_err(map_pg_err)?;
            let sid: String = row.try_get("subject_id").map_err(map_pg_err)?;
            builder.member(&tid, &gid, &stype, &sid);
        }

        let bind_rows = sqlx::query(
            "SELECT tenant_id, id::text AS id, role_id::text AS role_id, member_type, member_id,
                    coalesce(kind, '') AS kind, coalesce(resource_id, '') AS resource_id
             FROM latchkey.bindings",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        for row in bind_rows {
            let tid: String = row.try_get("tenant_id").map_err(map_pg_err)?;
            let bid: String = row.try_get("id").map_err(map_pg_err)?;
            let rid: String = row.try_get("role_id").map_err(map_pg_err)?;
            let mtype: String = row.try_get("member_type").map_err(map_pg_err)?;
            let mid: String = row.try_get("member_id").map_err(map_pg_err)?;
            let kind: String = row.try_get("kind").map_err(map_pg_err)?;
            let res_id: String = row.try_get("resource_id").map_err(map_pg_err)?;
            builder.binding(&tid, &bid, &rid, &mtype, &mid, &kind, &res_id);
        }
        tx.commit().await.map_err(map_pg_err)?;

        Ok(Snapshot {
            instance_revision: inst_rev,
            kinds,
            tenants: builder.tenants,
        })
    }

    pub async fn read_tenant(&self, tenant_id: &str) -> Result<Tenant, DatastoreError> {
        if !valid_tenant_id(tenant_id) {
            return Err(DatastoreError::TenantNotProvisioned(format!(
                "{tenant_id:?}"
            )));
        }
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;

        let rev: Option<i64> = sqlx::query_scalar(
            "SELECT revision FROM latchkey.access_revision WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(rev) = rev else {
            return Err(DatastoreError::TenantNotProvisioned(tenant_id.to_string()));
        };
        let mut b = PolicyBuilder::new();
        b.tenant(tenant_id, rev);

        let role_rows = sqlx::query(
            "SELECT r.id::text AS id, r.name, p.kind_pattern, p.action
             FROM latchkey.roles r
             LEFT JOIN latchkey.role_permissions p ON p.role_id = r.id
             WHERE r.tenant_id = $1 AND NOT r.builtin
             ORDER BY r.id, p.kind_pattern, p.action",
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        for row in role_rows {
            let id: String = row.try_get("id").map_err(map_pg_err)?;
            let name: String = row.try_get("name").map_err(map_pg_err)?;
            let kp: Option<String> = row.try_get("kind_pattern").map_err(map_pg_err)?;
            let act: Option<String> = row.try_get("action").map_err(map_pg_err)?;
            if !b
                .tenants
                .get(tenant_id)
                .is_some_and(|t| t.roles.contains_key(&id))
            {
                b.role(tenant_id, &id, &name);
            }
            if let (Some(k), Some(a)) = (kp.as_deref(), act.as_deref()) {
                b.permission(&id, k, a);
            }
        }

        let subj_rows =
            sqlx::query("SELECT type, id, active FROM latchkey.subjects WHERE tenant_id = $1")
                .bind(tenant_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(map_pg_err)?;
        for row in subj_rows {
            let stype: String = row.try_get("type").map_err(map_pg_err)?;
            let sid: String = row.try_get("id").map_err(map_pg_err)?;
            let active: bool = row.try_get("active").map_err(map_pg_err)?;
            b.subject(tenant_id, &stype, &sid, active);
        }

        let grp_rows = sqlx::query(
            "SELECT id::text AS id, name, source FROM latchkey.groups WHERE tenant_id = $1 AND deleted_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        for row in grp_rows {
            let gid: String = row.try_get("id").map_err(map_pg_err)?;
            let name: String = row.try_get("name").map_err(map_pg_err)?;
            let source: String = row.try_get("source").map_err(map_pg_err)?;
            b.group(
                tenant_id,
                &gid,
                &name,
                GroupSource::parse(&source) == GroupSource::Builtin,
            );
        }

        let gm_rows = sqlx::query(
            "SELECT gm.group_id::text AS group_id, gm.subject_type, gm.subject_id
             FROM latchkey.group_members gm
             JOIN latchkey.groups g ON g.tenant_id = gm.tenant_id AND g.id = gm.group_id
             WHERE gm.tenant_id = $1 AND g.deleted_at IS NULL",
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        for row in gm_rows {
            let gid: String = row.try_get("group_id").map_err(map_pg_err)?;
            let stype: String = row.try_get("subject_type").map_err(map_pg_err)?;
            let sid: String = row.try_get("subject_id").map_err(map_pg_err)?;
            b.member(tenant_id, &gid, &stype, &sid);
        }

        let bind_rows = sqlx::query(
            "SELECT id::text AS id, role_id::text AS role_id, member_type, member_id,
                    coalesce(kind, '') AS kind, coalesce(resource_id, '') AS resource_id
             FROM latchkey.bindings
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        for row in bind_rows {
            let bid: String = row.try_get("id").map_err(map_pg_err)?;
            let rid: String = row.try_get("role_id").map_err(map_pg_err)?;
            let mtype: String = row.try_get("member_type").map_err(map_pg_err)?;
            let mid: String = row.try_get("member_id").map_err(map_pg_err)?;
            let kind: String = row.try_get("kind").map_err(map_pg_err)?;
            let res_id: String = row.try_get("resource_id").map_err(map_pg_err)?;
            b.binding(tenant_id, &bid, &rid, &mtype, &mid, &kind, &res_id);
        }
        tx.commit().await.map_err(map_pg_err)?;
        b.tenants
            .remove(tenant_id)
            .ok_or_else(|| DatastoreError::TenantNotProvisioned(tenant_id.to_string()))
    }

    pub async fn read_kinds(&self) -> Result<(HashMap<String, EngineKind>, u64), DatastoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let rev = Self::query_instance_revision(&mut tx).await?;
        let kinds = Self::query_kinds(&mut tx).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok((kinds, rev))
    }

    pub async fn list_revisions(&self) -> Result<(HashMap<String, u64>, u64), DatastoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let inst_rev = Self::query_instance_revision(&mut tx).await?;
        let rows = sqlx::query("SELECT tenant_id, revision FROM latchkey.access_revision")
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let mut revs = HashMap::with_capacity(rows.len());
        for row in rows {
            let tid: String = row.try_get("tenant_id").map_err(map_pg_err)?;
            let r: i64 = row.try_get("revision").map_err(map_pg_err)?;
            revs.insert(tid, to_revision(r));
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok((revs, inst_rev))
    }

    pub async fn list_domains(&self) -> Result<(Vec<Domain>, u64), DatastoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let inst_rev = Self::query_instance_revision(&mut tx).await?;
        let rows = sqlx::query(
            "SELECT name, coalesce(display_name, '') AS display_name, coalesce(logo_url, '') AS logo_url
             FROM latchkey.domains
             ORDER BY name",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(Domain {
                name: row.try_get("name").map_err(map_pg_err)?,
                display_name: row.try_get("display_name").map_err(map_pg_err)?,
                logo_url: row.try_get("logo_url").map_err(map_pg_err)?,
            });
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok((out, inst_rev))
    }

    pub async fn domain_owners(
        &self,
    ) -> Result<(HashMap<String, EngineSubject>, u64), DatastoreError> {
        let mut tx = self.pool.begin().await.map_err(map_pg_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let inst_rev = Self::query_instance_revision(&mut tx).await?;
        let rows = sqlx::query("SELECT name, owner_type, owner_id FROM latchkey.domains")
            .fetch_all(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let name: String = row.try_get("name").map_err(map_pg_err)?;
            let otype: String = row.try_get("owner_type").map_err(map_pg_err)?;
            let oid: String = row.try_get("owner_id").map_err(map_pg_err)?;
            out.insert(
                name,
                EngineSubject {
                    r#type: SubjectType::parse(&otype).unwrap_or(SubjectType::Service),
                    id: oid,
                },
            );
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok((out, inst_rev))
    }

    async fn query_instance_revision(
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<u64, DatastoreError> {
        let r: i64 =
            sqlx::query_scalar("SELECT revision FROM latchkey.instance_revision WHERE id = 1")
                .fetch_one(&mut **tx)
                .await
                .map_err(map_pg_err)?;
        Ok(to_revision(r))
    }

    async fn query_kinds(
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<HashMap<String, EngineKind>, DatastoreError> {
        let rows = sqlx::query(
            "SELECT name, actions, admin_only, resource_scoped,
                    coalesce(parent_kind, '') AS parent_kind,
                    retired_at IS NOT NULL AS retired,
                    coalesce(display_name, '') AS display_name
             FROM latchkey.kinds",
        )
        .fetch_all(&mut **tx)
        .await
        .map_err(map_pg_err)?;
        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let name: String = row.try_get("name").map_err(map_pg_err)?;
            let action_names: Vec<String> = row.try_get("actions").map_err(map_pg_err)?;
            let mut actions: Vec<Action> = action_names
                .iter()
                .filter_map(|s| Action::parse(s))
                .collect();
            actions.sort();
            out.insert(
                name.clone(),
                EngineKind {
                    name,
                    actions,
                    admin_only: row.try_get("admin_only").map_err(map_pg_err)?,
                    resource_scoped: row.try_get("resource_scoped").map_err(map_pg_err)?,
                    parent_kind: row.try_get("parent_kind").map_err(map_pg_err)?,
                    retired: row.try_get("retired").map_err(map_pg_err)?,
                    display_name: row.try_get("display_name").map_err(map_pg_err)?,
                },
            );
        }
        Ok(out)
    }

    // ========================================================================
    // Store Read & Write Operations
    // ========================================================================

    pub async fn ensure_tenant(
        &self,
        tenant_id: &str,
        first_admin: Option<&EngineSubject>,
        actor: &Actor,
    ) -> Result<(bool, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let admin = first_admin.cloned();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move { tx_ensure_tenant(q, &tid, admin.as_ref(), &act).await })
        })
        .await
    }

    pub async fn ensure_admin(
        &self,
        tenant_id: &str,
        admin: &EngineSubject,
        actor: &Actor,
    ) -> Result<(bool, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let adm = admin.clone();
        let act = actor.clone();
        self.run_tx(move |q| Box::pin(async move { tx_ensure_admin(q, &tid, &adm, &act).await }))
            .await
    }

    pub async fn save_jit_subject(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
    ) -> Result<bool, DatastoreError> {
        let tid = tenant_id.to_string();
        let subj = s.clone();
        self.run_tx(move |q| Box::pin(async move { tx_save_jit_subject(q, &tid, &subj).await }))
            .await
    }

    pub async fn is_admin(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
    ) -> Result<(bool, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let subj = s.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = check_provisioned_tenant_read(q, &tid).await?;
                let ok = q.is_admin(&tid, &subj).await?;
                Ok((ok, rev))
            })
        })
        .await
    }

    pub async fn has_admin(&self, tenant_id: &str) -> Result<(bool, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = check_provisioned_tenant_read(q, &tid).await?;
                let ok = q.has_admin(&tid).await?;
                Ok((ok, rev))
            })
        })
        .await
    }

    pub async fn create_role(
        &self,
        tenant_id: &str,
        spec: &RoleSpec,
        actor: &Actor,
    ) -> Result<(Role, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let sp = spec.clone();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                let r = op_create_role(q, &tid, &sp, &act, &mut changes).await?;
                let new_rev = finish_tenant_write(q, &tid, rev, &act, changes).await?;
                Ok((r, new_rev))
            })
        })
        .await
    }

    pub async fn update_role(
        &self,
        tenant_id: &str,
        name: &str,
        spec: &RoleSpec,
        etag: &str,
        actor: &Actor,
    ) -> Result<(Role, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let nm = name.to_string();
        let sp = spec.clone();
        let et = etag.to_string();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                let r = op_update_role(q, &tid, &nm, &sp, &et, &mut changes).await?;
                let new_rev = finish_tenant_write(q, &tid, rev, &act, changes).await?;
                Ok((r, new_rev))
            })
        })
        .await
    }

    pub async fn delete_role(
        &self,
        tenant_id: &str,
        name: &str,
        actor: &Actor,
    ) -> Result<u64, DatastoreError> {
        let tid = tenant_id.to_string();
        let nm = name.to_string();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                op_delete_role(q, &tid, &nm, &mut changes).await?;
                finish_tenant_write(q, &tid, rev, &act, changes).await
            })
        })
        .await
    }

    pub async fn get_role(
        &self,
        tenant_id: &str,
        name: &str,
    ) -> Result<(Role, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let nm = name.to_string();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = check_provisioned_tenant_read(q, &tid).await?;
                let r = read_get_role(q, &tid, &nm).await?;
                Ok((r, rev))
            })
        })
        .await
    }

    pub async fn list_roles(
        &self,
        tenant_id: &str,
        p: Page,
    ) -> Result<(Vec<Role>, usize, u64), DatastoreError> {
        p.validate()?;
        let tid = tenant_id.to_string();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = check_provisioned_tenant_read(q, &tid).await?;
                let (items, total) = q.list_roles(&tid, p).await?;
                Ok((items, total, rev))
            })
        })
        .await
    }

    pub async fn create_binding(
        &self,
        tenant_id: &str,
        spec: &BindingSpec,
        actor: &Actor,
    ) -> Result<(Binding, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let sp = spec.clone();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                let b = op_create_binding(q, &tid, &sp, &act, &mut changes).await?;
                let new_rev = finish_tenant_write(q, &tid, rev, &act, changes).await?;
                Ok((b, new_rev))
            })
        })
        .await
    }

    pub async fn delete_binding(
        &self,
        tenant_id: &str,
        binding_id: &str,
        actor: &Actor,
    ) -> Result<u64, DatastoreError> {
        let tid = tenant_id.to_string();
        let bid = binding_id.to_string();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                op_delete_binding(q, &tid, &bid, &mut changes).await?;
                if !q.has_admin(&tid).await? {
                    return Err(DatastoreError::LastAdmin(format!(
                        "deleting binding {bid} would leave tenant {tid} with no Admin"
                    )));
                }
                finish_tenant_write(q, &tid, rev, &act, changes).await
            })
        })
        .await
    }

    pub async fn purge_resource(
        &self,
        tenant_id: &str,
        owner: &EngineSubject,
        kind: &str,
        resource_id: &str,
        actor: &Actor,
    ) -> Result<(usize, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let own = owner.clone();
        let k = kind.to_string();
        let rid = resource_id.to_string();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                let n = op_purge_resource(q, &tid, &own, &k, &rid, &mut changes).await?;
                let new_rev = finish_tenant_write(q, &tid, rev, &act, changes).await?;
                Ok((n, new_rev))
            })
        })
        .await
    }

    pub async fn list_bindings(
        &self,
        tenant_id: &str,
        f: &BindingFilter,
        p: Page,
    ) -> Result<(Vec<Binding>, usize, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let filter = f.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = check_provisioned_tenant_read(q, &tid).await?;
                let (items, total) = read_list_bindings(q, &tid, &filter, p).await?;
                Ok((items, total, rev))
            })
        })
        .await
    }

    pub async fn create_group(
        &self,
        tenant_id: &str,
        name: &str,
        actor: &Actor,
    ) -> Result<(Group, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let nm = name.to_string();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                let g = op_create_group(q, &tid, &nm, &mut changes).await?;
                let new_rev = finish_tenant_write(q, &tid, rev, &act, changes).await?;
                Ok((g, new_rev))
            })
        })
        .await
    }

    pub async fn rename_group(
        &self,
        tenant_id: &str,
        group_id: &str,
        name: &str,
        actor: &Actor,
    ) -> Result<(Group, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let gid = group_id.to_string();
        let nm = name.to_string();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                let g = op_rename_group(q, &tid, &gid, &nm, &mut changes).await?;
                let new_rev = finish_tenant_write(q, &tid, rev, &act, changes).await?;
                Ok((g, new_rev))
            })
        })
        .await
    }

    pub async fn delete_group(
        &self,
        tenant_id: &str,
        group_id: &str,
        actor: &Actor,
    ) -> Result<u64, DatastoreError> {
        let tid = tenant_id.to_string();
        let gid = group_id.to_string();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                op_delete_group(q, &tid, &gid, &mut changes).await?;
                finish_tenant_write(q, &tid, rev, &act, changes).await
            })
        })
        .await
    }

    pub async fn list_groups(
        &self,
        tenant_id: &str,
        search: &str,
        p: Page,
    ) -> Result<(Vec<Group>, usize, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let srch = search.to_string();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = check_provisioned_tenant_read(q, &tid).await?;
                let (items, total) = read_list_groups(q, &tid, &srch, p).await?;
                Ok((items, total, rev))
            })
        })
        .await
    }

    pub async fn add_members(
        &self,
        tenant_id: &str,
        group_id: &str,
        subjects: &[EngineSubject],
        actor: &Actor,
    ) -> Result<u64, DatastoreError> {
        let tid = tenant_id.to_string();
        let gid = group_id.to_string();
        let subjs = subjects.to_vec();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                op_add_members(q, &tid, &gid, &subjs, &mut changes).await?;
                finish_tenant_write(q, &tid, rev, &act, changes).await
            })
        })
        .await
    }

    pub async fn remove_members(
        &self,
        tenant_id: &str,
        group_id: &str,
        subjects: &[EngineSubject],
        actor: &Actor,
    ) -> Result<u64, DatastoreError> {
        let tid = tenant_id.to_string();
        let gid = group_id.to_string();
        let subjs = subjects.to_vec();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                op_remove_members(q, &tid, &gid, &subjs, &mut changes).await?;
                if !q.has_admin(&tid).await? {
                    return Err(DatastoreError::LastAdmin(format!(
                        "removing members from group {gid} would leave tenant {tid} with no Admin"
                    )));
                }
                finish_tenant_write(q, &tid, rev, &act, changes).await
            })
        })
        .await
    }

    pub async fn list_members(
        &self,
        tenant_id: &str,
        group_id: &str,
        p: Page,
    ) -> Result<(Vec<EngineSubject>, usize, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let gid = group_id.to_string();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = check_provisioned_tenant_read(q, &tid).await?;
                let (items, total) = read_list_members(q, &tid, &gid, p).await?;
                Ok((items, total, rev))
            })
        })
        .await
    }

    pub async fn add_subject(
        &self,
        tenant_id: &str,
        spec: &SubjectSpec,
        actor: &Actor,
    ) -> Result<(Subject, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let sp = spec.clone();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                let s = op_add_subject(q, &tid, &sp, &mut changes).await?;
                let new_rev = finish_tenant_write(q, &tid, rev, &act, changes).await?;
                Ok((s, new_rev))
            })
        })
        .await
    }

    pub async fn set_subject_active(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
        active: bool,
        actor: &Actor,
    ) -> Result<(Subject, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let subj = s.clone();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                let out = op_set_subject_active(q, &tid, &subj, active, &mut changes).await?;
                if !active && !q.has_admin(&tid).await? {
                    return Err(DatastoreError::LastAdmin(format!(
                        "deactivating {subj} would leave tenant {tid} with no Admin"
                    )));
                }
                let new_rev = finish_tenant_write(q, &tid, rev, &act, changes).await?;
                Ok((out, new_rev))
            })
        })
        .await
    }

    pub async fn update_subject(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
        display_name: Option<&str>,
        email: Option<&str>,
        actor: &Actor,
    ) -> Result<(Subject, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let subj = s.clone();
        let dn = display_name.map(str::to_string);
        let em = email.map(str::to_string);
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = lock_provisioned_tenant(q, &tid).await?;
                let mut changes = Vec::new();
                let out =
                    op_update_subject(q, &tid, &subj, dn.as_deref(), em.as_deref(), &mut changes)
                        .await?;
                let new_rev = finish_tenant_write(q, &tid, rev, &act, changes).await?;
                Ok((out, new_rev))
            })
        })
        .await
    }

    pub async fn get_subject(
        &self,
        tenant_id: &str,
        s: &EngineSubject,
    ) -> Result<(Subject, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let subj = s.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = check_provisioned_tenant_read(q, &tid).await?;
                let out = read_get_subject(q, &tid, &subj).await?;
                Ok((out, rev))
            })
        })
        .await
    }

    pub async fn list_subjects(
        &self,
        tenant_id: &str,
        search: &str,
        p: Page,
    ) -> Result<(Vec<Subject>, usize, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let srch = search.to_string();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = check_provisioned_tenant_read(q, &tid).await?;
                let (items, total) = read_list_subjects(q, &tid, &srch, p).await?;
                Ok((items, total, rev))
            })
        })
        .await
    }

    pub async fn list_audit(
        &self,
        tenant_id: &str,
        f: &AuditFilter,
        p: Page,
    ) -> Result<(Vec<AuditEntry>, usize), DatastoreError> {
        p.validate()?;
        let tid = tenant_id.to_string();
        let filter = f.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                check_provisioned_tenant_read(q, &tid).await?;
                q.list_tenant_audit(&tid, &filter, p).await
            })
        })
        .await
    }

    pub async fn list_instance_audit(
        &self,
        f: &AuditFilter,
        p: Page,
    ) -> Result<(Vec<AuditEntry>, usize), DatastoreError> {
        p.validate()?;
        let filter = f.clone();
        self.run_tx(move |q| Box::pin(async move { q.list_instance_audit(&filter, p).await }))
            .await
    }

    pub async fn set_domain_owners(
        &self,
        owners: &BTreeMap<String, EngineSubject>,
        actor: &Actor,
    ) -> Result<u64, DatastoreError> {
        self.set_domain_owners_and_db_roles(owners, &BTreeMap::new(), actor)
            .await
    }

    pub async fn set_domain_owners_and_db_roles(
        &self,
        owners: &BTreeMap<String, EngineSubject>,
        db_roles: &BTreeMap<String, String>,
        actor: &Actor,
    ) -> Result<u64, DatastoreError> {
        let own = owners.clone();
        let roles = db_roles.clone();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = q.lock_instance().await?;
                let mut changes = Vec::new();
                op_set_domain_owners_and_db_roles(q, &own, &roles, &mut changes).await?;
                finish_instance_write(q, rev, &act, changes).await
            })
        })
        .await
    }

    pub async fn set_domain_db_role(
        &self,
        domain: &str,
        role: &str,
        actor: &Actor,
    ) -> Result<u64, DatastoreError> {
        let dom = domain.to_string();
        let rl = role.to_string();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = q.lock_instance().await?;
                let mut changes = Vec::new();
                op_set_domain_db_role(q, &dom, &rl, &mut changes).await?;
                finish_instance_write(q, rev, &act, changes).await
            })
        })
        .await
    }

    pub async fn register_domain(
        &self,
        d: &DomainSpec,
        actor: &Actor,
    ) -> Result<RegisterDomainOutcome, DatastoreError> {
        let spec = d.clone();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = q.lock_instance().await?;
                let mut changes = Vec::new();
                let (changed, newest_version) = op_register_domain(q, &spec, &mut changes).await?;
                let changes_copy = changes.clone();
                let instance_revision = finish_instance_write(q, rev, &act, changes).await?;
                Ok(RegisterDomainOutcome {
                    changed,
                    newest_version,
                    instance_revision,
                    changes: changes_copy,
                })
            })
        })
        .await
    }

    pub async fn set_kind_retired(
        &self,
        kind: &str,
        retired: bool,
        actor: &Actor,
    ) -> Result<u64, DatastoreError> {
        let k = kind.to_string();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                let rev = q.lock_instance().await?;
                let mut changes = Vec::new();
                op_set_kind_retired_by_name(q, &k, retired, &mut changes).await?;
                finish_instance_write(q, rev, &act, changes).await
            })
        })
        .await
    }

    pub async fn apply_directory_changes(
        &self,
        tenant_id: &str,
        changes: &[DirectoryChange],
        actor: &Actor,
    ) -> Result<(u32, u32, u32, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let ch = changes.to_vec();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move { op_apply_directory_changes(q, &tid, &ch, &act).await })
        })
        .await
    }

    pub async fn replace_directory_group_members(
        &self,
        tenant_id: &str,
        group_external_id: &str,
        subjects: &[EngineSubject],
        source_version: i64,
        actor: &Actor,
    ) -> Result<(u32, u32, bool, u64), DatastoreError> {
        let tid = tenant_id.to_string();
        let ext = group_external_id.to_string();
        let subjs = subjects.to_vec();
        let act = actor.clone();
        self.run_tx(move |q| {
            Box::pin(async move {
                op_replace_directory_group_members(q, &tid, &ext, &subjs, source_version, &act)
                    .await
            })
        })
        .await
    }
}

#[async_trait]
impl SnapshotReader for PostgresStore {
    async fn load_snapshot(&self) -> Result<Snapshot, SnapshotError> {
        PostgresStore::read_all(self).await.map_err(Into::into)
    }

    async fn load_tenant(&self, tenant_id: &str) -> Result<Tenant, SnapshotError> {
        PostgresStore::read_tenant(self, tenant_id)
            .await
            .map_err(Into::into)
    }

    async fn load_kinds(&self) -> Result<(HashMap<String, EngineKind>, u64), SnapshotError> {
        PostgresStore::read_kinds(self).await.map_err(Into::into)
    }

    async fn revisions(
        &self,
        _tenant_ids: &[String],
    ) -> Result<latchkey_engine::Revisions, SnapshotError> {
        let (tenants, instance) = PostgresStore::list_revisions(self)
            .await
            .map_err(SnapshotError::from)?;
        Ok(latchkey_engine::Revisions { tenants, instance })
    }
}

struct PostgresTxQueries<'c> {
    tx: Transaction<'c, Postgres>,
    notifications: Vec<Notification>,
}

fn parse_uuid(s: &str) -> Result<Uuid, DatastoreError> {
    Uuid::parse_str(s).map_err(|e| DatastoreError::Invalid(format!("uuid {s:?}: {e}")))
}

#[async_trait]
impl Queries for PostgresTxQueries<'_> {
    async fn lock_tenant(&mut self, tenant: &str) -> Result<Option<i64>, DatastoreError> {
        sqlx::query_scalar(
            "SELECT revision FROM latchkey.access_revision WHERE tenant_id = $1 FOR UPDATE",
        )
        .bind(tenant)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn bump_tenant(&mut self, tenant: &str) -> Result<i64, DatastoreError> {
        sqlx::query_scalar(
            "UPDATE latchkey.access_revision SET revision = revision + 1 WHERE tenant_id = $1 RETURNING revision",
        )
        .bind(tenant)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn insert_tenant(&mut self, tenant: &str) -> Result<bool, DatastoreError> {
        let res = sqlx::query(
            "INSERT INTO latchkey.access_revision (tenant_id) VALUES ($1) ON CONFLICT (tenant_id) DO NOTHING",
        )
        .bind(tenant)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn lock_instance(&mut self) -> Result<i64, DatastoreError> {
        sqlx::query_scalar(
            "SELECT revision FROM latchkey.instance_revision WHERE id = 1 FOR UPDATE",
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn bump_instance(&mut self) -> Result<i64, DatastoreError> {
        sqlx::query_scalar(
            "UPDATE latchkey.instance_revision SET revision = revision + 1 WHERE id = 1 RETURNING revision",
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn insert_audits(&mut self, entries: &[AuditInsert]) -> Result<(), DatastoreError> {
        for e in entries {
            let tenant_id = if e.tenant_id.is_empty() {
                None
            } else {
                Some(e.tenant_id.as_str())
            };
            let impersonator = if e.impersonator.is_empty() {
                None
            } else {
                Some(e.impersonator.as_str())
            };
            let before = e
                .before
                .as_ref()
                .map(|b| String::from_utf8_lossy(b).into_owned());
            let after = e
                .after
                .as_ref()
                .map(|a| String::from_utf8_lossy(a).into_owned());
            sqlx::query(
                "INSERT INTO latchkey.audit_log (tenant_id, revision, actor, impersonator, operation, before, after)
                 VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb)",
            )
            .bind(tenant_id)
            .bind(e.revision)
            .bind(&e.actor)
            .bind(impersonator)
            .bind(&e.operation)
            .bind(before)
            .bind(after)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        }
        Ok(())
    }

    async fn notify(&mut self, payload: &str) -> Result<(), DatastoreError> {
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(NOTIFY_CHANNEL)
            .bind(payload)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        if let Some(n) = parse_pg_notification(payload) {
            self.notifications.push(n);
        }
        Ok(())
    }

    async fn get_domain(&mut self, name: &str) -> Result<Option<StoredDomain>, DatastoreError> {
        let row = sqlx::query(
            "SELECT owner_type, owner_id, coalesce(newest_version, '') AS newest_version,
                    coalesce(db_role, '') AS db_role, coalesce(display_name, '') AS display_name,
                    coalesce(logo_url, '') AS logo_url
             FROM latchkey.domains
             WHERE name = $1",
        )
        .bind(name)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let otype: String = row.try_get("owner_type").map_err(map_pg_err)?;
        let oid: String = row.try_get("owner_id").map_err(map_pg_err)?;
        Ok(Some(StoredDomain {
            name: name.to_string(),
            owner: EngineSubject {
                r#type: SubjectType::parse(&otype).unwrap_or(SubjectType::Service),
                id: oid,
            },
            newest_version: row.try_get("newest_version").map_err(map_pg_err)?,
            db_role: row.try_get("db_role").map_err(map_pg_err)?,
            display_name: row.try_get("display_name").map_err(map_pg_err)?,
            logo_url: row.try_get("logo_url").map_err(map_pg_err)?,
        }))
    }

    async fn upsert_domain_owner(
        &mut self,
        name: &str,
        owner: &EngineSubject,
    ) -> Result<(), DatastoreError> {
        sqlx::query(
            "INSERT INTO latchkey.domains (name, owner_type, owner_id)
             VALUES ($1, $2, $3)
             ON CONFLICT (name) DO UPDATE SET owner_type = EXCLUDED.owner_type, owner_id = EXCLUDED.owner_id",
        )
        .bind(name)
        .bind(owner.r#type.as_str())
        .bind(&owner.id)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn set_domain_db_role(&mut self, name: &str, role: &str) -> Result<(), DatastoreError> {
        let role_opt = if role.is_empty() { None } else { Some(role) };
        sqlx::query("UPDATE latchkey.domains SET db_role = $1 WHERE name = $2")
            .bind(role_opt)
            .bind(name)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn domain_with_db_role(&mut self, role: &str) -> Result<Option<String>, DatastoreError> {
        sqlx::query_scalar("SELECT name FROM latchkey.domains WHERE db_role = $1")
            .bind(role)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_pg_err)
    }

    async fn set_domain_version(
        &mut self,
        name: &str,
        version: &str,
    ) -> Result<(), DatastoreError> {
        sqlx::query("UPDATE latchkey.domains SET newest_version = $1 WHERE name = $2")
            .bind(version)
            .bind(name)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn set_domain_display(
        &mut self,
        name: &str,
        display_name: &str,
        logo_url: &str,
    ) -> Result<(), DatastoreError> {
        let dn = if display_name.is_empty() {
            None
        } else {
            Some(display_name)
        };
        let lu = if logo_url.is_empty() {
            None
        } else {
            Some(logo_url)
        };
        sqlx::query("UPDATE latchkey.domains SET display_name = $1, logo_url = $2 WHERE name = $3")
            .bind(dn)
            .bind(lu)
            .bind(name)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_kind(&mut self, name: &str) -> Result<Option<EngineKind>, DatastoreError> {
        let row = sqlx::query(
            "SELECT actions, admin_only, resource_scoped,
                    coalesce(parent_kind, '') AS parent_kind,
                    retired_at IS NOT NULL AS retired,
                    coalesce(display_name, '') AS display_name
             FROM latchkey.kinds
             WHERE name = $1",
        )
        .bind(name)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let action_names: Vec<String> = row.try_get("actions").map_err(map_pg_err)?;
        let mut actions: Vec<Action> = action_names
            .iter()
            .filter_map(|s| Action::parse(s))
            .collect();
        actions.sort();
        Ok(Some(EngineKind {
            name: name.to_string(),
            actions,
            admin_only: row.try_get("admin_only").map_err(map_pg_err)?,
            resource_scoped: row.try_get("resource_scoped").map_err(map_pg_err)?,
            parent_kind: row.try_get("parent_kind").map_err(map_pg_err)?,
            retired: row.try_get("retired").map_err(map_pg_err)?,
            display_name: row.try_get("display_name").map_err(map_pg_err)?,
        }))
    }

    async fn upsert_kind(&mut self, domain: &str, k: &EngineKind) -> Result<(), DatastoreError> {
        let actions_str: Vec<String> = k.actions.iter().map(|a| a.as_str().to_string()).collect();
        let parent_opt = if k.parent_kind.is_empty() {
            None
        } else {
            Some(k.parent_kind.as_str())
        };
        let dn_opt = if k.display_name.is_empty() {
            None
        } else {
            Some(k.display_name.as_str())
        };
        sqlx::query(
            "INSERT INTO latchkey.kinds (name, domain, actions, admin_only, resource_scoped, parent_kind, display_name)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (name) DO UPDATE SET
                 actions = EXCLUDED.actions,
                 admin_only = EXCLUDED.admin_only,
                 resource_scoped = EXCLUDED.resource_scoped,
                 parent_kind = EXCLUDED.parent_kind,
                 display_name = EXCLUDED.display_name",
        )
        .bind(&k.name)
        .bind(domain)
        .bind(actions_str)
        .bind(k.admin_only)
        .bind(k.resource_scoped)
        .bind(parent_opt)
        .bind(dn_opt)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn set_kind_retired(&mut self, name: &str, retired: bool) -> Result<(), DatastoreError> {
        let sql = if retired {
            "UPDATE latchkey.kinds SET retired_at = coalesce(retired_at, now()) WHERE name = $1"
        } else {
            "UPDATE latchkey.kinds SET retired_at = NULL WHERE name = $1"
        };
        sqlx::query(sql)
            .bind(name)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn action_in_use(&mut self, kind: &str, action: Action) -> Result<bool, DatastoreError> {
        let domain = kind.split_once('.').map_or(kind, |(d, _)| d);
        let wildcard = format!("{domain}.*");
        sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM latchkey.role_permissions
                WHERE (kind_pattern = $1 OR kind_pattern = $2) AND action = $3
            )",
        )
        .bind(kind)
        .bind(wildcard)
        .bind(action.as_str())
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn kind_in_use(&mut self, kind: &str) -> Result<bool, DatastoreError> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM latchkey.bindings WHERE kind = $1)
                 OR EXISTS (SELECT 1 FROM latchkey.role_permissions WHERE kind_pattern = $1)",
        )
        .bind(kind)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn kind_has_bindings(&mut self, kind: &str) -> Result<bool, DatastoreError> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM latchkey.bindings WHERE kind = $1)")
            .bind(kind)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(map_pg_err)
    }

    async fn get_role(&mut self, tenant: &str, name: &str) -> Result<Option<Role>, DatastoreError> {
        let row = sqlx::query(
            "SELECT id::text AS id, name, coalesce(description, '') AS description
             FROM latchkey.roles
             WHERE (tenant_id = $1 OR tenant_id IS NULL) AND name = $2",
        )
        .bind(tenant)
        .bind(name)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: String = row.try_get("id").map_err(map_pg_err)?;
        let rname: String = row.try_get("name").map_err(map_pg_err)?;
        let description: String = row.try_get("description").map_err(map_pg_err)?;
        let role_uuid = parse_uuid(&id)?;
        let perm_rows = sqlx::query(
            "SELECT kind_pattern, action FROM latchkey.role_permissions WHERE role_id = $1 ORDER BY kind_pattern, action",
        )
        .bind(role_uuid)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        let mut permissions = Vec::with_capacity(perm_rows.len());
        for pr in perm_rows {
            let kp: String = pr.try_get("kind_pattern").map_err(map_pg_err)?;
            let act: String = pr.try_get("action").map_err(map_pg_err)?;
            if let Some(a) = Action::parse(&act) {
                permissions.push(Permission {
                    kind_pattern: kp,
                    action: a,
                });
            }
        }
        Ok(Some(Role {
            role: EngineRole {
                id,
                name: rname,
                permissions,
            },
            description,
        }))
    }

    async fn insert_role(
        &mut self,
        tenant: &str,
        role: &Role,
        created_by: &str,
    ) -> Result<(), DatastoreError> {
        let role_uuid = parse_uuid(&role.role.id)?;
        sqlx::query(
            "INSERT INTO latchkey.roles (id, tenant_id, name, builtin, description, created_by)
             VALUES ($1, $2, $3, false, $4, $5)",
        )
        .bind(role_uuid)
        .bind(tenant)
        .bind(&role.role.name)
        .bind(&role.description)
        .bind(created_by)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        for p in &role.role.permissions {
            sqlx::query(
                "INSERT INTO latchkey.role_permissions (role_id, kind_pattern, action) VALUES ($1, $2, $3)",
            )
            .bind(role_uuid)
            .bind(&p.kind_pattern)
            .bind(p.action.as_str())
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        }
        Ok(())
    }

    async fn replace_role(&mut self, tenant: &str, role: &Role) -> Result<(), DatastoreError> {
        let role_uuid = parse_uuid(&role.role.id)?;
        sqlx::query("UPDATE latchkey.roles SET description = $1 WHERE tenant_id = $2 AND id = $3")
            .bind(&role.description)
            .bind(tenant)
            .bind(role_uuid)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        sqlx::query("DELETE FROM latchkey.role_permissions WHERE role_id = $1")
            .bind(role_uuid)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        for p in &role.role.permissions {
            sqlx::query(
                "INSERT INTO latchkey.role_permissions (role_id, kind_pattern, action) VALUES ($1, $2, $3)",
            )
            .bind(role_uuid)
            .bind(&p.kind_pattern)
            .bind(p.action.as_str())
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        }
        Ok(())
    }

    async fn delete_role(&mut self, tenant: &str, id: &str) -> Result<(), DatastoreError> {
        let role_uuid = parse_uuid(id)?;
        sqlx::query("DELETE FROM latchkey.roles WHERE tenant_id = $1 AND id = $2")
            .bind(tenant)
            .bind(role_uuid)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn role_has_bindings(&mut self, tenant: &str, id: &str) -> Result<bool, DatastoreError> {
        let role_uuid = parse_uuid(id)?;
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM latchkey.bindings WHERE tenant_id = $1 AND role_id = $2)",
        )
        .bind(tenant)
        .bind(role_uuid)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn find_binding(
        &mut self,
        tenant: &str,
        b: &EngineBinding,
    ) -> Result<Option<Binding>, DatastoreError> {
        let role_uuid = parse_uuid(&b.role_id)?;
        let kind_opt = if b.kind.is_empty() {
            None
        } else {
            Some(b.kind.as_str())
        };
        let res_opt = if b.resource_id.is_empty() {
            None
        } else {
            Some(b.resource_id.as_str())
        };
        let row = sqlx::query(
            "SELECT id::text AS id, created_by, created_at
             FROM latchkey.bindings
             WHERE tenant_id = $1
               AND role_id = $2
               AND member_type = $3
               AND member_id = $4
               AND kind IS NOT DISTINCT FROM $5
               AND resource_id IS NOT DISTINCT FROM $6",
        )
        .bind(tenant)
        .bind(role_uuid)
        .bind(b.member_type.as_str())
        .bind(&b.member_id)
        .bind(kind_opt)
        .bind(res_opt)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: String = row.try_get("id").map_err(map_pg_err)?;
        let created_by: String = row.try_get("created_by").map_err(map_pg_err)?;
        let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
        let mut binding = b.clone();
        binding.id = id;
        Ok(Some(Binding {
            binding,
            role: String::new(),
            created_by,
            created_at,
        }))
    }

    async fn insert_binding(
        &mut self,
        tenant: &str,
        b: &EngineBinding,
        created_by: &str,
    ) -> Result<Binding, DatastoreError> {
        let id_uuid = parse_uuid(&b.id)?;
        let role_uuid = parse_uuid(&b.role_id)?;
        let kind_opt = if b.kind.is_empty() {
            None
        } else {
            Some(b.kind.as_str())
        };
        let res_opt = if b.resource_id.is_empty() {
            None
        } else {
            Some(b.resource_id.as_str())
        };
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO latchkey.bindings (id, tenant_id, role_id, member_type, member_id, kind, resource_id, created_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING created_at",
        )
        .bind(id_uuid)
        .bind(tenant)
        .bind(role_uuid)
        .bind(b.member_type.as_str())
        .bind(&b.member_id)
        .bind(kind_opt)
        .bind(res_opt)
        .bind(created_by)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(Binding {
            binding: b.clone(),
            role: String::new(),
            created_by: created_by.to_string(),
            created_at,
        })
    }

    async fn delete_binding(
        &mut self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<Binding>, DatastoreError> {
        let id_uuid = parse_uuid(id)?;
        let row = sqlx::query(
            "DELETE FROM latchkey.bindings
             WHERE tenant_id = $1 AND id = $2
             RETURNING role_id::text AS role_id, member_type, member_id,
                       coalesce(kind, '') AS kind, coalesce(resource_id, '') AS resource_id,
                       created_by, created_at",
        )
        .bind(tenant)
        .bind(id_uuid)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mtype: String = row.try_get("member_type").map_err(map_pg_err)?;
        Ok(Some(Binding {
            binding: EngineBinding {
                id: id.to_string(),
                role_id: row.try_get("role_id").map_err(map_pg_err)?,
                member_type: MemberType::parse(&mtype).unwrap_or(MemberType::User),
                member_id: row.try_get("member_id").map_err(map_pg_err)?,
                kind: row.try_get("kind").map_err(map_pg_err)?,
                resource_id: row.try_get("resource_id").map_err(map_pg_err)?,
            },
            role: String::new(),
            created_by: row.try_get("created_by").map_err(map_pg_err)?,
            created_at: row.try_get("created_at").map_err(map_pg_err)?,
        }))
    }

    async fn purge_resource(
        &mut self,
        tenant: &str,
        kind: &str,
        resource_id: &str,
    ) -> Result<i64, DatastoreError> {
        let res = sqlx::query(
            "DELETE FROM latchkey.bindings WHERE tenant_id = $1 AND kind = $2 AND resource_id = $3",
        )
        .bind(tenant)
        .bind(kind)
        .bind(resource_id)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() as i64)
    }

    async fn get_group(&mut self, tenant: &str, id: &str) -> Result<Option<Group>, DatastoreError> {
        let id_uuid = parse_uuid(id)?;
        let row = sqlx::query(
            "SELECT name, source, coalesce(external_id, '') AS external_id
             FROM latchkey.groups
             WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
        )
        .bind(tenant)
        .bind(id_uuid)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let name: String = row.try_get("name").map_err(map_pg_err)?;
        let source_str: String = row.try_get("source").map_err(map_pg_err)?;
        let source = GroupSource::parse(&source_str);
        Ok(Some(Group {
            group: EngineGroup {
                id: id.to_string(),
                name,
                builtin: source == GroupSource::Builtin,
            },
            source,
            external_id: row.try_get("external_id").map_err(map_pg_err)?,
        }))
    }

    async fn manual_group_named(
        &mut self,
        tenant: &str,
        name: &str,
    ) -> Result<bool, DatastoreError> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM latchkey.groups WHERE tenant_id = $1 AND source = 'manual' AND name = $2)",
        )
        .bind(tenant)
        .bind(name)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn insert_group(&mut self, tenant: &str, g: &Group) -> Result<(), DatastoreError> {
        let id_uuid = parse_uuid(&g.group.id)?;
        let ext_opt = if g.external_id.is_empty() {
            None
        } else {
            Some(g.external_id.as_str())
        };
        sqlx::query(
            "INSERT INTO latchkey.groups (tenant_id, id, name, source, external_id)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant)
        .bind(id_uuid)
        .bind(&g.group.name)
        .bind(g.source.as_str())
        .bind(ext_opt)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn rename_group(
        &mut self,
        tenant: &str,
        id: &str,
        name: &str,
    ) -> Result<(), DatastoreError> {
        let id_uuid = parse_uuid(id)?;
        sqlx::query("UPDATE latchkey.groups SET name = $1 WHERE tenant_id = $2 AND id = $3")
            .bind(name)
            .bind(tenant)
            .bind(id_uuid)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn delete_group(&mut self, tenant: &str, id: &str) -> Result<(), DatastoreError> {
        let id_uuid = parse_uuid(id)?;
        sqlx::query("DELETE FROM latchkey.groups WHERE tenant_id = $1 AND id = $2")
            .bind(tenant)
            .bind(id_uuid)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }

    async fn group_has_bindings(&mut self, tenant: &str, id: &str) -> Result<bool, DatastoreError> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM latchkey.bindings WHERE tenant_id = $1 AND member_type = 'group' AND member_id = $2)",
        )
        .bind(tenant)
        .bind(id)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn add_member(
        &mut self,
        tenant: &str,
        group_id: &str,
        s: &EngineSubject,
    ) -> Result<bool, DatastoreError> {
        let gid_uuid = parse_uuid(group_id)?;
        let res = sqlx::query(
            "INSERT INTO latchkey.group_members (tenant_id, group_id, subject_type, subject_id)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant)
        .bind(gid_uuid)
        .bind(s.r#type.as_str())
        .bind(&s.id)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn remove_member(
        &mut self,
        tenant: &str,
        group_id: &str,
        s: &EngineSubject,
    ) -> Result<bool, DatastoreError> {
        let gid_uuid = parse_uuid(group_id)?;
        let res = sqlx::query(
            "DELETE FROM latchkey.group_members
             WHERE tenant_id = $1 AND group_id = $2 AND subject_type = $3 AND subject_id = $4",
        )
        .bind(tenant)
        .bind(gid_uuid)
        .bind(s.r#type.as_str())
        .bind(&s.id)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn get_subject(
        &mut self,
        tenant: &str,
        s: &EngineSubject,
    ) -> Result<Option<Subject>, DatastoreError> {
        let row = sqlx::query(
            "SELECT source, active, coalesce(display_name, '') AS display_name, coalesce(email, '') AS email
             FROM latchkey.subjects
             WHERE tenant_id = $1 AND type = $2 AND id = $3",
        )
        .bind(tenant)
        .bind(s.r#type.as_str())
        .bind(&s.id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let src: String = row.try_get("source").map_err(map_pg_err)?;
        Ok(Some(Subject {
            record: EngineSubjectRecord {
                subject: s.clone(),
                active: row.try_get("active").map_err(map_pg_err)?,
            },
            source: SubjectSource::parse(&src),
            display_name: row.try_get("display_name").map_err(map_pg_err)?,
            email: row.try_get("email").map_err(map_pg_err)?,
        }))
    }

    async fn insert_subject(&mut self, tenant: &str, s: &Subject) -> Result<bool, DatastoreError> {
        let dn_opt = if s.display_name.is_empty() {
            None
        } else {
            Some(s.display_name.as_str())
        };
        let em_opt = if s.email.is_empty() {
            None
        } else {
            Some(s.email.as_str())
        };
        let res = sqlx::query(
            "INSERT INTO latchkey.subjects (tenant_id, type, id, source, active, display_name, email)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, type, id) DO NOTHING",
        )
        .bind(tenant)
        .bind(s.record.subject.r#type.as_str())
        .bind(&s.record.subject.id)
        .bind(s.source.as_str())
        .bind(s.record.active)
        .bind(dn_opt)
        .bind(em_opt)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() == 1)
    }

    async fn set_subject_active(
        &mut self,
        tenant: &str,
        s: &EngineSubject,
        active: bool,
    ) -> Result<(), DatastoreError> {
        sqlx::query(
            "UPDATE latchkey.subjects SET active = $1 WHERE tenant_id = $2 AND type = $3 AND id = $4",
        )
        .bind(active)
        .bind(tenant)
        .bind(s.r#type.as_str())
        .bind(&s.id)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn set_subject_details(
        &mut self,
        tenant: &str,
        s: &EngineSubject,
        display_name: &str,
        email: &str,
    ) -> Result<(), DatastoreError> {
        let dn_opt = if display_name.is_empty() {
            None
        } else {
            Some(display_name)
        };
        let em_opt = if email.is_empty() { None } else { Some(email) };
        sqlx::query(
            "UPDATE latchkey.subjects SET display_name = $1, email = $2 WHERE tenant_id = $3 AND type = $4 AND id = $5",
        )
        .bind(dn_opt)
        .bind(em_opt)
        .bind(tenant)
        .bind(s.r#type.as_str())
        .bind(&s.id)
        .execute(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn directory_subjects(
        &mut self,
        tenant: &str,
        subjects: &[EngineSubject],
    ) -> Result<Vec<DirectorySubject>, DatastoreError> {
        let mut out = Vec::with_capacity(subjects.len());
        for s in subjects {
            let row = sqlx::query(
                "SELECT source, active, coalesce(source_version, 0) AS source_version,
                        coalesce(display_name, '') AS display_name, coalesce(email, '') AS email
                 FROM latchkey.subjects
                 WHERE tenant_id = $1 AND type = $2 AND id = $3",
            )
            .bind(tenant)
            .bind(s.r#type.as_str())
            .bind(&s.id)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
            if let Some(row) = row {
                let src: String = row.try_get("source").map_err(map_pg_err)?;
                out.push(DirectorySubject {
                    subject: Subject {
                        record: EngineSubjectRecord {
                            subject: s.clone(),
                            active: row.try_get("active").map_err(map_pg_err)?,
                        },
                        source: SubjectSource::parse(&src),
                        display_name: row.try_get("display_name").map_err(map_pg_err)?,
                        email: row.try_get("email").map_err(map_pg_err)?,
                    },
                    version: row.try_get("source_version").map_err(map_pg_err)?,
                });
            }
        }
        Ok(out)
    }

    async fn directory_groups(
        &mut self,
        tenant: &str,
        external_ids: &[String],
    ) -> Result<Vec<DirectoryGroup>, DatastoreError> {
        let mut out = Vec::with_capacity(external_ids.len());
        for ext_id in external_ids {
            let row = sqlx::query(
                "SELECT id::text AS id, name, coalesce(source_version, 0) AS source_version,
                        deleted_at IS NOT NULL AS deleted
                 FROM latchkey.groups
                 WHERE tenant_id = $1 AND external_id = $2",
            )
            .bind(tenant)
            .bind(ext_id)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
            if let Some(row) = row {
                let id: String = row.try_get("id").map_err(map_pg_err)?;
                let name: String = row.try_get("name").map_err(map_pg_err)?;
                let version: i64 = row.try_get("source_version").map_err(map_pg_err)?;
                let deleted: bool = row.try_get("deleted").map_err(map_pg_err)?;
                out.push(DirectoryGroup {
                    group: Group {
                        group: EngineGroup {
                            id,
                            name,
                            builtin: false,
                        },
                        source: GroupSource::Directory,
                        external_id: ext_id.clone(),
                    },
                    version,
                    deleted,
                    keep_deleted_at: deleted,
                });
            }
        }
        Ok(out)
    }

    async fn memberships(
        &mut self,
        tenant: &str,
        members: &[Membership],
    ) -> Result<Vec<Membership>, DatastoreError> {
        let mut out = Vec::new();
        for m in members {
            let gid_uuid = parse_uuid(&m.group_id)?;
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM latchkey.group_members
                    WHERE tenant_id = $1 AND group_id = $2 AND subject_type = $3 AND subject_id = $4
                )",
            )
            .bind(tenant)
            .bind(gid_uuid)
            .bind(m.subject.r#type.as_str())
            .bind(&m.subject.id)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
            if exists {
                out.push(m.clone());
            }
        }
        Ok(out)
    }

    async fn put_directory_subjects(
        &mut self,
        tenant: &str,
        subjects: &[DirectorySubject],
    ) -> Result<(), DatastoreError> {
        for ds in subjects {
            let dn_opt = if ds.subject.display_name.is_empty() {
                None
            } else {
                Some(ds.subject.display_name.as_str())
            };
            let em_opt = if ds.subject.email.is_empty() {
                None
            } else {
                Some(ds.subject.email.as_str())
            };
            sqlx::query(
                "INSERT INTO latchkey.subjects (tenant_id, type, id, source, active, source_version, display_name, email)
                 VALUES ($1, $2, $3, 'directory', $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, type, id) DO UPDATE SET
                     source = 'directory',
                     active = EXCLUDED.active,
                     source_version = EXCLUDED.source_version,
                     display_name = EXCLUDED.display_name,
                     email = EXCLUDED.email",
            )
            .bind(tenant)
            .bind(ds.subject.record.subject.r#type.as_str())
            .bind(&ds.subject.record.subject.id)
            .bind(ds.subject.record.active)
            .bind(ds.version)
            .bind(dn_opt)
            .bind(em_opt)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        }
        Ok(())
    }

    async fn put_directory_groups(
        &mut self,
        tenant: &str,
        groups: &[DirectoryGroup],
    ) -> Result<(), DatastoreError> {
        for dg in groups {
            let gid_uuid = parse_uuid(&dg.group.group.id)?;
            if dg.deleted && dg.keep_deleted_at {
                sqlx::query(
                    "UPDATE latchkey.groups SET source_version = $1 WHERE tenant_id = $2 AND id = $3",
                )
                .bind(dg.version)
                .bind(tenant)
                .bind(gid_uuid)
                .execute(&mut *self.tx)
                .await
                .map_err(map_pg_err)?;
            } else if dg.deleted {
                sqlx::query(
                    "UPDATE latchkey.groups SET source_version = $1, deleted_at = now() WHERE tenant_id = $2 AND id = $3",
                )
                .bind(dg.version)
                .bind(tenant)
                .bind(gid_uuid)
                .execute(&mut *self.tx)
                .await
                .map_err(map_pg_err)?;
            } else {
                sqlx::query(
                    "INSERT INTO latchkey.groups (tenant_id, id, name, source, external_id, source_version, deleted_at)
                     VALUES ($1, $2, $3, 'directory', $4, $5, NULL)
                     ON CONFLICT (tenant_id, id) DO UPDATE SET
                         name = EXCLUDED.name,
                         source_version = EXCLUDED.source_version,
                         deleted_at = NULL",
                )
                .bind(tenant)
                .bind(gid_uuid)
                .bind(&dg.group.group.name)
                .bind(&dg.group.external_id)
                .bind(dg.version)
                .execute(&mut *self.tx)
                .await
                .map_err(map_pg_err)?;
            }
        }
        Ok(())
    }

    async fn clear_group_members(
        &mut self,
        tenant: &str,
        group_ids: &[String],
    ) -> Result<(), DatastoreError> {
        for gid in group_ids {
            let gid_uuid = parse_uuid(gid)?;
            sqlx::query(
                "DELETE FROM latchkey.group_members WHERE tenant_id = $1 AND group_id = $2",
            )
            .bind(tenant)
            .bind(gid_uuid)
            .execute(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
        }
        Ok(())
    }

    async fn add_members_batch(
        &mut self,
        tenant: &str,
        members: &[Membership],
    ) -> Result<(), DatastoreError> {
        for m in members {
            self.add_member(tenant, &m.group_id, &m.subject).await?;
        }
        Ok(())
    }

    async fn remove_members_batch(
        &mut self,
        tenant: &str,
        members: &[Membership],
    ) -> Result<(), DatastoreError> {
        for m in members {
            self.remove_member(tenant, &m.group_id, &m.subject).await?;
        }
        Ok(())
    }

    async fn group_members(
        &mut self,
        tenant: &str,
        group_id: &str,
    ) -> Result<Vec<EngineSubject>, DatastoreError> {
        let gid_uuid = parse_uuid(group_id)?;
        let rows = sqlx::query(
            "SELECT subject_type, subject_id
             FROM latchkey.group_members
             WHERE tenant_id = $1 AND group_id = $2
             ORDER BY subject_type, subject_id",
        )
        .bind(tenant)
        .bind(gid_uuid)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let stype: String = row.try_get("subject_type").map_err(map_pg_err)?;
            let sid: String = row.try_get("subject_id").map_err(map_pg_err)?;
            out.push(EngineSubject {
                r#type: SubjectType::parse(&stype).unwrap_or(SubjectType::User),
                id: sid,
            });
        }
        Ok(out)
    }

    async fn tenant_revision(&mut self, tenant: &str) -> Result<Option<i64>, DatastoreError> {
        sqlx::query_scalar("SELECT revision FROM latchkey.access_revision WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_pg_err)
    }

    async fn is_admin(&mut self, tenant: &str, s: &EngineSubject) -> Result<bool, DatastoreError> {
        sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1
                FROM latchkey.subjects s
                WHERE s.tenant_id = $1 AND s.type = $2 AND s.id = $3 AND s.active
                  AND EXISTS (
                    SELECT 1 FROM latchkey.bindings b
                    WHERE b.tenant_id = s.tenant_id
                      AND b.role_id = '00000000-0000-0000-0000-000000000001'
                      AND b.kind IS NULL
                      AND (
                        (b.member_type = s.type AND b.member_id = s.id)
                        OR (b.member_type = 'group' AND EXISTS (
                          SELECT 1 FROM latchkey.groups g
                          WHERE g.tenant_id = s.tenant_id AND g.id::text = b.member_id AND g.deleted_at IS NULL
                            AND (
                              (g.source = 'builtin' AND s.type = 'user')
                              OR EXISTS (
                                SELECT 1 FROM latchkey.group_members gm
                                WHERE gm.tenant_id = s.tenant_id AND gm.group_id = g.id
                                  AND gm.subject_type = s.type AND gm.subject_id = s.id
                              )
                            )
                        ))
                      )
                  )
            )",
        )
        .bind(tenant)
        .bind(s.r#type.as_str())
        .bind(&s.id)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn has_admin(&mut self, tenant: &str) -> Result<bool, DatastoreError> {
        sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1
                FROM latchkey.bindings b
                WHERE b.tenant_id = $1
                  AND b.role_id = '00000000-0000-0000-0000-000000000001'
                  AND b.kind IS NULL
                  AND (
                    (b.member_type IN ('user', 'service') AND EXISTS (
                      SELECT 1 FROM latchkey.subjects s
                      WHERE s.tenant_id = b.tenant_id AND s.type = b.member_type
                        AND s.id = b.member_id AND s.active
                    ))
                    OR (b.member_type = 'group' AND EXISTS (
                      SELECT 1 FROM latchkey.groups g
                      WHERE g.tenant_id = b.tenant_id AND g.id::text = b.member_id AND g.deleted_at IS NULL
                        AND (
                          (g.source = 'builtin' AND EXISTS (
                            SELECT 1 FROM latchkey.subjects s
                            WHERE s.tenant_id = b.tenant_id AND s.type = 'user' AND s.active
                          ))
                          OR EXISTS (
                            SELECT 1 FROM latchkey.group_members gm
                            JOIN latchkey.subjects s ON s.tenant_id = gm.tenant_id
                              AND s.type = gm.subject_type AND s.id = gm.subject_id
                            WHERE gm.tenant_id = b.tenant_id AND gm.group_id = g.id AND s.active
                          )
                        )
                    ))
                  )
            )",
        )
        .bind(tenant)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)
    }

    async fn list_roles(
        &mut self,
        tenant: &str,
        p: Page,
    ) -> Result<(Vec<Role>, usize), DatastoreError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM latchkey.roles WHERE tenant_id = $1 OR tenant_id IS NULL",
        )
        .bind(tenant)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id::text AS id, name, coalesce(description, '') AS description
             FROM latchkey.roles
             WHERE tenant_id = $1 OR tenant_id IS NULL
             ORDER BY builtin DESC, name COLLATE \"C\"
             LIMIT $2 OFFSET $3",
        )
        .bind(tenant)
        .bind(p.limit as i64)
        .bind(p.offset as i64)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let mut roles = Vec::with_capacity(rows.len());
        for row in rows {
            roles.push(Role {
                role: EngineRole {
                    id: row.try_get("id").map_err(map_pg_err)?,
                    name: row.try_get("name").map_err(map_pg_err)?,
                    permissions: Vec::new(),
                },
                description: row.try_get("description").map_err(map_pg_err)?,
            });
        }
        for r in &mut roles {
            let role_uuid = parse_uuid(&r.role.id)?;
            let perm_rows = sqlx::query(
                "SELECT kind_pattern, action FROM latchkey.role_permissions WHERE role_id = $1 ORDER BY kind_pattern, action",
            )
            .bind(role_uuid)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_pg_err)?;
            for pr in perm_rows {
                let kp: String = pr.try_get("kind_pattern").map_err(map_pg_err)?;
                let act: String = pr.try_get("action").map_err(map_pg_err)?;
                if let Some(a) = Action::parse(&act) {
                    r.role.permissions.push(Permission {
                        kind_pattern: kp,
                        action: a,
                    });
                }
            }
        }
        Ok((roles, total as usize))
    }

    async fn list_bindings(
        &mut self,
        tenant: &str,
        f: &BindingFilter,
        p: Page,
    ) -> Result<(Vec<Binding>, usize), DatastoreError> {
        let mtype_str = f.member_type.map(|m| m.as_str()).unwrap_or("");
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*)
             FROM latchkey.bindings b
             JOIN latchkey.roles r ON r.id = b.role_id
             WHERE b.tenant_id = $1
               AND ($2 = '' OR r.name = $2)
               AND ($3 = '' OR (b.member_type = $3 AND b.member_id = $4))
               AND (NOT $5 OR b.kind IS NULL)
               AND ($6 = '' OR (b.kind = $6 AND b.resource_id = $7))",
        )
        .bind(tenant)
        .bind(&f.role)
        .bind(mtype_str)
        .bind(&f.member_id)
        .bind(f.tenant_scope)
        .bind(&f.kind)
        .bind(&f.resource_id)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT b.id::text AS id, b.role_id::text AS role_id, r.name AS role_name,
                    b.member_type, b.member_id, coalesce(b.kind, '') AS kind,
                    coalesce(b.resource_id, '') AS resource_id, b.created_by, b.created_at
             FROM latchkey.bindings b
             JOIN latchkey.roles r ON r.id = b.role_id
             WHERE b.tenant_id = $1
               AND ($2 = '' OR r.name = $2)
               AND ($3 = '' OR (b.member_type = $3 AND b.member_id = $4))
               AND (NOT $5 OR b.kind IS NULL)
               AND ($6 = '' OR (b.kind = $6 AND b.resource_id = $7))
             ORDER BY b.created_at, b.id::text COLLATE \"C\"
             LIMIT $8 OFFSET $9",
        )
        .bind(tenant)
        .bind(&f.role)
        .bind(mtype_str)
        .bind(&f.member_id)
        .bind(f.tenant_scope)
        .bind(&f.kind)
        .bind(&f.resource_id)
        .bind(p.limit as i64)
        .bind(p.offset as i64)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let mtype: String = row.try_get("member_type").map_err(map_pg_err)?;
            out.push(Binding {
                binding: EngineBinding {
                    id: row.try_get("id").map_err(map_pg_err)?,
                    role_id: row.try_get("role_id").map_err(map_pg_err)?,
                    member_type: MemberType::parse(&mtype).unwrap_or(MemberType::User),
                    member_id: row.try_get("member_id").map_err(map_pg_err)?,
                    kind: row.try_get("kind").map_err(map_pg_err)?,
                    resource_id: row.try_get("resource_id").map_err(map_pg_err)?,
                },
                role: row.try_get("role_name").map_err(map_pg_err)?,
                created_by: row.try_get("created_by").map_err(map_pg_err)?,
                created_at: row.try_get("created_at").map_err(map_pg_err)?,
            });
        }
        Ok((out, total as usize))
    }

    async fn list_groups(
        &mut self,
        tenant: &str,
        search: &str,
        p: Page,
    ) -> Result<(Vec<Group>, usize), DatastoreError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*)
             FROM latchkey.groups
             WHERE tenant_id = $1 AND deleted_at IS NULL
               AND ($2 = '' OR strpos(lower(name COLLATE \"C\"), $2) > 0
                    OR strpos(lower(coalesce(external_id, '') COLLATE \"C\"), $2) > 0)",
        )
        .bind(tenant)
        .bind(search)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id::text AS id, name, source, coalesce(external_id, '') AS external_id
             FROM latchkey.groups
             WHERE tenant_id = $1 AND deleted_at IS NULL
               AND ($2 = '' OR strpos(lower(name COLLATE \"C\"), $2) > 0
                    OR strpos(lower(coalesce(external_id, '') COLLATE \"C\"), $2) > 0)
             ORDER BY source = 'builtin' DESC, name COLLATE \"C\", id::text COLLATE \"C\"
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant)
        .bind(search)
        .bind(p.limit as i64)
        .bind(p.offset as i64)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let src_str: String = row.try_get("source").map_err(map_pg_err)?;
            let src = GroupSource::parse(&src_str);
            out.push(Group {
                group: EngineGroup {
                    id: row.try_get("id").map_err(map_pg_err)?,
                    name: row.try_get("name").map_err(map_pg_err)?,
                    builtin: src == GroupSource::Builtin,
                },
                source: src,
                external_id: row.try_get("external_id").map_err(map_pg_err)?,
            });
        }
        Ok((out, total as usize))
    }

    async fn list_group_members(
        &mut self,
        tenant: &str,
        group_id: &str,
        p: Page,
    ) -> Result<(Vec<EngineSubject>, usize), DatastoreError> {
        let gid_uuid = parse_uuid(group_id)?;
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM latchkey.group_members WHERE tenant_id = $1 AND group_id = $2",
        )
        .bind(tenant)
        .bind(gid_uuid)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT subject_type, subject_id
             FROM latchkey.group_members
             WHERE tenant_id = $1 AND group_id = $2
             ORDER BY subject_type COLLATE \"C\", subject_id COLLATE \"C\"
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant)
        .bind(gid_uuid)
        .bind(p.limit as i64)
        .bind(p.offset as i64)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let stype: String = row.try_get("subject_type").map_err(map_pg_err)?;
            let sid: String = row.try_get("subject_id").map_err(map_pg_err)?;
            out.push(EngineSubject {
                r#type: SubjectType::parse(&stype).unwrap_or(SubjectType::User),
                id: sid,
            });
        }
        Ok((out, total as usize))
    }

    async fn list_active_users(
        &mut self,
        tenant: &str,
        p: Page,
    ) -> Result<(Vec<EngineSubject>, usize), DatastoreError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM latchkey.subjects WHERE tenant_id = $1 AND type = 'user' AND active",
        )
        .bind(tenant)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id FROM latchkey.subjects
             WHERE tenant_id = $1 AND type = 'user' AND active
             ORDER BY id COLLATE \"C\"
             LIMIT $2 OFFSET $3",
        )
        .bind(tenant)
        .bind(p.limit as i64)
        .bind(p.offset as i64)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.try_get("id").map_err(map_pg_err)?;
            out.push(EngineSubject::user(id));
        }
        Ok((out, total as usize))
    }

    async fn list_subjects(
        &mut self,
        tenant: &str,
        search: &str,
        p: Page,
    ) -> Result<(Vec<Subject>, usize), DatastoreError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*)
             FROM latchkey.subjects
             WHERE tenant_id = $1
               AND ($2 = '' OR strpos(lower(id COLLATE \"C\"), $2) > 0
                    OR strpos(lower(coalesce(display_name, '') COLLATE \"C\"), $2) > 0
                    OR strpos(lower(coalesce(email, '') COLLATE \"C\"), $2) > 0)",
        )
        .bind(tenant)
        .bind(search)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT type, id, source, active, coalesce(display_name, '') AS display_name, coalesce(email, '') AS email
             FROM latchkey.subjects
             WHERE tenant_id = $1
               AND ($2 = '' OR strpos(lower(id COLLATE \"C\"), $2) > 0
                    OR strpos(lower(coalesce(display_name, '') COLLATE \"C\"), $2) > 0
                    OR strpos(lower(coalesce(email, '') COLLATE \"C\"), $2) > 0)
             ORDER BY type COLLATE \"C\", id COLLATE \"C\"
             LIMIT $3 OFFSET $4",
        )
        .bind(tenant)
        .bind(search)
        .bind(p.limit as i64)
        .bind(p.offset as i64)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let stype: String = row.try_get("type").map_err(map_pg_err)?;
            let sid: String = row.try_get("id").map_err(map_pg_err)?;
            let src: String = row.try_get("source").map_err(map_pg_err)?;
            out.push(Subject {
                record: EngineSubjectRecord {
                    subject: EngineSubject {
                        r#type: SubjectType::parse(&stype).unwrap_or(SubjectType::User),
                        id: sid,
                    },
                    active: row.try_get("active").map_err(map_pg_err)?,
                },
                source: SubjectSource::parse(&src),
                display_name: row.try_get("display_name").map_err(map_pg_err)?,
                email: row.try_get("email").map_err(map_pg_err)?,
            });
        }
        Ok((out, total as usize))
    }

    async fn list_tenant_audit(
        &mut self,
        tenant: &str,
        f: &AuditFilter,
        p: Page,
    ) -> Result<(Vec<AuditEntry>, usize), DatastoreError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*)
             FROM latchkey.audit_log
             WHERE tenant_id = $1
               AND ($2::timestamptz IS NULL OR created_at >= $2)
               AND ($3 = '' OR actor = $3 OR impersonator = $3)
               AND ($4 = ''
                 OR after->>'id' = $4
                 OR before->>'id' = $4
                 OR after->>'name' = $4
                 OR before->>'name' = $4
                 OR after->>'member' = $4
                 OR before->>'member' = $4
                 OR after->>'resource' = $4
                 OR before->>'resource' = $4
                 OR after->>'group_id' = $4)",
        )
        .bind(tenant)
        .bind(f.since)
        .bind(&f.actor)
        .bind(&f.entity)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, coalesce(tenant_id, '') AS tenant_id, revision, actor,
                    coalesce(impersonator, '') AS impersonator, operation,
                    before::text AS before, after::text AS after, created_at
             FROM latchkey.audit_log
             WHERE tenant_id = $1
               AND ($2::timestamptz IS NULL OR created_at >= $2)
               AND ($3 = '' OR actor = $3 OR impersonator = $3)
               AND ($4 = ''
                 OR after->>'id' = $4
                 OR before->>'id' = $4
                 OR after->>'name' = $4
                 OR before->>'name' = $4
                 OR after->>'member' = $4
                 OR before->>'member' = $4
                 OR after->>'resource' = $4
                 OR before->>'resource' = $4
                 OR after->>'group_id' = $4)
             ORDER BY created_at DESC, id DESC
             LIMIT $5 OFFSET $6",
        )
        .bind(tenant)
        .bind(f.since)
        .bind(&f.actor)
        .bind(&f.entity)
        .bind(p.limit as i64)
        .bind(p.offset as i64)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        Self::decode_audit_rows(rows, total as usize)
    }

    async fn list_instance_audit(
        &mut self,
        f: &AuditFilter,
        p: Page,
    ) -> Result<(Vec<AuditEntry>, usize), DatastoreError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*)
             FROM latchkey.audit_log
             WHERE tenant_id IS NULL
               AND ($1::timestamptz IS NULL OR created_at >= $1)
               AND ($2 = '' OR actor = $2 OR impersonator = $2)
               AND ($3 = ''
                 OR after->>'id' = $3
                 OR before->>'id' = $3
                 OR after->>'name' = $3
                 OR before->>'name' = $3
                 OR after->>'member' = $3
                 OR before->>'member' = $3
                 OR after->>'resource' = $3
                 OR before->>'resource' = $3
                 OR after->>'group_id' = $3)",
        )
        .bind(f.since)
        .bind(&f.actor)
        .bind(&f.entity)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        let rows = sqlx::query(
            "SELECT id, coalesce(tenant_id, '') AS tenant_id, revision, actor,
                    coalesce(impersonator, '') AS impersonator, operation,
                    before::text AS before, after::text AS after, created_at
             FROM latchkey.audit_log
             WHERE tenant_id IS NULL
               AND ($1::timestamptz IS NULL OR created_at >= $1)
               AND ($2 = '' OR actor = $2 OR impersonator = $2)
               AND ($3 = ''
                 OR after->>'id' = $3
                 OR before->>'id' = $3
                 OR after->>'name' = $3
                 OR before->>'name' = $3
                 OR after->>'member' = $3
                 OR before->>'member' = $3
                 OR after->>'resource' = $3
                 OR before->>'resource' = $3
                 OR after->>'group_id' = $3)
             ORDER BY created_at DESC, id DESC
             LIMIT $4 OFFSET $5",
        )
        .bind(f.since)
        .bind(&f.actor)
        .bind(&f.entity)
        .bind(p.limit as i64)
        .bind(p.offset as i64)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_pg_err)?;

        Self::decode_audit_rows(rows, total as usize)
    }
}

impl PostgresTxQueries<'_> {
    fn decode_audit_rows(
        rows: Vec<sqlx::postgres::PgRow>,
        total: usize,
    ) -> Result<(Vec<AuditEntry>, usize), DatastoreError> {
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id_num: i64 = row.try_get("id").map_err(map_pg_err)?;
            let rev: i64 = row.try_get("revision").map_err(map_pg_err)?;
            let before_str: Option<String> = row.try_get("before").map_err(map_pg_err)?;
            let after_str: Option<String> = row.try_get("after").map_err(map_pg_err)?;
            out.push(AuditEntry {
                id: id_num.to_string(),
                tenant: row.try_get("tenant_id").map_err(map_pg_err)?,
                revision: to_revision(rev),
                actor: row.try_get("actor").map_err(map_pg_err)?,
                impersonator: row.try_get("impersonator").map_err(map_pg_err)?,
                operation: row.try_get("operation").map_err(map_pg_err)?,
                before: before_str.map(String::into_bytes),
                after: after_str.map(String::into_bytes),
                created_at: row.try_get("created_at").map_err(map_pg_err)?,
            });
        }
        Ok((out, total))
    }
}
