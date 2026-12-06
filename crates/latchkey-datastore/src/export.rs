//! SQLite-to-PostgreSQL policy export (`datastore/export/export.go`).

use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use serde::Serialize;
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Postgres, Row, Sqlite, SqlitePool, Transaction};
use uuid::Uuid;

use crate::postgres::NOTIFY_CHANNEL;
use crate::sqlite::{LATEST_MIGRATION_VERSION, parse_sqlite_time};
use crate::types::DatastoreError;

fn map_export_err(prefix: &str, err: impl std::fmt::Display) -> DatastoreError {
    DatastoreError::Backend(format!("export: {prefix}: {err}"))
}

/// Copies the policy in the SQLite file at `sqlite_path` into the PostgreSQL database at `postgres_dsn`.
///
/// The destination must already have the Latchkey schema applied (`latchkey-server -migrate`) and
/// must hold no domains, tenants, custom roles, or audit entries. The entire copy runs in one
/// PostgreSQL transaction and records a `policy.import` audit entry.
pub async fn copy(sqlite_path: &str, postgres_dsn: &str) -> Result<(), DatastoreError> {
    if !Path::new(sqlite_path).exists() {
        return Err(map_export_err(
            "sqlite",
            format!("{sqlite_path:?}: file does not exist"),
        ));
    }
    let sqlite_opts = SqliteConnectOptions::new()
        .filename(sqlite_path)
        .read_only(true)
        .busy_timeout(Duration::from_millis(5000));
    let src = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlite_opts)
        .await
        .map_err(|e| map_export_err("open sqlite", e))?;

    let dst = PgPoolOptions::new()
        .max_connections(2)
        .connect(postgres_dsn)
        .await
        .map_err(|e| map_export_err("open postgres", e))?;

    let mut stx = src
        .begin()
        .await
        .map_err(|e| map_export_err("begin sqlite read", e))?;
    let mut dtx = dst
        .begin()
        .await
        .map_err(|e| map_export_err("begin postgres write", e))?;

    check_schemas(&mut stx, &mut dtx).await?;
    check_empty(&mut dtx).await?;

    let counts = Counts {
        domains: copy_domains(&mut stx, &mut dtx).await?,
        kinds: copy_kinds(&mut stx, &mut dtx).await?,
        tenants: copy_tenants(&mut stx, &mut dtx).await?,
        roles: copy_roles(&mut stx, &mut dtx).await?,
        role_permissions: copy_role_permissions(&mut stx, &mut dtx).await?,
        subjects: copy_subjects(&mut stx, &mut dtx).await?,
        groups: copy_groups(&mut stx, &mut dtx).await?,
        group_members: copy_group_members(&mut stx, &mut dtx).await?,
        bindings: copy_bindings(&mut stx, &mut dtx).await?,
    };
    let inst_rev = copy_instance_revision(&mut stx, &mut dtx).await?;
    record_import(&mut dtx, inst_rev, &counts).await?;
    notify_copied(&mut dtx, inst_rev).await?;

    dtx.commit()
        .await
        .map_err(|e| map_export_err("commit postgres", e))?;
    let _ = stx.rollback().await;
    Ok(())
}

/// Validates that a SQLite pool is at the expected migration version (used by `copy` and tests).
pub async fn check_sqlite_version(pool: &SqlitePool) -> Result<i64, DatastoreError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_export_err("begin sqlite", e))?;
    let v = sqlite_version(&mut tx).await?;
    let _ = tx.rollback().await;
    Ok(v)
}

async fn sqlite_version(tx: &mut Transaction<'_, Sqlite>) -> Result<i64, DatastoreError> {
    let res: Result<i64, sqlx::Error> = sqlx::query_scalar(
        "SELECT coalesce(max(version_id), 0) FROM goose_db_version WHERE is_applied = 1",
    )
    .fetch_one(&mut **tx)
    .await;
    match res {
        Ok(v) => Ok(v),
        Err(sqlx::Error::Database(db_err))
            if db_err.message().contains("no such table: goose_db_version") =>
        {
            Ok(0)
        }
        Err(e) => Err(map_export_err("read sqlite schema version", e)),
    }
}

async fn postgres_version(tx: &mut Transaction<'_, Postgres>) -> Result<i64, DatastoreError> {
    let res: Result<i64, sqlx::Error> = sqlx::query_scalar(
        "SELECT coalesce(max(version_id), 0) FROM latchkey.goose_db_version WHERE is_applied",
    )
    .fetch_one(&mut **tx)
    .await;
    match res {
        Ok(v) => Ok(v),
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42P01") => Ok(0),
        Err(e) => Err(map_export_err("read postgres schema version", e)),
    }
}

async fn check_schemas(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<(), DatastoreError> {
    let sv = sqlite_version(src).await?;
    let dv = postgres_version(dst).await?;
    if sv == 0 {
        return Err(DatastoreError::Invalid(
            "export: source sqlite database has no latchkey schema".to_string(),
        ));
    }
    if dv == 0 {
        return Err(DatastoreError::Invalid(
            "export: destination postgres has no latchkey schema; run server -migrate first"
                .to_string(),
        ));
    }
    if sv != LATEST_MIGRATION_VERSION {
        return Err(DatastoreError::Invalid(format!(
            "export: source sqlite is at migration {sv}; this binary exports migration {LATEST_MIGRATION_VERSION}"
        )));
    }
    if dv != LATEST_MIGRATION_VERSION {
        return Err(DatastoreError::Invalid(format!(
            "export: destination postgres is at migration {dv}; this binary exports migration {LATEST_MIGRATION_VERSION}"
        )));
    }
    Ok(())
}

async fn check_empty(dst: &mut Transaction<'_, Postgres>) -> Result<(), DatastoreError> {
    let checks = [
        ("SELECT EXISTS (SELECT 1 FROM latchkey.domains)", "domains"),
        (
            "SELECT EXISTS (SELECT 1 FROM latchkey.access_revision)",
            "tenants",
        ),
        (
            "SELECT EXISTS (SELECT 1 FROM latchkey.roles WHERE NOT builtin)",
            "custom roles",
        ),
        (
            "SELECT EXISTS (SELECT 1 FROM latchkey.audit_log)",
            "audit entries",
        ),
    ];
    for (q, name) in checks {
        let has: bool = sqlx::query_scalar(q)
            .fetch_one(&mut **dst)
            .await
            .map_err(|e| map_export_err(&format!("check destination {name}"), e))?;
        if has {
            return Err(DatastoreError::Conflict(format!(
                "export: destination postgres already has {name}; refusing to overwrite"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Default, Serialize)]
struct Counts {
    domains: i64,
    kinds: i64,
    tenants: i64,
    roles: i64,
    role_permissions: i64,
    subjects: i64,
    groups: i64,
    group_members: i64,
    bindings: i64,
}

async fn copy_domains(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rows = sqlx::query(
        "SELECT name, owner_type, owner_id, newest_version, db_role, registered_at, display_name, logo_url
         FROM domains",
    )
    .fetch_all(&mut **src)
    .await
    .map_err(|e| map_export_err("read domains", e))?;
    let mut n = 0i64;
    for row in rows {
        let name: String = row
            .try_get("name")
            .map_err(|e| map_export_err("domains", e))?;
        let owner_type: String = row
            .try_get("owner_type")
            .map_err(|e| map_export_err("domains", e))?;
        let owner_id: String = row
            .try_get("owner_id")
            .map_err(|e| map_export_err("domains", e))?;
        let newest_version: Option<String> = row
            .try_get("newest_version")
            .map_err(|e| map_export_err("domains", e))?;
        let db_role: Option<String> = row
            .try_get("db_role")
            .map_err(|e| map_export_err("domains", e))?;
        let reg_str: String = row
            .try_get("registered_at")
            .map_err(|e| map_export_err("domains", e))?;
        let display_name: Option<String> = row
            .try_get("display_name")
            .map_err(|e| map_export_err("domains", e))?;
        let logo_url: Option<String> = row
            .try_get("logo_url")
            .map_err(|e| map_export_err("domains", e))?;
        let reg_at = parse_sqlite_time(&reg_str);
        sqlx::query(
            "INSERT INTO latchkey.domains
             (name, owner_type, owner_id, newest_version, db_role, registered_at, display_name, logo_url)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(name)
        .bind(owner_type)
        .bind(owner_id)
        .bind(newest_version)
        .bind(db_role)
        .bind(reg_at)
        .bind(display_name)
        .bind(logo_url)
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("insert domain", e))?;
        n += 1;
    }
    Ok(n)
}

async fn copy_kinds(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rows = sqlx::query(
        "SELECT name, domain, actions, admin_only, resource_scoped, parent_kind, retired_at, display_name
         FROM kinds
         ORDER BY parent_kind IS NOT NULL, name",
    )
    .fetch_all(&mut **src)
    .await
    .map_err(|e| map_export_err("read kinds", e))?;
    let mut n = 0i64;
    for row in rows {
        let name: String = row
            .try_get("name")
            .map_err(|e| map_export_err("kinds", e))?;
        let domain: String = row
            .try_get("domain")
            .map_err(|e| map_export_err("kinds", e))?;
        let actions_json: String = row
            .try_get("actions")
            .map_err(|e| map_export_err("kinds", e))?;
        let actions: Vec<String> = serde_json::from_str(&actions_json).unwrap_or_default();
        let admin_only: i64 = row
            .try_get("admin_only")
            .map_err(|e| map_export_err("kinds", e))?;
        let resource_scoped: i64 = row
            .try_get("resource_scoped")
            .map_err(|e| map_export_err("kinds", e))?;
        let parent_kind: Option<String> = row
            .try_get("parent_kind")
            .map_err(|e| map_export_err("kinds", e))?;
        let retired_str: Option<String> = row
            .try_get("retired_at")
            .map_err(|e| map_export_err("kinds", e))?;
        let retired_at = retired_str.as_deref().map(parse_sqlite_time);
        let display_name: Option<String> = row
            .try_get("display_name")
            .map_err(|e| map_export_err("kinds", e))?;
        sqlx::query(
            "INSERT INTO latchkey.kinds
             (name, domain, actions, admin_only, resource_scoped, parent_kind, retired_at, display_name)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(name)
        .bind(domain)
        .bind(actions)
        .bind(admin_only != 0)
        .bind(resource_scoped != 0)
        .bind(parent_kind)
        .bind(retired_at)
        .bind(display_name)
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("insert kind", e))?;
        n += 1;
    }
    Ok(n)
}

async fn copy_tenants(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rows = sqlx::query("SELECT tenant_id, revision FROM access_revision")
        .fetch_all(&mut **src)
        .await
        .map_err(|e| map_export_err("read access_revision", e))?;
    let mut n = 0i64;
    for row in rows {
        let tid: String = row
            .try_get("tenant_id")
            .map_err(|e| map_export_err("access_revision", e))?;
        let rev: i64 = row
            .try_get("revision")
            .map_err(|e| map_export_err("access_revision", e))?;
        sqlx::query("INSERT INTO latchkey.access_revision (tenant_id, revision) VALUES ($1, $2)")
            .bind(tid)
            .bind(rev.max(1))
            .execute(&mut **dst)
            .await
            .map_err(|e| map_export_err("insert access_revision", e))?;
        n += 1;
    }
    Ok(n)
}

async fn copy_roles(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rows = sqlx::query(
        "SELECT id, tenant_id, name, description, created_by, created_at
         FROM roles
         WHERE builtin = 0",
    )
    .fetch_all(&mut **src)
    .await
    .map_err(|e| map_export_err("read roles", e))?;
    let mut n = 0i64;
    for row in rows {
        let id_str: String = row.try_get("id").map_err(|e| map_export_err("roles", e))?;
        let id_uuid = Uuid::parse_str(&id_str).map_err(|e| map_export_err("role uuid", e))?;
        let tid: Option<String> = row
            .try_get("tenant_id")
            .map_err(|e| map_export_err("roles", e))?;
        let name: String = row
            .try_get("name")
            .map_err(|e| map_export_err("roles", e))?;
        let desc: Option<String> = row
            .try_get("description")
            .map_err(|e| map_export_err("roles", e))?;
        let created_by: Option<String> = row
            .try_get("created_by")
            .map_err(|e| map_export_err("roles", e))?;
        let created_str: String = row
            .try_get("created_at")
            .map_err(|e| map_export_err("roles", e))?;
        sqlx::query(
            "INSERT INTO latchkey.roles
             (id, tenant_id, name, builtin, description, created_by, created_at)
             VALUES ($1, $2, $3, false, $4, $5, $6)",
        )
        .bind(id_uuid)
        .bind(tid)
        .bind(name)
        .bind(desc)
        .bind(created_by)
        .bind(parse_sqlite_time(&created_str))
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("insert role", e))?;
        n += 1;
    }
    Ok(n)
}

async fn copy_role_permissions(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rows = sqlx::query("SELECT role_id, kind_pattern, action FROM role_permissions")
        .fetch_all(&mut **src)
        .await
        .map_err(|e| map_export_err("read role_permissions", e))?;
    let mut n = 0i64;
    for row in rows {
        let rid_str: String = row
            .try_get("role_id")
            .map_err(|e| map_export_err("role_permissions", e))?;
        let rid_uuid = Uuid::parse_str(&rid_str).map_err(|e| map_export_err("role_id uuid", e))?;
        let kp: String = row
            .try_get("kind_pattern")
            .map_err(|e| map_export_err("role_permissions", e))?;
        let act: String = row
            .try_get("action")
            .map_err(|e| map_export_err("role_permissions", e))?;
        sqlx::query(
            "INSERT INTO latchkey.role_permissions (role_id, kind_pattern, action)
             VALUES ($1, $2, $3)",
        )
        .bind(rid_uuid)
        .bind(kp)
        .bind(act)
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("insert role_permission", e))?;
        n += 1;
    }
    Ok(n)
}

async fn copy_subjects(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rows = sqlx::query(
        "SELECT tenant_id, type, id, source, active, source_version, display_name, email FROM subjects",
    )
    .fetch_all(&mut **src)
    .await
    .map_err(|e| map_export_err("read subjects", e))?;
    let mut n = 0i64;
    for row in rows {
        let tid: String = row
            .try_get("tenant_id")
            .map_err(|e| map_export_err("subjects", e))?;
        let stype: String = row
            .try_get("type")
            .map_err(|e| map_export_err("subjects", e))?;
        let sid: String = row
            .try_get("id")
            .map_err(|e| map_export_err("subjects", e))?;
        let source: String = row
            .try_get("source")
            .map_err(|e| map_export_err("subjects", e))?;
        let active: i64 = row
            .try_get("active")
            .map_err(|e| map_export_err("subjects", e))?;
        let source_version: Option<i64> = row
            .try_get("source_version")
            .map_err(|e| map_export_err("subjects", e))?;
        let display_name: Option<String> = row
            .try_get("display_name")
            .map_err(|e| map_export_err("subjects", e))?;
        let email: Option<String> = row
            .try_get("email")
            .map_err(|e| map_export_err("subjects", e))?;
        sqlx::query(
            "INSERT INTO latchkey.subjects
             (tenant_id, type, id, source, active, source_version, display_name, email)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(tid)
        .bind(stype)
        .bind(sid)
        .bind(source)
        .bind(active != 0)
        .bind(source_version)
        .bind(display_name)
        .bind(email)
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("insert subject", e))?;
        n += 1;
    }
    Ok(n)
}

async fn copy_groups(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rows = sqlx::query(
        "SELECT tenant_id, id, name, source, external_id, source_version, deleted_at FROM groups",
    )
    .fetch_all(&mut **src)
    .await
    .map_err(|e| map_export_err("read groups", e))?;
    let mut n = 0i64;
    for row in rows {
        let tid: String = row
            .try_get("tenant_id")
            .map_err(|e| map_export_err("groups", e))?;
        let id_str: String = row.try_get("id").map_err(|e| map_export_err("groups", e))?;
        let id_uuid = Uuid::parse_str(&id_str).map_err(|e| map_export_err("group uuid", e))?;
        let name: String = row
            .try_get("name")
            .map_err(|e| map_export_err("groups", e))?;
        let source: String = row
            .try_get("source")
            .map_err(|e| map_export_err("groups", e))?;
        let external_id: Option<String> = row
            .try_get("external_id")
            .map_err(|e| map_export_err("groups", e))?;
        let source_version: Option<i64> = row
            .try_get("source_version")
            .map_err(|e| map_export_err("groups", e))?;
        let del_str: Option<String> = row
            .try_get("deleted_at")
            .map_err(|e| map_export_err("groups", e))?;
        let deleted_at = del_str.as_deref().map(parse_sqlite_time);
        sqlx::query(
            "INSERT INTO latchkey.groups
             (tenant_id, id, name, source, external_id, source_version, deleted_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(tid)
        .bind(id_uuid)
        .bind(name)
        .bind(source)
        .bind(external_id)
        .bind(source_version)
        .bind(deleted_at)
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("insert group", e))?;
        n += 1;
    }
    Ok(n)
}

async fn copy_group_members(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rows =
        sqlx::query("SELECT tenant_id, group_id, subject_type, subject_id FROM group_members")
            .fetch_all(&mut **src)
            .await
            .map_err(|e| map_export_err("read group_members", e))?;
    let mut n = 0i64;
    for row in rows {
        let tid: String = row
            .try_get("tenant_id")
            .map_err(|e| map_export_err("group_members", e))?;
        let gid_str: String = row
            .try_get("group_id")
            .map_err(|e| map_export_err("group_members", e))?;
        let gid_uuid = Uuid::parse_str(&gid_str).map_err(|e| map_export_err("group_id uuid", e))?;
        let stype: String = row
            .try_get("subject_type")
            .map_err(|e| map_export_err("group_members", e))?;
        let sid: String = row
            .try_get("subject_id")
            .map_err(|e| map_export_err("group_members", e))?;
        sqlx::query(
            "INSERT INTO latchkey.group_members (tenant_id, group_id, subject_type, subject_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(tid)
        .bind(gid_uuid)
        .bind(stype)
        .bind(sid)
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("insert group_member", e))?;
        n += 1;
    }
    Ok(n)
}

async fn copy_bindings(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rows = sqlx::query(
        "SELECT tenant_id, id, role_id, member_type, member_id, kind, resource_id, created_by, created_at
         FROM bindings",
    )
    .fetch_all(&mut **src)
    .await
    .map_err(|e| map_export_err("read bindings", e))?;
    let mut n = 0i64;
    for row in rows {
        let tid: String = row
            .try_get("tenant_id")
            .map_err(|e| map_export_err("bindings", e))?;
        let id_str: String = row
            .try_get("id")
            .map_err(|e| map_export_err("bindings", e))?;
        let id_uuid = Uuid::parse_str(&id_str).map_err(|e| map_export_err("binding uuid", e))?;
        let rid_str: String = row
            .try_get("role_id")
            .map_err(|e| map_export_err("bindings", e))?;
        let rid_uuid = Uuid::parse_str(&rid_str).map_err(|e| map_export_err("role uuid", e))?;
        let mtype: String = row
            .try_get("member_type")
            .map_err(|e| map_export_err("bindings", e))?;
        let mid: String = row
            .try_get("member_id")
            .map_err(|e| map_export_err("bindings", e))?;
        let kind: Option<String> = row
            .try_get("kind")
            .map_err(|e| map_export_err("bindings", e))?;
        let res_id: Option<String> = row
            .try_get("resource_id")
            .map_err(|e| map_export_err("bindings", e))?;
        let created_by: String = row
            .try_get("created_by")
            .map_err(|e| map_export_err("bindings", e))?;
        let created_str: String = row
            .try_get("created_at")
            .map_err(|e| map_export_err("bindings", e))?;
        sqlx::query(
            "INSERT INTO latchkey.bindings
             (tenant_id, id, role_id, member_type, member_id, kind, resource_id, created_by, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(tid)
        .bind(id_uuid)
        .bind(rid_uuid)
        .bind(mtype)
        .bind(mid)
        .bind(kind)
        .bind(res_id)
        .bind(created_by)
        .bind(parse_sqlite_time(&created_str))
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("insert binding", e))?;
        n += 1;
    }
    Ok(n)
}

async fn copy_instance_revision(
    src: &mut Transaction<'_, Sqlite>,
    dst: &mut Transaction<'_, Postgres>,
) -> Result<i64, DatastoreError> {
    let rev: i64 = sqlx::query_scalar("SELECT revision FROM instance_revision WHERE id = 1")
        .fetch_one(&mut **src)
        .await
        .map_err(|e| map_export_err("read instance_revision", e))?;
    let bumped = rev.max(1);
    sqlx::query("UPDATE latchkey.instance_revision SET revision = $1 WHERE id = 1")
        .bind(bumped)
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("update instance_revision", e))?;
    Ok(bumped)
}

async fn record_import(
    dst: &mut Transaction<'_, Postgres>,
    inst_rev: i64,
    counts: &Counts,
) -> Result<(), DatastoreError> {
    let after = serde_json::to_string(counts).unwrap_or_else(|_| "{}".to_string());
    sqlx::query(
        "INSERT INTO latchkey.audit_log (tenant_id, revision, actor, operation, after, created_at)
         VALUES (NULL, $1, 'cli:export', 'policy.import', $2::jsonb, $3)",
    )
    .bind(inst_rev)
    .bind(after)
    .bind(Utc::now())
    .execute(&mut **dst)
    .await
    .map_err(|e| map_export_err("record import audit", e))?;
    Ok(())
}

async fn notify_copied(
    dst: &mut Transaction<'_, Postgres>,
    inst_rev: i64,
) -> Result<(), DatastoreError> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(NOTIFY_CHANNEL)
        .bind(format!("instance:{inst_rev}"))
        .execute(&mut **dst)
        .await
        .map_err(|e| map_export_err("notify instance", e))?;

    let rows = sqlx::query("SELECT tenant_id, revision FROM latchkey.access_revision")
        .fetch_all(&mut **dst)
        .await
        .map_err(|e| map_export_err("read copied tenants", e))?;
    for row in rows {
        let tid: String = row
            .try_get("tenant_id")
            .map_err(|e| map_export_err("notify tenant", e))?;
        let rev: i64 = row
            .try_get("revision")
            .map_err(|e| map_export_err("notify tenant", e))?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(NOTIFY_CHANNEL)
            .bind(format!("{tid}:{rev}"))
            .execute(&mut **dst)
            .await
            .map_err(|e| map_export_err("notify tenant", e))?;
    }
    Ok(())
}
