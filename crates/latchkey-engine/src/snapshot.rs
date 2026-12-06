//! Lock-free policy snapshot holder (`snapshot/snapshot.go`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::RwLock;
use thiserror::Error;
use tokio::sync::Semaphore;

use crate::model::{Kind, Snapshot, Tenant};

pub const SCOPE_FULL: &str = "full";
pub const SCOPE_TENANT: &str = "tenant";
pub const SCOPE_KINDS: &str = "kinds";

const RETRY_INTERVAL: Duration = Duration::from_millis(100);
const MAX_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Errors returned by `SnapshotReader` and `Holder`.
#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot: not loaded")]
    NotLoaded,
    #[error("datastore: tenant not provisioned: {0}")]
    TenantNotProvisioned(String),
    #[error("{0}")]
    Backend(String),
}

/// Current revision counters read from the database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revisions {
    pub tenants: HashMap<String, u64>,
    pub instance: u64,
}

/// Port implemented by datastore backends (`PostgresStore`, `SqliteStore`) to feed `snapshot::Holder`.
#[async_trait]
pub trait SnapshotReader: Send + Sync {
    async fn load_snapshot(&self) -> Result<Snapshot, SnapshotError>;
    async fn load_tenant(&self, tenant_id: &str) -> Result<Tenant, SnapshotError>;
    async fn load_kinds(&self) -> Result<(HashMap<String, Kind>, u64), SnapshotError>;
    async fn revisions(&self, tenant_ids: &[String]) -> Result<Revisions, SnapshotError>;
}

pub type ReloadObserver = Arc<dyn Fn(&str, Duration) + Send + Sync>;

/// `Holder` keeps the current snapshot and tracks per-tenant monotonic confirmation instants.
pub struct Holder {
    reader: Arc<dyn SnapshotReader>,
    cur: RwLock<Option<Arc<Snapshot>>>,
    kinds_confirmed: RwLock<Option<Instant>>,
    tenant_confirmed: RwLock<HashMap<String, Instant>>,
    turn: Semaphore,
    observe: ReloadObserver,
}

impl Holder {
    pub fn new(reader: Arc<dyn SnapshotReader>) -> Self {
        Self {
            reader,
            cur: RwLock::new(None),
            kinds_confirmed: RwLock::new(None),
            tenant_confirmed: RwLock::new(HashMap::new()),
            turn: Semaphore::new(1),
            observe: Arc::new(|_, _| {}),
        }
    }

    pub fn with_reload_observer(mut self, observe: ReloadObserver) -> Self {
        self.observe = observe;
        self
    }

    /// Reads the full snapshot and replaces the current one. On error the current snapshot stays.
    pub async fn load(&self) -> Result<(), SnapshotError> {
        let _permit = self
            .turn
            .acquire()
            .await
            .map_err(|e| SnapshotError::Backend(e.to_string()))?;
        let started = Instant::now();
        let snap = self.reader.load_snapshot().await?;
        (self.observe)(SCOPE_FULL, started.elapsed());
        let tenant_ids: Vec<String> = snap.tenants.keys().cloned().collect();
        *self.cur.write() = Some(Arc::new(snap));
        for id in tenant_ids {
            self.confirm_tenant(&id, started);
        }
        self.confirm_kinds(started);
        Ok(())
    }

    /// Returns the snapshot checks evaluate against, or `None` before the first `load`.
    pub fn current(&self) -> Option<Arc<Snapshot>> {
        self.cur.read().clone()
    }

    /// Reads one tenant and swaps it in, sharing every other tenant. A tenant no longer provisioned is dropped.
    pub async fn reload_tenant(&self, tenant_id: &str) -> Result<(), SnapshotError> {
        self.reload_tenant_when(tenant_id, None).await
    }

    async fn reload_tenant_when(
        &self,
        tenant_id: &str,
        done: Option<&(dyn Fn(&Snapshot) -> bool + Send + Sync)>,
    ) -> Result<(), SnapshotError> {
        let _permit = self
            .turn
            .acquire()
            .await
            .map_err(|e| SnapshotError::Backend(e.to_string()))?;
        let Some(cur) = self.current() else {
            return Err(SnapshotError::NotLoaded);
        };
        if let Some(check_done) = done
            && check_done(&cur)
        {
            return Ok(());
        }
        let started = Instant::now();
        let tenant = match self.reader.load_tenant(tenant_id).await {
            Ok(t) => Some(t),
            Err(SnapshotError::TenantNotProvisioned(_)) => None,
            Err(e) => return Err(e),
        };
        (self.observe)(SCOPE_TENANT, started.elapsed());
        if tenant.is_none() && !cur.tenants.contains_key(tenant_id) {
            return Ok(());
        }
        let mut next = (*cur).clone();
        match tenant {
            Some(t) => {
                next.tenants.insert(t.id.clone(), t);
                *self.cur.write() = Some(Arc::new(next));
                self.confirm_tenant(tenant_id, started);
            }
            None => {
                next.tenants.remove(tenant_id);
                *self.cur.write() = Some(Arc::new(next));
                self.tenant_confirmed.write().remove(tenant_id);
            }
        }
        Ok(())
    }

    /// Reads the shared kinds and the instance revision and swaps them in.
    pub async fn reload_kinds(&self) -> Result<(), SnapshotError> {
        self.reload_kinds_when(None).await
    }

    async fn reload_kinds_when(
        &self,
        done: Option<&(dyn Fn(&Snapshot) -> bool + Send + Sync)>,
    ) -> Result<(), SnapshotError> {
        let _permit = self
            .turn
            .acquire()
            .await
            .map_err(|e| SnapshotError::Backend(e.to_string()))?;
        let Some(cur) = self.current() else {
            return Err(SnapshotError::NotLoaded);
        };
        if let Some(check_done) = done
            && check_done(&cur)
        {
            return Ok(());
        }
        let started = Instant::now();
        let (kinds, rev) = self.reader.load_kinds().await?;
        (self.observe)(SCOPE_KINDS, started.elapsed());
        let mut next = (*cur).clone();
        next.kinds = kinds;
        next.instance_revision = rev;
        *self.cur.write() = Some(Arc::new(next));
        self.confirm_kinds(started);
        Ok(())
    }

    /// Brings the whole snapshot up to the database.
    pub async fn refresh(&self) -> Result<(), SnapshotError> {
        let Some(cur) = self.current() else {
            return Err(SnapshotError::NotLoaded);
        };
        let tenants: Vec<String> = cur.tenants.keys().cloned().collect();
        self.catch_up(&tenants).await
    }

    /// Reads the revisions of `tenants` and of the instance once, and reloads each one the snapshot is behind on.
    pub async fn catch_up(&self, tenants: &[String]) -> Result<(), SnapshotError> {
        if self.current().is_none() {
            return Err(SnapshotError::NotLoaded);
        }
        let started = Instant::now();
        let revs = self.reader.revisions(tenants).await?;
        let Some(cur) = self.current() else {
            return Err(SnapshotError::NotLoaded);
        };
        let mut errs = Vec::new();
        if revs.instance > cur.instance_revision {
            let target_inst = revs.instance;
            let reached = move |s: &Snapshot| s.instance_revision >= target_inst;
            if let Err(e) = self.reload_kinds_when(Some(&reached)).await {
                errs.push(e.to_string());
            }
        } else {
            self.confirm_kinds(started);
        }
        for id in tenants {
            let held = cur.tenants.get(id);
            let db_rev = revs.tenants.get(id).copied();
            let in_snapshot = held.is_some();
            let in_database = db_rev.is_some();
            if in_snapshot == in_database
                && (!in_database || db_rev.unwrap_or(0) <= held.map_or(0, |t| t.revision))
            {
                if let Some(latest) = self.current()
                    && latest.tenants.contains_key(id)
                {
                    self.confirm_tenant(id, started);
                }
                continue;
            }
            let id_clone = id.clone();
            let target_rev = db_rev.unwrap_or(0);
            let reached = move |s: &Snapshot| {
                let t = s.tenants.get(&id_clone);
                t.is_some() == in_database
                    && (!in_database || t.map_or(0, |x| x.revision) >= target_rev)
            };
            if let Err(e) = self.reload_tenant_when(id, Some(&reached)).await {
                errs.push(e.to_string());
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(SnapshotError::Backend(errs.join("; ")))
        }
    }

    /// Returns when `tenant`'s policy and the shared kinds were last both known current (the earlier of the two).
    pub fn confirmed(&self, tenant: &str) -> Option<Instant> {
        let kinds = *self.kinds_confirmed.read();
        let cur = self.current();
        let (Some(kinds_at), Some(snap)) = (kinds, cur) else {
            return None;
        };
        if !snap.tenants.contains_key(tenant) {
            return Some(kinds_at);
        }
        let Some(tenant_at) = self.tenant_confirmed.read().get(tenant).copied() else {
            return Some(kinds_at);
        };
        Some(tenant_at.min(kinds_at))
    }

    /// Brings `tenant` up to the database for read-your-writes at `rev` and `instance_rev`, waiting up to `timeout` on failed DB reads.
    pub async fn at_least(
        &self,
        tenant: &str,
        rev: u64,
        instance_rev: u64,
        timeout: Duration,
    ) -> Result<Arc<Snapshot>, SnapshotError> {
        let Some(cur) = self.current() else {
            return Err(SnapshotError::NotLoaded);
        };
        let reached = |s: &Snapshot| {
            s.tenants
                .get(tenant)
                .is_some_and(|t| t.revision >= rev && s.instance_revision >= instance_rev)
        };
        if reached(&cur) {
            return Ok(cur);
        }
        let deadline = Instant::now() + timeout;
        let mut pause = RETRY_INTERVAL;
        let tenant_list = vec![tenant.to_string()];
        loop {
            let err = self.catch_up(&tenant_list).await;
            if let Some(latest) = self.current()
                && (err.is_ok() || reached(&latest))
            {
                return Ok(latest);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(err
                    .err()
                    .unwrap_or_else(|| SnapshotError::Backend("timeout".to_string())));
            }
            let wait = pause.min(deadline.saturating_duration_since(now));
            tokio::time::sleep(wait).await;
            pause = (pause * 2).min(MAX_RETRY_INTERVAL);
        }
    }

    fn confirm_kinds(&self, t: Instant) {
        let mut guard = self.kinds_confirmed.write();
        if guard.is_none_or(|old| t > old) {
            *guard = Some(t);
        }
    }

    fn confirm_tenant(&self, id: &str, t: Instant) {
        let mut guard = self.tenant_confirmed.write();
        match guard.get_mut(id) {
            Some(old) => {
                if t > *old {
                    *old = t;
                }
            }
            None => {
                guard.insert(id.to_string(), t);
            }
        }
    }
}
