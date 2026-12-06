//! Single-check decision cache (`cache.go`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use latchkey_proto::{Action, DenyReason, Subject};

pub const MAX_CACHED_DECISIONS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CheckItem {
    pub kind: String,
    pub action: Action,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    tenant: String,
    subject: String,
    check: CheckItem,
}

#[derive(Debug, Clone, Copy)]
pub struct CachedDecision {
    pub allowed: bool,
    pub reason: DenyReason,
    pub expires: Instant,
    pub revision: u64,
    pub instance: u64,
}

struct CacheState {
    decisions: HashMap<CacheKey, CachedDecision>,
    revisions: HashMap<String, u64>,
    instance: u64,
}

/// `DecisionCache` holds single-check decisions for a TTL, invalidating entries older than the newest seen revision.
pub struct DecisionCache {
    ttl: Duration,
    state: Mutex<CacheState>,
}

impl DecisionCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: Mutex::new(CacheState {
                decisions: HashMap::new(),
                revisions: HashMap::new(),
                instance: 0,
            }),
        }
    }

    pub fn get(
        &self,
        tenant: &str,
        subject: &Subject,
        check: &CheckItem,
    ) -> Option<CachedDecision> {
        self.get_at(tenant, subject, check, Instant::now())
    }

    pub fn get_at(
        &self,
        tenant: &str,
        subject: &Subject,
        check: &CheckItem,
        now: Instant,
    ) -> Option<CachedDecision> {
        let mut st = self.state.lock();
        let k = make_key(tenant, subject, check);
        let d = *st.decisions.get(&k)?;
        let min_tenant_rev = st.revisions.get(tenant).copied().unwrap_or(0);
        if now >= d.expires || d.revision < min_tenant_rev || d.instance < st.instance {
            st.decisions.remove(&k);
            return None;
        }
        Some(d)
    }

    pub fn seen(&self, tenant: &str, revision: u64, instance: u64) {
        let mut st = self.state.lock();
        if !st.revisions.contains_key(tenant) && st.revisions.len() >= MAX_CACHED_DECISIONS {
            st.revisions.clear();
            st.decisions.clear();
        }
        let prev = st.revisions.get(tenant).copied().unwrap_or(0);
        st.revisions.insert(tenant.to_string(), prev.max(revision));
        st.instance = st.instance.max(instance);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &self,
        tenant: &str,
        subject: &Subject,
        check: &CheckItem,
        allowed: bool,
        reason: DenyReason,
        revision: u64,
        instance: u64,
    ) {
        self.put_at(
            tenant,
            subject,
            check,
            allowed,
            reason,
            revision,
            instance,
            Instant::now(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_at(
        &self,
        tenant: &str,
        subject: &Subject,
        check: &CheckItem,
        allowed: bool,
        reason: DenyReason,
        revision: u64,
        instance: u64,
        now: Instant,
    ) {
        let mut st = self.state.lock();
        if st.decisions.len() >= MAX_CACHED_DECISIONS {
            st.decisions.clear();
        }
        st.decisions.insert(
            make_key(tenant, subject, check),
            CachedDecision {
                allowed,
                reason,
                expires: now + self.ttl,
                revision,
                instance,
            },
        );
    }

    pub fn len(&self) -> usize {
        self.state.lock().decisions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub fn subject_string(s: &Subject) -> String {
    match s.r#type {
        latchkey_proto::SubjectType::User => format!("user:{}", s.id),
        latchkey_proto::SubjectType::Service => format!("service:{}", s.id),
        latchkey_proto::SubjectType::Unspecified => s.id.clone(),
    }
}

fn make_key(tenant: &str, subject: &Subject, check: &CheckItem) -> CacheKey {
    CacheKey {
        tenant: tenant.to_string(),
        subject: subject_string(subject),
        check: check.clone(),
    }
}
