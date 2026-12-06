//! Bounded asynchronous JIT subject saver (`server/jit.go`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use latchkey_datastore::Store;
use latchkey_engine::{Holder, Subject, SubjectType};

pub const JIT_QUEUE_SIZE: usize = 1024;
pub const JIT_SEEN_LIMIT: usize = 10_000;
pub const JIT_FORGET_AFTER: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct JitKey {
    tenant: String,
    id: String,
}

/// Bounded asynchronous worker that persists first-seen authenticated users (`source = "jit"`).
#[derive(Clone)]
pub struct JitSaver {
    seen: Arc<Mutex<HashMap<JitKey, Instant>>>,
    tx: mpsc::Sender<JitKey>,
}

impl JitSaver {
    pub fn new(store: Arc<dyn Store>, snapshots: Arc<Holder>) -> Self {
        let seen: Arc<Mutex<HashMap<JitKey, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
        let (tx, mut rx) = mpsc::channel::<JitKey>(JIT_QUEUE_SIZE);
        let seen_bg = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Some(k) = rx.recv().await {
                let subj = Subject::user(&k.id);
                match store.save_jit_subject(&k.tenant, &subj).await {
                    Ok(true) => {
                        let _ = snapshots.reload_tenant(&k.tenant).await;
                    }
                    Ok(false) => {}
                    Err(_) => {
                        if let Ok(mut guard) = seen_bg.lock() {
                            guard.remove(&k);
                        }
                    }
                }
            }
        });
        Self { seen, tx }
    }

    pub fn observe(&self, tenant: &str, s: &Subject) {
        if s.r#type != SubjectType::User || s.id.is_empty() || tenant.is_empty() {
            return;
        }
        let key = JitKey {
            tenant: tenant.to_string(),
            id: s.id.clone(),
        };
        let now = Instant::now();
        {
            let Ok(mut guard) = self.seen.lock() else {
                return;
            };
            if let Some(&at) = guard.get(&key)
                && now.duration_since(at) < JIT_FORGET_AFTER
            {
                return;
            }
            if guard.len() >= JIT_SEEN_LIMIT {
                guard.retain(|_, v| now.duration_since(*v) < JIT_FORGET_AFTER);
                if guard.len() >= JIT_SEEN_LIMIT {
                    guard.clear();
                }
            }
            guard.insert(key.clone(), now);
        }
        if self.tx.try_send(key.clone()).is_err()
            && let Ok(mut guard) = self.seen.lock()
        {
            guard.remove(&key);
        }
    }
}
