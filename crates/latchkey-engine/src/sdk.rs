//! Product SDK: `Registration`, `Interceptor`, `Authorizer`, `Purger`, `Remote`, HTTP guard, and `modules-identity` bridge.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use tokio::sync::mpsc;

use latchkey_proto::{
    AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE, ActionList,
    BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE, CheckBatchRequest, CheckBatchResponse, CheckRequest,
    ConnectCode, ConnectError, ConnectRequest, ConnectResponse,
    DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE, DenyReason, DynamicMessage, Kind,
    PurgeResourceRequest, PurgeResourceResponse, RegisterDomainRequest, RegisterDomainResponse,
    Requirement, ServiceDescriptor, Subject, SubjectType,
};

use crate::cache::{CheckItem, DecisionCache, subject_string};
use crate::compile::{
    Access, CompiledMethod, CompiledRequirement, Compiler, RegistrationOptions, sorted_actions,
    valid_name_ident,
};
use crate::mode::Mode;
use crate::semver::is_semver;

pub const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_millis(500);
pub const DEFAULT_DECISION_CACHE_TTL: Duration = Duration::from_secs(2);
pub const MAX_DECISION_CACHE_TTL: Duration = Duration::from_secs(30);
pub const DEFAULT_RECHECK_INTERVAL: Duration = Duration::from_secs(60);
pub const MAX_RECHECK_INTERVAL: Duration = Duration::from_secs(300);

pub const MAX_CHECKS: usize = 1000;
pub const MAX_QUEUED_PURGES: usize = 1000;
pub const MAX_PURGE_ATTEMPTS: usize = 10;

pub const PUSH_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
pub const FIRST_PUSH_WAIT: Duration = Duration::from_secs(1);
pub const LONGEST_PUSH_WAIT: Duration = Duration::from_secs(30);

/// `DomainRegistrar` is the one RPC registration needs (`DomainService/RegisterDomain`).
#[async_trait]
pub trait DomainRegistrar: Send + Sync {
    async fn register_domain(
        &self,
        req: ConnectRequest<RegisterDomainRequest>,
    ) -> Result<ConnectResponse<RegisterDomainResponse>, ConnectError>;
}

/// `Authorizer` answers batch authorization checks (`AuthorizationService/CheckBatch`).
#[async_trait]
pub trait Authorizer: Send + Sync {
    async fn check_batch(
        &self,
        req: ConnectRequest<CheckBatchRequest>,
    ) -> Result<ConnectResponse<CheckBatchResponse>, ConnectError>;
}

/// `Purger` drops a deleted resource's bindings (`BindingService/PurgeResource`).
#[async_trait]
pub trait Purger: Send + Sync {
    async fn purge_resource(
        &self,
        req: ConnectRequest<PurgeResourceRequest>,
    ) -> Result<ConnectResponse<PurgeResourceResponse>, ConnectError>;
}

/// `CallerFunc` reports who a request is from: `(tenant, subject)`.
pub type CallerFunc = Arc<dyn Fn(&http::Extensions) -> Option<(String, Subject)> + Send + Sync>;

/// Bridges `modules_identity::Caller` (from `http::Extensions` or task-local scope) into Latchkey's `CallerFunc`.
pub fn caller_from_modules_identity() -> CallerFunc {
    Arc::new(|ext: &http::Extensions| {
        let caller = modules_identity::caller_from_extensions(ext)
            .cloned()
            .or_else(modules_identity::caller_from_current)?;
        let tenant = if !caller.tenant_external_id.is_empty() {
            caller.tenant_external_id.clone()
        } else {
            caller.tenant.clone()
        };
        if !caller.service.is_empty() {
            Some((tenant, Subject::service(caller.service)))
        } else if !caller.user_id.is_empty() {
            Some((tenant, Subject::user(caller.user_id)))
        } else if !caller.id.is_empty() {
            Some((tenant, Subject::user(caller.id)))
        } else {
            None
        }
    })
}

/// `ParentResolver` resolves the parent resource ID of `child_id` within `tenant`.
#[async_trait]
pub trait ParentResolver: Send + Sync {
    async fn resolve_parent(&self, tenant: &str, child_id: &str) -> Result<String, String>;
}

#[async_trait]
impl<F, Fut> ParentResolver for F
where
    F: Fn(String, String) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = Result<String, String>> + Send,
{
    async fn resolve_parent(&self, tenant: &str, child_id: &str) -> Result<String, String> {
        (self)(tenant.to_string(), child_id.to_string()).await
    }
}

/// `Registration` is a product's compiled annotations.
pub struct Registration {
    push: RegisterDomainRequest,
    pub methods: BTreeMap<String, CompiledMethod>,
    ready: AtomicBool,
    pub first_wait: Duration,
    pub longest_wait: Duration,
    pub attempt_timeout: Duration,
}

impl Registration {
    /// Compiles the Latchkey annotations on `services` under `domain` at `version`.
    pub fn new(
        domain: impl Into<String>,
        version: impl Into<String>,
        services: &[Option<ServiceDescriptor>],
        opts: RegistrationOptions,
    ) -> Result<Arc<Self>, String> {
        let domain = domain.into();
        let version = version.into();
        let mut c = Compiler::new(domain.clone());
        if version.is_empty() {
            c.fail("", "the version is empty");
        } else if !is_semver(&version) {
            c.fail(
                "",
                format!("version {version:?} is not semver, such as 1.4.2 or v1.4.2"),
            );
        }
        if services.is_empty() {
            c.fail("", "no services were passed");
        }
        if domain.is_empty() {
            c.fail("", "the domain is empty");
        } else if !valid_name_ident(&domain) || domain == "latchkey" {
            c.fail(
                "",
                format!("domain {domain:?} is not a lowercase name, or is reserved"),
            );
        } else {
            c.compile(services);
            c.check_retired(&opts);
        }
        c.err()?;

        let mut retired_kinds = opts.retired_kinds;
        retired_kinds.sort();
        retired_kinds.dedup();

        let (display_name, logo_url) = match c.display {
            Some(d) => (d.display_name, d.logo_url),
            None => (String::new(), String::new()),
        };

        let kinds: Vec<Kind> = c.kinds.values().cloned().collect();
        let mut retired_actions = BTreeMap::new();
        for (kind, actions) in opts.retired_actions {
            retired_actions.insert(
                kind,
                ActionList {
                    actions: sorted_actions(&actions),
                },
            );
        }

        let push = RegisterDomainRequest {
            domain,
            kinds,
            version,
            retired_kinds,
            retired_actions,
            display_name,
            logo_url,
            validate_only: false,
        };

        Ok(Arc::new(Self {
            push,
            methods: c.methods,
            ready: AtomicBool::new(false),
            first_wait: FIRST_PUSH_WAIT,
            longest_wait: LONGEST_PUSH_WAIT,
            attempt_timeout: PUSH_ATTEMPT_TIMEOUT,
        }))
    }

    pub fn domain(&self) -> &str {
        &self.push.domain
    }

    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn procedures(&self) -> Vec<String> {
        self.methods.keys().cloned().collect()
    }

    pub fn push_request(&self) -> RegisterDomainRequest {
        self.push.clone()
    }

    /// Sends the domain's kinds once with `RegisterDomain`.
    pub async fn push(&self, registrar: &dyn DomainRegistrar) -> Result<(), ConnectError> {
        let req = ConnectRequest::new(self.push.clone())
            .with_procedure(DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE);
        registrar.register_domain(req).await?;
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Pushes, retrying with exponential backoff until a push succeeds or `cancel` fires.
    pub async fn push_until_done(
        &self,
        registrar: &dyn DomainRegistrar,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut wait = self.first_wait;
        loop {
            if *cancel.borrow() {
                return;
            }
            let attempt = tokio::time::timeout(self.attempt_timeout, self.push(registrar)).await;
            match attempt {
                Ok(Ok(())) => return,
                Ok(Err(e)) => {
                    if needs_a_fix(&e) {
                        tracing::error!(
                            domain = %self.push.domain,
                            retry_in = ?wait,
                            error = %e,
                            "latchkey: registering the domain failed, retrying"
                        );
                    } else {
                        tracing::warn!(
                            domain = %self.push.domain,
                            retry_in = ?wait,
                            error = %e,
                            "latchkey: registering the domain failed, retrying"
                        );
                    }
                }
                Err(_) => {
                    tracing::warn!(
                        domain = %self.push.domain,
                        retry_in = ?wait,
                        "latchkey: registering the domain timed out, retrying"
                    );
                }
            }
            tokio::select! {
                _ = cancel.changed() => {
                    if *cancel.borrow() {
                        return;
                    }
                }
                () = tokio::time::sleep(wait) => {}
            }
            wait = (wait * 2).min(self.longest_wait);
        }
    }

    /// Returns the push as deterministic 2-space indented protobuf JSON with a trailing newline.
    pub fn manifest(&self) -> Result<Vec<u8>, String> {
        let mut out = serde_json::to_vec_pretty(&self.push).map_err(|e| e.to_string())?;
        out.push(b'\n');
        Ok(out)
    }

    /// Builds the `Interceptor` for `mode`.
    pub fn interceptor(
        &self,
        mode: Mode,
        authorizer: Option<Arc<dyn Authorizer>>,
        caller: Option<CallerFunc>,
        opts: InterceptorOptions,
    ) -> Result<Arc<Interceptor>, String> {
        let mut problems = Vec::new();
        match mode {
            Mode::Off => {}
            Mode::Shadow | Mode::Remote | Mode::Embedded => {
                if authorizer.is_none() {
                    problems.push("no Authorizer".to_string());
                }
                if caller.is_none() {
                    problems.push("no CallerFunc".to_string());
                }
            }
            Mode::Invalid(_) => {
                problems.push(format!("unknown mode {mode}"));
            }
        }
        if opts.timeout.is_zero() {
            problems.push("the check timeout must be positive".to_string());
        }
        if opts.ttl > MAX_DECISION_CACHE_TTL {
            problems.push(format!(
                "the decision cache TTL must be between 0 and {MAX_DECISION_CACHE_TTL:?}"
            ));
        }
        if opts.recheck.is_zero() || opts.recheck > MAX_RECHECK_INTERVAL {
            problems.push(format!(
                "the recheck interval must be positive and at most {MAX_RECHECK_INTERVAL:?}"
            ));
        }
        for (child, resolver) in &opts.resolvers {
            if resolver.is_none() {
                problems.push(format!("the parent resolver for {child} is nil"));
            }
        }
        for (procedure, m) in &self.methods {
            for req in &m.requirements {
                if !req.resolve_parent.is_empty()
                    && opts
                        .resolvers
                        .get(&req.resolve_parent)
                        .and_then(Option::as_ref)
                        .is_none()
                {
                    problems.push(format!(
                        "{procedure}: no parent resolver for {}",
                        req.resolve_parent
                    ));
                }
            }
        }
        if !problems.is_empty() {
            return Err(format!("latchkey interceptor: {}", problems.join("; ")));
        }

        let mut kinds = HashMap::with_capacity(self.push.kinds.len());
        for k in &self.push.kinds {
            kinds.insert(k.name.clone(), k.clone());
        }
        let cache = if !opts.ttl.is_zero() && mode != Mode::Embedded {
            Some(DecisionCache::new(opts.ttl))
        } else {
            None
        };
        let (purge_tx, purge_rx) = if opts.purger.is_some() {
            let (tx, rx) = mpsc::channel(MAX_QUEUED_PURGES);
            (Some(tx), Some(tokio::sync::Mutex::new(rx)))
        } else {
            (None, None)
        };

        Ok(Arc::new(Interceptor {
            mode,
            methods: self.methods.clone(),
            kinds,
            authorizer,
            caller,
            opts,
            cache,
            purge_tx,
            purge_rx,
        }))
    }
}

pub fn needs_a_fix(err: &ConnectError) -> bool {
    matches!(
        err.code,
        ConnectCode::InvalidArgument
            | ConnectCode::NotFound
            | ConnectCode::PermissionDenied
            | ConnectCode::Unauthenticated
            | ConnectCode::FailedPrecondition
            | ConnectCode::Unimplemented
    )
}

#[derive(Default, Clone)]
pub struct InterceptorOptions {
    pub resolvers: HashMap<String, Option<Arc<dyn ParentResolver>>>,
    pub timeout: Duration,
    pub ttl: Duration,
    pub recheck: Duration,
    pub purger: Option<Arc<dyn Purger>>,
}

impl InterceptorOptions {
    pub fn new() -> Self {
        Self {
            resolvers: HashMap::new(),
            timeout: DEFAULT_CHECK_TIMEOUT,
            ttl: DEFAULT_DECISION_CACHE_TTL,
            recheck: DEFAULT_RECHECK_INTERVAL,
            purger: None,
        }
    }

    pub fn with_parent_resolver(
        mut self,
        child_kind: impl Into<String>,
        resolver: Arc<dyn ParentResolver>,
    ) -> Self {
        self.resolvers.insert(child_kind.into(), Some(resolver));
        self
    }

    pub fn with_nil_parent_resolver(mut self, child_kind: impl Into<String>) -> Self {
        self.resolvers.insert(child_kind.into(), None);
        self
    }

    pub fn with_check_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_decision_cache_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    pub fn with_recheck_interval(mut self, recheck: Duration) -> Self {
        self.recheck = recheck;
        self
    }

    pub fn with_purger(mut self, purger: Arc<dyn Purger>) -> Self {
        self.purger = Some(purger);
        self
    }
}

#[derive(Debug, Clone)]
struct QueuedPurge {
    tenant: String,
    kind: String,
    id: String,
}

#[derive(Debug, Clone)]
pub struct AdmittedDecision {
    pub tenant: String,
    pub subject: Subject,
    pub checks: Vec<CheckItem>,
    pub purges: Vec<CheckItem>,
}

/// `Interceptor` enforces compiled Latchkey annotations on ConnectRPC handlers and plain HTTP routes.
pub struct Interceptor {
    mode: Mode,
    pub methods: BTreeMap<String, CompiledMethod>,
    kinds: HashMap<String, Kind>,
    authorizer: Option<Arc<dyn Authorizer>>,
    caller: Option<CallerFunc>,
    opts: InterceptorOptions,
    cache: Option<DecisionCache>,
    purge_tx: Option<mpsc::Sender<QueuedPurge>>,
    purge_rx: Option<tokio::sync::Mutex<mpsc::Receiver<QueuedPurge>>>,
}

impl Interceptor {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn serves(&self, path: &str) -> bool {
        self.methods.keys().any(|proc| proc.starts_with(path))
    }

    pub fn cache_len(&self) -> usize {
        self.cache.as_ref().map_or(0, DecisionCache::len)
    }

    /// Authorizes a ConnectRPC request for `procedure` and `msg`.
    pub async fn authorize(
        &self,
        ext: &http::Extensions,
        procedure: &str,
        msg: Option<&DynamicMessage>,
    ) -> Result<AdmittedDecision, ConnectError> {
        if self.mode == Mode::Off {
            return Ok(AdmittedDecision {
                tenant: String::new(),
                subject: Subject::default(),
                checks: Vec::new(),
                purges: Vec::new(),
            });
        }
        let Some(m) = self.methods.get(procedure) else {
            return Err(ConnectError::permission_denied(format!(
                "latchkey: {procedure} is not annotated"
            )));
        };
        let res = self
            .decide(ext, m.access, |tenant| async move {
                self.checks_for(&tenant, m, msg).await
            })
            .await;
        if let Err(ref err) = res
            && !self.mode.enforces()
        {
            tracing::info!(
                mode = %self.mode,
                request = %procedure,
                allowed = false,
                code = %err.code,
                error = %err,
                "latchkey decision"
            );
            return Ok(AdmittedDecision {
                tenant: String::new(),
                subject: Subject::default(),
                checks: Vec::new(),
                purges: Vec::new(),
            });
        }
        res
    }

    /// Enforces a single requirement on a plain HTTP route (`http.go`).
    pub fn check_http_requirement(&self, req: &Requirement, has_id: bool) -> Result<(), String> {
        if req.has_unknown_fields {
            return Err(
                "the requirement has fields this SDK does not know, so upgrade the SDK".to_string(),
            );
        }
        if !req.id_field.is_empty()
            || !req.resolve_parent.is_empty()
            || !req.if_set.is_empty()
            || !req.unless_set.is_empty()
        {
            return Err(
                "a route's requirement takes no id_field, resolve_parent, if_set or unless_set"
                    .to_string(),
            );
        }
        if !req.action.is_valid() {
            return Err(format!("action {} is not in the vocabulary", req.action));
        }
        let Some(k) = self.kinds.get(&req.kind) else {
            return Err(format!("kind {:?} is not registered", req.kind));
        };
        if !k.actions.contains(&req.action) {
            return Err(format!(
                "kind {} does not support {}",
                k.name,
                req.action.as_short_name()
            ));
        }
        if req.action.is_tenant_scoped() && has_id {
            return Err(format!(
                "{} is checked on the tenant, so it takes no idFrom",
                req.action.as_short_name()
            ));
        }
        if !req.action.is_tenant_scoped() && !has_id {
            return Err(format!(
                "{} is checked on one resource, so it needs idFrom",
                req.action.as_short_name()
            ));
        }
        if !req.action.is_tenant_scoped() && !k.parent_kind.is_empty() {
            return Err(format!(
                "{} is a child kind, which is checked through its parent {}",
                k.name, k.parent_kind
            ));
        }
        Ok(())
    }

    /// Evaluates an HTTP route requirement (`http.go`), returning `Ok(())` or `(StatusCode, String)`.
    pub async fn authorize_http(
        &self,
        ext: &http::Extensions,
        req: &Requirement,
        resource_id: Option<String>,
    ) -> Result<(), (StatusCode, String)> {
        if self.mode == Mode::Off {
            return Ok(());
        }
        let kind = req.kind.clone();
        let action = req.action;
        let res = self
            .decide(ext, Access::Requires, |_| async move {
                let mut c = CheckItem {
                    kind,
                    action,
                    id: String::new(),
                };
                if let Some(id) = resource_id {
                    if id.is_empty() {
                        return Err(ConnectError::invalid_argument(
                            "latchkey: the resource id is empty",
                        ));
                    }
                    c.id = id;
                }
                Ok((vec![c], Vec::new()))
            })
            .await;
        match res {
            Ok(_) => Ok(()),
            Err(_) if !self.mode.enforces() => Ok(()),
            Err(err) => {
                let status =
                    StatusCode::from_u16(err.code.http_status()).unwrap_or(StatusCode::FORBIDDEN);
                Err((status, err.to_string()))
            }
        }
    }

    pub fn queue_purges(&self, tenant: &str, deleted: &[CheckItem]) {
        let Some(tx) = &self.purge_tx else {
            return;
        };
        for c in deleted {
            if tx
                .try_send(QueuedPurge {
                    tenant: tenant.to_string(),
                    kind: c.kind.clone(),
                    id: c.id.clone(),
                })
                .is_err()
            {
                tracing::warn!(
                    tenant = %tenant,
                    kind = %c.kind,
                    resource = %c.id,
                    "latchkey purge queue full, dropping a purge"
                );
            }
        }
    }

    /// Runs the background resource purger until `cancel` fires.
    pub async fn run(&self, mut cancel: tokio::sync::watch::Receiver<bool>) {
        let (Some(rx_mutex), Some(purger)) = (&self.purge_rx, &self.opts.purger) else {
            return;
        };
        let mut rx = rx_mutex.lock().await;
        loop {
            let p = tokio::select! {
                _ = cancel.changed() => {
                    if *cancel.borrow() {
                        return;
                    }
                    continue;
                }
                item = rx.recv() => {
                    let Some(item) = item else { return; };
                    item
                }
            };
            self.purge_until_done(purger.as_ref(), &p, &mut cancel)
                .await;
        }
    }

    async fn purge_until_done(
        &self,
        purger: &dyn Purger,
        p: &QueuedPurge,
        cancel: &mut tokio::sync::watch::Receiver<bool>,
    ) {
        let mut wait = FIRST_PUSH_WAIT;
        for attempt in 1..=MAX_PURGE_ATTEMPTS {
            let req = ConnectRequest::new(PurgeResourceRequest {
                tenant: p.tenant.clone(),
                kind: p.kind.clone(),
                resource_id: p.id.clone(),
            })
            .with_procedure(BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE);
            let res = tokio::time::timeout(PUSH_ATTEMPT_TIMEOUT, purger.purge_resource(req)).await;
            match res {
                Ok(Ok(_)) => return,
                Ok(Err(e)) if needs_a_fix(&e) => {
                    tracing::error!(
                        tenant = %p.tenant,
                        kind = %p.kind,
                        resource = %p.id,
                        error = %e,
                        "latchkey purge refused, dropping it"
                    );
                    return;
                }
                Ok(Err(e)) if attempt == MAX_PURGE_ATTEMPTS => {
                    tracing::error!(
                        tenant = %p.tenant,
                        kind = %p.kind,
                        resource = %p.id,
                        error = %e,
                        "latchkey purge kept failing, dropping it"
                    );
                    return;
                }
                Err(_) if attempt == MAX_PURGE_ATTEMPTS => {
                    tracing::error!(
                        tenant = %p.tenant,
                        kind = %p.kind,
                        resource = %p.id,
                        "latchkey purge kept timing out, dropping it"
                    );
                    return;
                }
                _ => {}
            }
            tokio::select! {
                _ = cancel.changed() => {
                    if *cancel.borrow() {
                        return;
                    }
                }
                () = tokio::time::sleep(wait) => {}
            }
            wait = (wait * 2).min(LONGEST_PUSH_WAIT);
        }
    }

    async fn decide<F, Fut>(
        &self,
        ext: &http::Extensions,
        access: Access,
        build: F,
    ) -> Result<AdmittedDecision, ConnectError>
    where
        F: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = Result<(Vec<CheckItem>, Vec<CheckItem>), ConnectError>>,
    {
        if access == Access::Public {
            return Ok(AdmittedDecision {
                tenant: String::new(),
                subject: Subject::default(),
                checks: Vec::new(),
                purges: Vec::new(),
            });
        }
        let Some(caller_fn) = &self.caller else {
            return Err(ConnectError::unauthenticated("latchkey: no caller"));
        };
        let Some((tenant, subject)) = caller_fn(ext) else {
            return Err(ConnectError::unauthenticated("latchkey: no caller"));
        };
        if tenant.is_empty() || subject.id.is_empty() || subject.r#type == SubjectType::Unspecified
        {
            return Err(ConnectError::unauthenticated("latchkey: no caller"));
        }
        if access == Access::Authenticated {
            return Ok(AdmittedDecision {
                tenant,
                subject,
                checks: Vec::new(),
                purges: Vec::new(),
            });
        }
        let (checks, purges) = build(tenant.clone()).await?;
        if checks.is_empty() {
            return Err(ConnectError::permission_denied(
                "latchkey: the request names nothing to check",
            ));
        }
        let cached = checks.len() == 1;
        self.ask(&tenant, &subject, &checks, cached).await?;
        Ok(AdmittedDecision {
            tenant,
            subject,
            checks,
            purges,
        })
    }

    async fn checks_for(
        &self,
        tenant: &str,
        m: &CompiledMethod,
        msg: Option<&DynamicMessage>,
    ) -> Result<(Vec<CheckItem>, Vec<CheckItem>), ConnectError> {
        let mut todo: Vec<(&CompiledRequirement, String)> = Vec::new();
        let mut seen: HashSet<(usize, String)> = HashSet::new();

        for (req_idx, req) in m.requirements.iter().enumerate() {
            let Some(message) = msg else {
                if req.id.is_some() || req.if_set.is_some() || req.unless_set.is_some() {
                    return Err(ConnectError::permission_denied(
                        "latchkey: the request has no message to check",
                    ));
                }
                if seen.insert((req_idx, String::new())) {
                    todo.push((req, String::new()));
                    if todo.len() > MAX_CHECKS {
                        return Err(ConnectError::invalid_argument(format!(
                            "latchkey: the request needs more than {MAX_CHECKS} checks"
                        )));
                    }
                }
                continue;
            };
            if req.if_set.as_ref().is_some_and(|p| !p.present(message))
                || req.unless_set.as_ref().is_some_and(|p| p.present(message))
            {
                continue;
            }
            let Some(id_path) = &req.id else {
                if seen.insert((req_idx, String::new())) {
                    todo.push((req, String::new()));
                    if todo.len() > MAX_CHECKS {
                        return Err(ConnectError::invalid_argument(format!(
                            "latchkey: the request needs more than {MAX_CHECKS} checks"
                        )));
                    }
                }
                continue;
            };
            for id in id_path.values(message) {
                if id.is_empty() {
                    return Err(ConnectError::invalid_argument(format!(
                        "latchkey: {} is empty",
                        id_path.raw
                    )));
                }
                if seen.insert((req_idx, id.clone())) {
                    todo.push((req, id));
                    if todo.len() > MAX_CHECKS {
                        return Err(ConnectError::invalid_argument(format!(
                            "latchkey: the request needs more than {MAX_CHECKS} checks"
                        )));
                    }
                }
            }
        }

        let mut checks = Vec::with_capacity(todo.len());
        let mut purges = Vec::new();
        for (req, id) in todo {
            let mut c = CheckItem {
                kind: req.kind.clone(),
                action: req.action,
                id: id.clone(),
            };
            if !req.resolve_parent.is_empty() {
                let resolver = self
                    .opts
                    .resolvers
                    .get(&req.resolve_parent)
                    .and_then(Option::as_ref)
                    .ok_or_else(|| {
                        ConnectError::permission_denied(format!(
                            "latchkey: no parent for {} {id:?}",
                            req.resolve_parent
                        ))
                    })?;
                let parent = resolver
                    .resolve_parent(tenant, &id)
                    .await
                    .ok()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| {
                        ConnectError::permission_denied(format!(
                            "latchkey: no parent for {} {id:?}",
                            req.resolve_parent
                        ))
                    })?;
                c.id = parent;
            } else if c.action == latchkey_proto::Action::Delete
                && self.kinds.get(&c.kind).is_some_and(|k| k.resource_scoped)
            {
                purges.push(c.clone());
            }
            checks.push(c);
        }
        Ok((checks, purges))
    }

    pub async fn ask(
        &self,
        tenant: &str,
        subject: &Subject,
        checks: &[CheckItem],
        cached: bool,
    ) -> Result<(), ConnectError> {
        let use_cache = cached && self.cache.is_some();
        if use_cache
            && let Some(cache) = &self.cache
            && let Some(d) = cache.get(tenant, subject, &checks[0])
        {
            return denied(d.allowed, subject, &checks[0], d.reason);
        }
        let Some(az) = &self.authorizer else {
            return Err(ConnectError::unavailable(
                "latchkey: authorization is unavailable",
            ));
        };
        let batch = CheckBatchRequest {
            checks: checks
                .iter()
                .map(|c| CheckRequest {
                    tenant: tenant.to_string(),
                    subject: Some(subject.clone()),
                    kind: c.kind.clone(),
                    action: c.action,
                    resource_id: c.id.clone(),
                    min_revision: 0,
                    actor: None,
                    min_instance_revision: 0,
                })
                .collect(),
        };
        let req =
            ConnectRequest::new(batch).with_procedure(AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE);
        let resp = match tokio::time::timeout(self.opts.timeout, az.check_batch(req)).await {
            Ok(Ok(r)) if r.msg.results.len() == checks.len() => r.msg,
            _ => {
                return Err(ConnectError::unavailable(
                    "latchkey: authorization is unavailable",
                ));
            }
        };
        if let Some(cache) = &self.cache {
            cache.seen(tenant, resp.revision, resp.instance_revision);
            if use_cache {
                cache.put(
                    tenant,
                    subject,
                    &checks[0],
                    resp.results[0].allowed,
                    resp.results[0].reason,
                    resp.revision,
                    resp.instance_revision,
                );
            }
        }
        for (c, r) in checks.iter().zip(resp.results.iter()) {
            denied(r.allowed, subject, c, r.reason)?;
        }
        Ok(())
    }
}

fn denied(
    allowed: bool,
    subject: &Subject,
    c: &CheckItem,
    reason: DenyReason,
) -> Result<(), ConnectError> {
    if allowed {
        return Ok(());
    }
    let what = if c.id.is_empty() {
        c.kind.clone()
    } else {
        format!("{} {}", c.kind, c.id)
    };
    let mut msg = format!(
        "latchkey: {} may not {} {what}",
        subject_string(subject),
        c.action.as_short_name()
    );
    let reason_short = reason.as_short_name();
    if !reason_short.is_empty() {
        msg.push_str(&format!(" ({reason_short})"));
    }
    Err(ConnectError::permission_denied(msg))
}

/// `Remote` is a Connect HTTP client implementing `Authorizer`, `Purger`, and `DomainRegistrar`.
#[derive(Clone)]
pub struct Remote {
    client: reqwest::Client,
    addr: String,
    token: Option<String>,
}

impl Remote {
    pub fn new(client: reqwest::Client, addr: impl Into<String>) -> Self {
        Self {
            client,
            addr: addr.into().trim_end_matches('/').to_string(),
            token: None,
        }
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    async fn post<Req: serde::Serialize, Res: serde::de::DeserializeOwned>(
        &self,
        procedure: &str,
        req: ConnectRequest<Req>,
    ) -> Result<ConnectResponse<Res>, ConnectError> {
        let url = format!("{}{procedure}", self.addr);
        let mut builder = self
            .client
            .post(&url)
            .header("Content-Type", "application/json");
        if let Some(t) = &self.token {
            builder = builder.header("Authorization", format!("Bearer {t}"));
        }
        for (k, v) in &req.headers {
            builder = builder.header(k, v);
        }
        let resp = builder
            .json(&req.msg)
            .send()
            .await
            .map_err(|e| ConnectError::unavailable(e.to_string()))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ConnectError::unavailable(e.to_string()))?;
        if !status.is_success() {
            if let Ok(ce) = serde_json::from_slice::<ConnectError>(&bytes) {
                return Err(ce);
            }
            return Err(ConnectError::unavailable(format!("HTTP {status}")));
        }
        let msg: Res = serde_json::from_slice(&bytes)
            .map_err(|e| ConnectError::internal(format!("decode response: {e}")))?;
        Ok(ConnectResponse::new(msg))
    }
}

#[async_trait]
impl Authorizer for Remote {
    async fn check_batch(
        &self,
        req: ConnectRequest<CheckBatchRequest>,
    ) -> Result<ConnectResponse<CheckBatchResponse>, ConnectError> {
        self.post(AUTHORIZATION_SERVICE_CHECK_BATCH_PROCEDURE, req)
            .await
    }
}

#[async_trait]
impl Purger for Remote {
    async fn purge_resource(
        &self,
        req: ConnectRequest<PurgeResourceRequest>,
    ) -> Result<ConnectResponse<PurgeResourceResponse>, ConnectError> {
        self.post(BINDING_SERVICE_PURGE_RESOURCE_PROCEDURE, req)
            .await
    }
}

#[async_trait]
impl DomainRegistrar for Remote {
    async fn register_domain(
        &self,
        req: ConnectRequest<RegisterDomainRequest>,
    ) -> Result<ConnectResponse<RegisterDomainResponse>, ConnectError> {
        self.post(DOMAIN_SERVICE_REGISTER_DOMAIN_PROCEDURE, req)
            .await
    }
}
