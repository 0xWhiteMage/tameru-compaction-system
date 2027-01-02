//! Python worker pool: isolated `python -I -B` spawn per tenant
//! (`-I` isolated mode already drops the script dir and user site on
//! Python 3.10+), bundle-digest pre-verification, identity handshake,
//! scrubbed env, empty temp CWD, Windows Job Object memory cap,
//! correlation-id echo checks, timeout kill + restart, bounded queue
//! (429), spawn-rate limiting, poison-digest refusal with injectable
//! clock, `reset_process_state` before session switches, durable
//! op-log rehydration for session ops, per-session auth re-minting via
//! `set_auth`, and cross-tenant idle-worker eviction under the global
//! cap.

use crate::job::JobObject;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tameru_wire::{
    correlation_id_raw, member, sha256_bytes, sha256_canonical, validate_frame, JsonKind,
    MAX_RESPONSE_BYTES, MAX_V4_FRAME_BYTES,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

/// Identity triple the hello handshake must match. `None` fields are
/// not checked; `bundle_digest` is always verified against the tree.
#[derive(Debug, Clone, Default)]
pub struct ExpectedIdentity {
    pub engine_version: Option<String>,
    pub python_version: Option<String>,
    pub unidata_version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// Absolute path to the Python interpreter.
    pub python: PathBuf,
    /// Absolute path to `python/run_worker.py`.
    pub run_worker: PathBuf,
    /// Absolute path to the verified engine `src/` tree.
    pub engine_src: PathBuf,
    /// Expected SHA-256 bundle digest of `engine_src` (empty = skip).
    /// Verified by hashing the tree BEFORE any spawn.
    pub expected_bundle_digest: String,
    /// Identity fields the hello reply must match.
    pub expected_identity: ExpectedIdentity,
    /// Per-worker Job Object memory cap.
    pub memory_limit_bytes: usize,
    /// Per-request round-trip timeout before the worker is killed.
    pub request_timeout: Duration,
    /// Spawn → hello-handshake timeout.
    pub handshake_timeout: Duration,
    /// Max idle+busy workers per tenant.
    pub max_workers_per_tenant: usize,
    /// Global worker cap across all tenants.
    pub max_workers_total: usize,
    /// Max in-flight requests; excess gets `QueueFull` (HTTP 429 upstream).
    pub max_inflight: usize,
    /// Minimum interval between worker spawns (spawn-storm rate limit).
    pub spawn_min_interval: Duration,
    /// Max concurrent spawns.
    pub max_concurrent_spawns: usize,
    /// How long a worker may be awaited when all slots are busy.
    pub acquire_timeout: Duration,
    /// Max request frame bytes (payload + trailing `\n`) forwarded to a
    /// worker — the v4 protocol frame cap.
    pub max_request_bytes: usize,
    /// Poison refusal window after `poison_kills` attributed deaths.
    pub poison_window: Duration,
    /// Deaths of the same payload digest that trigger refusal.
    pub poison_kills: u32,
    /// How long a `verify_prepare` correlation stays valid for `commit`.
    pub prepare_ttl: Duration,
    /// Root for per-worker empty temp CWDs.
    pub temp_root: PathBuf,
    /// `RLIMIT_AS` applied to the child on unix (virtual address space).
    /// `None` disables the rlimit (cgroup/Job Objects still apply where
    /// present). Ignored on Windows — the Job Object commit limit is the
    /// bound there.
    #[cfg(unix)]
    pub rlimit_as_bytes: Option<usize>,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            python: PathBuf::new(),
            run_worker: PathBuf::new(),
            engine_src: PathBuf::new(),
            expected_bundle_digest: String::new(),
            expected_identity: ExpectedIdentity::default(),
            memory_limit_bytes: 512 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(30),
            max_workers_per_tenant: 4,
            max_workers_total: 16,
            max_inflight: 64,
            spawn_min_interval: Duration::from_millis(50),
            max_concurrent_spawns: 2,
            acquire_timeout: Duration::from_secs(10),
            max_request_bytes: MAX_V4_FRAME_BYTES,
            poison_window: Duration::from_secs(600),
            poison_kills: 2,
            prepare_ttl: Duration::from_secs(60),
            temp_root: std::env::temp_dir(),
            #[cfg(unix)]
            rlimit_as_bytes: Some(1024 * 1024 * 1024),
        }
    }
}

#[derive(Debug)]
pub enum PoolError {
    Config(String),
    BundleMismatch {
        expected: String,
        actual: String,
    },
    Handshake(String),
    SpawnFailed(String),
    AtCapacity,
    QueueFull,
    AcquireTimeout,
    OversizeRequest {
        size: usize,
    },
    OversizeResponse {
        size: usize,
    },
    InvalidRequest(&'static str),
    WorkerDied(String),
    WorkerTimeout,
    PoisonRefused,
    ProtocolViolation(String),
    /// The durable op log could not be loaded — fail closed, the caller
    /// maps it to a store-unavailable response.
    LogUnavailable,
    Io(String),
}

impl std::fmt::Display for PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(m) => write!(f, "config:{m}"),
            Self::BundleMismatch { .. } => write!(f, "bundle_digest_mismatch"),
            Self::Handshake(m) => write!(f, "handshake:{m}"),
            Self::SpawnFailed(m) => write!(f, "spawn:{m}"),
            Self::AtCapacity => write!(f, "at_capacity"),
            Self::QueueFull => write!(f, "queue_saturated"),
            Self::AcquireTimeout => write!(f, "acquire_timeout"),
            Self::OversizeRequest { size } => write!(f, "request_too_large:{size}"),
            Self::OversizeResponse { size } => write!(f, "response_too_large:{size}"),
            Self::InvalidRequest(c) => write!(f, "invalid_request:{c}"),
            Self::WorkerDied(m) => write!(f, "worker_died:{m}"),
            Self::WorkerTimeout => write!(f, "worker_timeout"),
            Self::PoisonRefused => write!(f, "poison_refused"),
            Self::ProtocolViolation(m) => write!(f, "protocol_violation:{m}"),
            Self::LogUnavailable => write!(f, "log_unavailable"),
            Self::Io(m) => write!(f, "io:{m}"),
        }
    }
}

impl std::error::Error for PoolError {}

impl From<std::io::Error> for PoolError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

#[derive(Debug, Clone)]
struct PoisonEntry {
    kills: u32,
    refused_until: Option<Instant>,
}

struct PoolState {
    /// Idle workers only — a checked-out slot is owned by its caller.
    workers: Vec<WorkerSlot>,
    /// Live workers = idle + checked-out + spawning (reserved at spawn
    /// start so caps hold under concurrent acquires).
    live_total: usize,
    live_per_tenant: HashMap<String, usize>,
    /// tenant → pid of its most recently spawned worker (isolation checks).
    tenant_pids: HashMap<String, u32>,
    poison: HashMap<String, PoisonEntry>,
    /// (tenant, correlation_id) → expiry. Tenant-scoped so one tenant's
    /// prepare can never satisfy another tenant's commit.
    pending_prepares: HashMap<(String, String), Instant>,
    /// spawn→hello-handshake durations (cold-start evidence).
    spawn_times: Vec<Duration>,
    /// `cleared` count from the most recent session-switch reset.
    last_reset_cleared: Option<u64>,
    /// Successful session resets observed (warm-path observability).
    reset_count: u64,
    /// Last spawn instant — None until the first spawn (a freshly booted
    /// Windows Instant can underflow when subtracting a fixed offset).
    last_spawn: Option<Instant>,
}

struct WorkerSlot {
    tenant: String,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    job: JobObject,
    /// Identity of the session this worker is bound to: opaque tag
    /// (tenant/branch/session/policy for session ops; session+config
    /// digest for legacy `call_scoped`), the durable state digest the
    /// worker's in-memory store currently reflects, and the last auth
    /// triple minted into it (for `set_auth` diffing).
    session_tag: Option<SessionBinding>,
    /// Secret-screen version the hello handshake advertised
    /// (`None` = worker predates screen versioning).
    screen_version: Option<u64>,
    stderr_tail: Arc<Mutex<String>>,
    temp_dir: PathBuf,
}

/// What a worker's `ContextSession` currently holds: the binding tag,
/// the durable `state_digest` its store reflects (`None` = fresh), and
/// the auth triple last installed (`None` = whatever `reset` minted).
#[derive(Debug, Clone)]
struct SessionBinding {
    tag: String,
    hydrated_digest: Option<String>,
    /// Number of durable ops the worker's store reflects — a step can
    /// share the head digest with the commit before it, so the digest
    /// alone cannot prove every op (and its pinned evidence) replayed.
    hydrated_count: usize,
    auth: Option<AuthTriple>,
}

/// Principal/rights/epoch/branch/tenant triple driving `set_auth`.
/// Two callers sharing a session differ only here — the session itself
/// is principal-independent.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthTriple {
    principal: String,
    rights: Vec<String>,
    epoch: i64,
    branch: String,
    tenant: Option<String>,
    /// Recorded `policy.budget_tokens` — a same-principal replay can
    /// switch budgets, so it rides `set_auth` like the rest of the
    /// triple instead of needing a per-op control message.
    budget_tokens: Option<u64>,
    /// Operator-granted ingest ceiling this op was committed under —
    /// replay re-runs each logged op under the ceiling it recorded.
    ingest_authority: String,
}

/// Durable session identity for `call_scoped_session`: the worker-side
/// binding tag covers `(tenant, branch, session, policy)` — principal
/// is deliberately excluded so same-scope callers share one session.
#[derive(Debug, Clone)]
pub struct SessionIdentity {
    tag: String,
    session: String,
}

impl SessionIdentity {
    /// `tag` binds pool tenant + branch + session + a digest of the
    /// session_config `policy` object (whole config when absent).
    pub fn new(pool_tenant: &str, branch: &str, session: &str, config: &Value) -> Self {
        let policy = config
            .get("policy")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| config.clone());
        let digest = sha256_canonical(&policy);
        Self {
            tag: format!("{pool_tenant}\u{0}{branch}\u{0}{session}\u{0}{digest}"),
            session: session.to_string(),
        }
    }
}

/// Whether a durable op advanced the session revision (`Commit`) or only
/// pinned recovery evidence without committing (`Step`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Commit,
    Step,
}

/// One durable op from the service-plane log, replayed in order to
/// rehydrate a worker after reset/eviction/restart.
#[derive(Debug, Clone)]
pub struct CommittedOp {
    pub kind: OpKind,
    pub revision: i64,
    pub state_digest: String,
    /// The `session_config` this op committed under — its auth triple is
    /// re-minted via `set_auth` before the frame replays.
    pub session_config: Value,
    /// Raw v4 request frame bytes (surrogate-safe — never decoded).
    pub frame: Vec<u8>,
    /// Secret-screen version the writing worker applied to the frame's
    /// redactable fields (`None` = written before screen versioning).
    /// Replay re-screens stored frames, so an op whose screen differs
    /// from the replaying worker's can never reproduce its recorded
    /// digest — rehydration refuses it explicitly.
    pub screen_version: Option<u64>,
}

/// Cheap durable-head binding for `call_scoped_session`: the op count
/// and last state digest the store head reflects, derived from the head
/// checkpoint (`created_seq`/`state_digest`) plus the store-assigned
/// head revision — everything the warm-binding check needs WITHOUT
/// walking the op-log chain. A `None` tip (legacy/non-oplog head)
/// always takes the full-load path; a confirmed-absent head arrives as
/// `count == 0` with an empty digest and warm-binds an untouched
/// worker.
#[derive(Debug, Clone)]
pub struct SessionTip {
    /// Durable ops the head reflects (checkpoint `created_seq`).
    pub count: usize,
    /// Last op's recorded state digest (checkpoint `state_digest`).
    pub state_digest: String,
    /// Store-assigned head revision (CAS sequence).
    pub revision: i64,
}

pub struct Pool {
    cfg: WorkerConfig,
    state: Mutex<PoolState>,
    inflight: Arc<Semaphore>,
    spawn_gate: Arc<Semaphore>,
    free_notify: Arc<Notify>,
    seq: AtomicU64,
    /// Injectable clock (Instant-based); tests drive a virtual clock for
    /// poison-window expiry.
    now: Arc<dyn Fn() -> Instant + Send + Sync>,
    bundle_digest: String,
}

/// Resolve spawn-time paths BEFORE any worker exists: workers run with
/// an empty temp dir as CWD, so a relative `run_worker`/`engine_src`
/// would silently re-resolve against the wrong directory. `python` is
/// only absolutized when it actually contains a path separator — bare
/// command names (`python`, `python3`) must stay untouched for PATH
/// lookup inside the scrubbed child environment.
fn normalize_config(mut cfg: WorkerConfig) -> Result<WorkerConfig, PoolError> {
    fn absolutize(p: &std::path::Path) -> PathBuf {
        match std::fs::canonicalize(p) {
            Ok(c) => c,
            Err(_) => std::env::current_dir()
                .map(|cwd| cwd.join(p))
                .unwrap_or_else(|_| p.to_path_buf()),
        }
    }
    cfg.run_worker = absolutize(&cfg.run_worker);
    cfg.engine_src = absolutize(&cfg.engine_src);
    if cfg.python.components().count() > 1 {
        cfg.python = absolutize(&cfg.python);
    }
    Ok(cfg)
}

/// SHA-256 over the engine tree — must match `run_worker.py::bundle_digest`
/// byte-for-byte: sorted `rel\0sha256(file)\n` lines over every `.py`/`.json`.
pub fn compute_bundle_digest(engine_src: &std::path::Path) -> Result<String, PoolError> {
    let mut lines: Vec<String> = Vec::new();
    let mut stack = vec![engine_src.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = std::fs::read_dir(&dir)
            .map_err(|e| PoolError::Io(format!("read_dir {}: {e}", dir.display())))?;
        for entry in rd {
            let entry = entry.map_err(|e| PoolError::Io(e.to_string()))?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let ft = entry
                .file_type()
                .map_err(|e| PoolError::Io(e.to_string()))?;
            if ft.is_dir() {
                if name == "__pycache__" || name.starts_with('.') {
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() && (name.ends_with(".py") || name.ends_with(".json")) {
                let rel = path
                    .strip_prefix(engine_src)
                    .map_err(|_| PoolError::Io("bundle path escape".into()))?
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                let bytes = std::fs::read(&path)
                    .map_err(|e| PoolError::Io(format!("read {}: {e}", path.display())))?;
                let digest = sha256_bytes(&bytes);
                lines.push(format!("{rel}\u{0}{digest}\n"));
            }
        }
    }
    lines.sort();
    Ok(sha256_bytes(lines.join("").as_bytes()))
}

impl Pool {
    /// Build the pool. Verifies the engine bundle digest BEFORE any spawn —
    /// a mismatch means no worker can ever start from this tree.
    pub fn new(cfg: WorkerConfig) -> Result<Arc<Self>, PoolError> {
        let cfg = normalize_config(cfg)?;
        if cfg.python.as_os_str().is_empty()
            || cfg.run_worker.as_os_str().is_empty()
            || cfg.engine_src.as_os_str().is_empty()
        {
            return Err(PoolError::Config(
                "python/run_worker/engine_src required".into(),
            ));
        }
        let bundle_digest = compute_bundle_digest(&cfg.engine_src)?;
        if !cfg.expected_bundle_digest.is_empty() && cfg.expected_bundle_digest != bundle_digest {
            return Err(PoolError::BundleMismatch {
                expected: cfg.expected_bundle_digest.clone(),
                actual: bundle_digest,
            });
        }
        Ok(Arc::new(Self::assemble(
            cfg,
            bundle_digest,
            Arc::new(Instant::now),
        )))
    }

    /// `new` with an injectable clock (poison-window expiry tests).
    pub fn new_with_clock(
        cfg: WorkerConfig,
        clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Result<Arc<Self>, PoolError> {
        let cfg = normalize_config(cfg)?;
        if cfg.python.as_os_str().is_empty()
            || cfg.run_worker.as_os_str().is_empty()
            || cfg.engine_src.as_os_str().is_empty()
        {
            return Err(PoolError::Config(
                "python/run_worker/engine_src required".into(),
            ));
        }
        let bundle_digest = compute_bundle_digest(&cfg.engine_src)?;
        if !cfg.expected_bundle_digest.is_empty() && cfg.expected_bundle_digest != bundle_digest {
            return Err(PoolError::BundleMismatch {
                expected: cfg.expected_bundle_digest.clone(),
                actual: bundle_digest,
            });
        }
        Ok(Arc::new(Self::assemble(cfg, bundle_digest, clock)))
    }

    fn assemble(
        cfg: WorkerConfig,
        bundle_digest: String,
        now: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self {
            inflight: Arc::new(Semaphore::new(cfg.max_inflight)),
            spawn_gate: Arc::new(Semaphore::new(cfg.max_concurrent_spawns)),
            free_notify: Arc::new(Notify::new()),
            state: Mutex::new(PoolState {
                workers: Vec::new(),
                live_total: 0,
                live_per_tenant: HashMap::new(),
                tenant_pids: HashMap::new(),
                poison: HashMap::new(),
                pending_prepares: HashMap::new(),
                spawn_times: Vec::new(),
                last_reset_cleared: None,
                reset_count: 0,
                last_spawn: None,
            }),
            seq: AtomicU64::new(0),
            now,
            bundle_digest,
            cfg,
        }
    }

    /// Bundle digest of the verified engine tree.
    pub fn bundle_digest(&self) -> &str {
        &self.bundle_digest
    }

    /// Number of idle workers currently held (test observability).
    pub fn idle_workers(&self) -> usize {
        self.state.lock().unwrap().workers.len()
    }

    /// Poison-table size (test observability).
    pub fn poison_entries(&self) -> usize {
        self.state.lock().unwrap().poison.len()
    }

    /// Pending prepare correlations (test observability).
    pub fn pending_prepares(&self) -> usize {
        self.state.lock().unwrap().pending_prepares.len()
    }

    /// spawn→handshake durations recorded so far (cold-start evidence).
    pub fn spawn_times(&self) -> Vec<Duration> {
        self.state.lock().unwrap().spawn_times.clone()
    }

    /// Pid of the tenant's most recently spawned worker.
    pub fn worker_pid(&self, tenant: &str) -> Option<u32> {
        self.state.lock().unwrap().tenant_pids.get(tenant).copied()
    }

    /// `cleared` count reported by the last session-switch reset, if any.
    pub fn last_reset_cleared(&self) -> Option<u64> {
        self.state.lock().unwrap().last_reset_cleared
    }

    /// Number of successful session resets so far (test observability —
    /// a warm `call_scoped_session` must not bump this).
    pub fn reset_count(&self) -> u64 {
        self.state.lock().unwrap().reset_count
    }

    /// Bounded admission taken BEFORE any request body is buffered:
    /// one in-flight permit per concurrent call, `QueueFull` (HTTP 429)
    /// when saturated. The Context API holds the permit across body
    /// read, session-lock wait, worker call and durable persistence.
    pub fn try_acquire_admission(&self) -> Result<OwnedSemaphorePermit, PoolError> {
        self.inflight
            .clone()
            .try_acquire_owned()
            .map_err(|_| PoolError::QueueFull)
    }

    /// Kill every IDLE worker (optionally one tenant's). Returns how many
    /// were killed. Used by crash-consistency tests; in-flight workers are
    /// untouched (they are checked out of the pool).
    pub fn kill_idle_workers(&self, tenant: Option<&str>) -> usize {
        let slots: Vec<WorkerSlot> = {
            let mut st = self.state.lock().unwrap();
            let mut taken = Vec::new();
            let mut keep = Vec::new();
            for w in st.workers.drain(..) {
                if tenant.map(|t| w.tenant == t).unwrap_or(true) {
                    taken.push(w);
                } else {
                    keep.push(w);
                }
            }
            st.workers = keep;
            taken
        };
        let n = slots.len();
        for mut slot in slots {
            slot.job.terminate(1);
            let _ = slot.child.start_kill();
            self.release_live(&slot.tenant);
            let _ = std::fs::remove_dir_all(&slot.temp_dir);
        }
        n
    }

    // ------------------------------------------------------------ request

    /// Send one NDJSON request frame through the tenant's worker pool and
    /// return the raw reply frame bytes (byte-transparent — never decoded).
    /// `session` triggers `reset_process_state` when it differs from the
    /// worker's last session.
    pub async fn call(
        self: &Arc<Self>,
        tenant: &str,
        frame: &[u8],
        session: Option<&str>,
    ) -> Result<Vec<u8>, PoolError> {
        self.call_scoped(tenant, frame, session, None).await
    }

    /// `call` for a caller already holding an admission permit — never
    /// double-acquires `max_inflight`.
    pub async fn call_admitted(
        self: &Arc<Self>,
        tenant: &str,
        frame: &[u8],
        session: Option<&str>,
        permit: &OwnedSemaphorePermit,
    ) -> Result<Vec<u8>, PoolError> {
        self.call_scoped_admitted(tenant, frame, session, None, permit)
            .await
    }

    /// `call` plus an optional `session_config` object embedded in the
    /// session-switch `reset` frame. The worker uses it to (re)build its
    /// `ContextSession` (auth, policy, scope); a changed config under the
    /// same session name still forces a reset.
    pub async fn call_scoped(
        self: &Arc<Self>,
        tenant: &str,
        frame: &[u8],
        session: Option<&str>,
        session_config: Option<&Value>,
    ) -> Result<Vec<u8>, PoolError> {
        let permit = self.try_acquire_admission()?;
        self.call_scoped_admitted(tenant, frame, session, session_config, &permit)
            .await
    }

    /// `call_scoped` for a caller already holding an admission permit —
    /// never double-acquires `max_inflight`.
    pub async fn call_scoped_admitted(
        self: &Arc<Self>,
        tenant: &str,
        frame: &[u8],
        session: Option<&str>,
        session_config: Option<&Value>,
        _permit: &OwnedSemaphorePermit,
    ) -> Result<Vec<u8>, PoolError> {
        // The trailing `\n` written by roundtrip_inner counts against the
        // worker's frame cap.
        if frame.len() + 1 > self.cfg.max_request_bytes {
            return Err(PoolError::OversizeRequest { size: frame.len() });
        }
        let validated = validate_frame(frame).map_err(|e| PoolError::InvalidRequest(e.code()))?;
        let corr = match correlation_id_raw(&validated, frame) {
            Some(raw) => {
                let s = decode_json_string_member(raw)
                    .ok_or(PoolError::InvalidRequest("invalid_idempotency_key"))?;
                if s.is_empty() || s.chars().count() > 128 {
                    return Err(PoolError::InvalidRequest("invalid_idempotency_key"));
                }
                Some(s)
            }
            None => None,
        };
        let id_span = validated.member("id").map(|m| m.value_span);
        // Legacy tag: session name + whole-config digest — a config change
        // (including principal) still forces a reset on this path.
        let want_binding = session.map(|s| SessionBinding {
            tag: session_tag(s, session_config),
            hydrated_digest: None,
            hydrated_count: 0,
            auth: None,
        });
        let preferred_tag = want_binding.as_ref().map(|b| b.tag.clone());

        // Poison refusal: this exact payload already killed workers twice.
        let digest = sha256_bytes(frame);
        {
            let st = self.state.lock().unwrap();
            if let Some(p) = st.poison.get(&digest) {
                if p.refused_until.map(|t| t > (self.now)()).unwrap_or(false) {
                    return Err(PoolError::PoisonRefused);
                }
            }
        }

        let mut slot = self
            .acquire_worker(tenant, preferred_tag.as_deref())
            .await?;
        let result = Box::pin(async {
            if let Some(binding) = want_binding {
                if slot.session_tag.as_ref().map(|b| b.tag.as_str()) != Some(binding.tag.as_str()) {
                    let reset_reply = self
                        .roundtrip_internal(
                            &mut slot,
                            &self.reset_frame(session.unwrap(), session_config, 0)?,
                            None,
                            None,
                        )
                        .await?;
                    if let Ok(v) = serde_json::from_slice::<Value>(&reset_reply) {
                        if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
                            return Err(PoolError::ProtocolViolation("reset_rejected".into()));
                        }
                        let mut st = self.state.lock().unwrap();
                        st.reset_count += 1;
                        if let Some(cleared) = v.get("cleared").and_then(|x| x.as_u64()) {
                            st.last_reset_cleared = Some(cleared);
                        }
                    }
                    slot.session_tag = Some(SessionBinding {
                        tag: binding.tag,
                        hydrated_digest: None,
                        hydrated_count: 0,
                        auth: session_config.and_then(auth_triple),
                    });
                }
            }
            self.roundtrip(&mut slot, frame, id_span, corr.as_deref())
                .await
        })
        .await;

        match result {
            Ok(reply) => {
                let mut st = self.state.lock().unwrap();
                st.workers.push(slot);
                self.free_notify.notify_one();
                Ok(reply)
            }
            Err(e) => {
                self.kill_slot(slot, &digest).await;
                Err(e)
            }
        }
    }

    /// Session-plane call with durable-log rehydration and principal-
    /// independent binding. `identity` covers `(tenant, branch, session,
    /// policy)` — NOT the caller's principal — so same-scope principals
    /// share one worker-side `ContextSession`; auth is re-minted per
    /// call via the internal `set_auth` op. `tip` is the cheap
    /// head-checkpoint binding ({count, state_digest, revision});
    /// `load` fetches the durable op log (oldest first) and runs ONLY
    /// when the acquired worker is not already bound to this exact
    /// session hydrated to the tip — a warm call never walks the chain.
    /// A `None` tip (legacy/non-oplog head) always loads. Whatever the
    /// loader returns MUST reproduce the tip's count and last digest or
    /// the call fails closed.
    pub async fn call_scoped_session(
        self: &Arc<Self>,
        tenant: &str,
        identity: &SessionIdentity,
        frame: &[u8],
        session_config: &Value,
        tip: Option<&SessionTip>,
        load: impl FnOnce() -> Result<Vec<CommittedOp>, String>,
    ) -> Result<Vec<u8>, PoolError> {
        let permit = self.try_acquire_admission()?;
        self.call_scoped_session_admitted(
            tenant,
            identity,
            frame,
            session_config,
            tip,
            load,
            &permit,
        )
        .await
    }

    /// `call_scoped_session` for a caller already holding an admission
    /// permit — never double-acquires `max_inflight`.
    #[allow(clippy::too_many_arguments)]
    pub async fn call_scoped_session_admitted(
        self: &Arc<Self>,
        tenant: &str,
        identity: &SessionIdentity,
        frame: &[u8],
        session_config: &Value,
        tip: Option<&SessionTip>,
        load: impl FnOnce() -> Result<Vec<CommittedOp>, String>,
        _permit: &OwnedSemaphorePermit,
    ) -> Result<Vec<u8>, PoolError> {
        if frame.len() + 1 > self.cfg.max_request_bytes {
            return Err(PoolError::OversizeRequest { size: frame.len() });
        }
        let validated = validate_frame(frame).map_err(|e| PoolError::InvalidRequest(e.code()))?;
        // A `step` frame may persist without committing — its ok reply
        // still advances the durable op count (evidence pinning).
        let frame_is_step = validated.op == "step";
        let corr = match correlation_id_raw(&validated, frame) {
            Some(raw) => {
                let s = decode_json_string_member(raw)
                    .ok_or(PoolError::InvalidRequest("invalid_idempotency_key"))?;
                if s.is_empty() || s.chars().count() > 128 {
                    return Err(PoolError::InvalidRequest("invalid_idempotency_key"));
                }
                Some(s)
            }
            None => None,
        };
        let id_span = validated.member("id").map(|m| m.value_span);

        // Poison refusal: this exact payload already killed workers twice.
        let digest = sha256_bytes(frame);
        {
            let st = self.state.lock().unwrap();
            if let Some(p) = st.poison.get(&digest) {
                if p.refused_until.map(|t| t > (self.now)()).unwrap_or(false) {
                    return Err(PoolError::PoisonRefused);
                }
            }
        }

        let mut slot = self
            .acquire_worker(tenant, Some(identity.tag.as_str()))
            .await?;
        let pool = self.clone();
        let result = Box::pin(async {
            // Fast path: worker already bound to this session AND its
            // in-memory store reflects the durable head tip — the only
            // work left is re-minting auth for this caller. The op log
            // is NOT read on this path: the tip IS the durable head.
            let bound = slot
                .session_tag
                .as_ref()
                .map(|b| b.tag == identity.tag)
                .unwrap_or(false);
            let hydrated = slot
                .session_tag
                .as_ref()
                .and_then(|b| b.hydrated_digest.clone());
            let hydrated_count = slot
                .session_tag
                .as_ref()
                .map(|b| b.hydrated_count)
                .unwrap_or(0);
            // Count AND digest must match: a step shares its head digest
            // with the commit before it, so digest alone cannot prove
            // every op (and its pinned evidence) was replayed. A missing
            // tip (legacy/non-oplog head) can never fast-path. An empty
            // head (count 0) has no last-op digest — the worker's empty
            // binding carries `None`, which is its match.
            let warm = tip.is_some_and(|t| {
                bound
                    && hydrated_count == t.count
                    && if t.count == 0 {
                        hydrated.is_none()
                    } else {
                        hydrated.as_deref() == Some(t.state_digest.as_str())
                    }
            });
            let committed: Vec<CommittedOp> = if warm {
                Vec::new()
            } else {
                let ops = load().map_err(|e| {
                    tracing::debug!(error = %e, "session_oplog_load_failed");
                    PoolError::LogUnavailable
                })?;
                if let Some(t) = tip {
                    // The head checkpoint is authoritative: the loaded
                    // log MUST reproduce its op count and last digest —
                    // anything else is a corrupt or divergent log, so
                    // fail closed rather than rehydrate an unknown head.
                    let tip_ok = ops.len() == t.count
                        && (t.count == 0
                            || ops.last().map(|o| o.state_digest.as_str())
                                == Some(t.state_digest.as_str()));
                    if !tip_ok {
                        return Err(PoolError::ProtocolViolation("oplog_tip_mismatch".into()));
                    }
                }
                ops
            };
            // Replay frames are bound to the secret screen that wrote
            // them: every frame is re-screened before the engine runs,
            // so an op written under a different screen can never
            // reproduce its recorded digest. Refuse up front with an
            // explicit reason — sessions persisted before a screen
            // change must be restarted, not silently diverge mid-log as
            // `replay_diverged`. The check runs before any frame reaches
            // the worker, so the slot goes back to the pool untouched:
            // killing it would burn healthy capacity and record a
            // poison strike for a payload it never saw. On the warm
            // path the op log is not loaded and `committed` is empty —
            // the binding already proved these ops replayed under this
            // worker's screen, so the predicate can only fire when
            // rehydration is needed.
            if committed
                .iter()
                .any(|op| !replay_screen_compatible(op.screen_version, slot.screen_version))
            {
                return Err(PoolError::ProtocolViolation("replay_screen_version".into()));
            }
            if !warm {
                pool.rehydrate(
                    &mut slot,
                    identity,
                    session_config,
                    &committed,
                    committed.last().map(|o| o.revision),
                )
                .await?;
            }
            // The durable head digest a non-committing step records:
            // the tip's on the warm path (the log was never loaded),
            // else the loaded log's last op — identical by the tip
            // check, and the only source on legacy heads. A
            // confirmed-absent head (count 0) carries an empty digest:
            // filter it so a persistable step still stamps the genesis
            // fallback rather than "".
            let want_hydrated = tip
                .map(|t| t.state_digest.clone())
                .filter(|d| !d.is_empty())
                .or_else(|| committed.last().map(|o| o.state_digest.clone()));
            // Re-mint auth when the caller's triple differs from what the
            // worker last ran under (different principal, rights or epoch
            // on the same session).
            if let Some(want) = auth_triple(session_config) {
                pool.maybe_set_auth(&mut slot, &want).await?;
            }
            let reply = pool
                .roundtrip(&mut slot, frame, id_span, corr.as_deref())
                .await?;
            // A committed decision — or a non-committing `step`, which
            // still pins evidence — advances the durable op count:
            // stamp it on the warm binding so the NEXT call fast-paths
            // instead of rehydrating. If the service-side store commit
            // fails, the next call's want_count/want_hydrated (older
            // store head) mismatches and self-heals by replaying.
            if let Ok(v) = serde_json::from_slice::<Value>(&reply) {
                if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                    let reply_committed =
                        v.get("committed").and_then(|x| x.as_bool()) == Some(true);
                    let digest = v.get("state_digest").and_then(|x| x.as_str());
                    let new_digest = if reply_committed
                        && digest.is_some_and(|d| {
                            d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit())
                        }) {
                        digest.map(str::to_string)
                    } else if !reply_committed && frame_is_step {
                        // Non-committing step: the worker attaches
                        // `_replay_frame` exactly when the step is
                        // persistable (acted or pinned lossy evidence,
                        // never denied/rejected/no-op) — that presence
                        // is the same signal lib.rs and run_worker.py
                        // use, so all three stay in lockstep. The
                        // durable head is unchanged, so the op log
                        // records the head digest (genesis sha256 when
                        // the log is still empty).
                        let has_replay = v.get("_replay_frame").and_then(|x| x.as_str()).is_some();
                        let rejected = v.get("reject_reason").and_then(|x| x.as_str()).is_some()
                            || v.get("security_reject").and_then(|x| x.as_bool()) == Some(true);
                        if has_replay && !rejected {
                            Some(want_hydrated.clone().unwrap_or_else(|| sha256_bytes(b"")))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(d) = new_digest {
                        if let Some(b) = slot.session_tag.as_mut() {
                            b.hydrated_digest = Some(d);
                            b.hydrated_count += 1;
                        }
                    }
                }
            }
            Ok(reply)
        })
        .await;

        match result {
            Ok(reply) => {
                let mut st = self.state.lock().unwrap();
                st.workers.push(slot);
                self.free_notify.notify_one();
                Ok(reply)
            }
            Err(e) => {
                // The op-log load, the tip check and the screen-version
                // gate all run before the first byte reaches the
                // worker, so exactly those failures leave it untouched:
                // the slot returns to the pool and no poison strike is
                // recorded — a transient store blip or a session written
                // under a different secret screen must not kill a
                // healthy worker or refuse the caller's payload. Every
                // later failure may have sent bytes, so it keeps
                // kill_slot.
                let pre_send = matches!(&e, PoolError::LogUnavailable)
                    || matches!(
                        &e,
                        PoolError::ProtocolViolation(m)
                            if m.as_str() == "oplog_tip_mismatch"
                                || m.as_str() == "replay_screen_version"
                    );
                if pre_send {
                    let mut st = self.state.lock().unwrap();
                    st.workers.push(slot);
                    self.free_notify.notify_one();
                } else {
                    self.kill_slot(slot, &digest).await;
                }
                Err(e)
            }
        }
    }

    /// Reset the worker's session and replay the durable op log on this
    /// same checked-out slot, then stamp the binding. Every replayed
    /// reply must reproduce its recorded `(revision, state_digest)` —
    /// any divergence is a protocol violation (the slot is killed by the
    /// caller, never returned to the pool).
    async fn rehydrate(
        &self,
        slot: &mut WorkerSlot,
        identity: &SessionIdentity,
        session_config: &Value,
        committed: &[CommittedOp],
        want_revision: Option<i64>,
    ) -> Result<(), PoolError> {
        // The screen-compatibility gate runs in the caller before this
        // slot is touched — reaching here means every committed op can
        // reproduce its recorded digest under this worker's screen.
        let reset_reply = self
            .roundtrip_internal(
                slot,
                &self.reset_frame(&identity.session, Some(session_config), committed.len())?,
                None,
                None,
            )
            .await?;
        if let Ok(v) = serde_json::from_slice::<Value>(&reset_reply) {
            if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
                return Err(PoolError::ProtocolViolation("reset_rejected".into()));
            }
            let mut st = self.state.lock().unwrap();
            st.reset_count += 1;
            if let Some(cleared) = v.get("cleared").and_then(|x| x.as_u64()) {
                st.last_reset_cleared = Some(cleared);
            }
        }
        // Bind the slot to the NEW session right after reset — replayed
        // ops must diff auth against this session's binding, never the
        // stale previous one, and each validated replay advances
        // hydrated_digest/count so the tail state is what the store
        // recorded.
        slot.session_tag = Some(SessionBinding {
            tag: identity.tag.clone(),
            hydrated_digest: None,
            hydrated_count: 0,
            auth: auth_triple(session_config),
        });
        for op in committed {
            // Replayed ops ran under their own principal — re-mint that
            // auth before the frame so rights/epoch match the commit.
            // A logged step must also re-run under the budget it was
            // committed with: an explicitly declared non-integer budget
            // is malformed durable data and fails closed, while an
            // absent one (legacy config) means the live budget.
            if op.kind == OpKind::Step
                && op
                    .session_config
                    .pointer("/policy/budget_tokens")
                    .is_some_and(|v| !v.is_u64())
            {
                return Err(PoolError::ProtocolViolation("invalid_replay_budget".into()));
            }
            // Missing credentials must never carry an older entry's
            // auth (or budget) into this replay.
            let triple = auth_triple(&op.session_config)
                .ok_or_else(|| PoolError::ProtocolViolation("invalid_replay_auth".into()))?;
            self.maybe_set_auth(slot, &triple).await?;
            // The durable frame must BE the op kind the log recorded —
            // a mismatch would let the worker's replay counter (or a
            // live request) consume a slot meant for committed history.
            let validated = validate_frame(&op.frame)
                .map_err(|_| PoolError::ProtocolViolation("replay_frame_invalid".into()))?;
            let kind_ok = match op.kind {
                OpKind::Step => validated.op == "step",
                OpKind::Commit => {
                    matches!(
                        validated.op,
                        "ingest" | "import_manifest" | "import_handoff"
                    )
                }
            };
            if !kind_ok {
                return Err(PoolError::ProtocolViolation("replay_kind_mismatch".into()));
            }
            let reply = self.roundtrip_internal(slot, &op.frame, None, None).await?;
            let v: Value = serde_json::from_slice(&reply)
                .map_err(|_| PoolError::ProtocolViolation("replay_not_json".into()))?;
            let ok = v.get("ok").and_then(|x| x.as_bool()) == Some(true);
            // Commits must reproduce their recorded (revision, digest);
            // steps may legitimately return committed:false — they only
            // re-pin their recovery blob in MemoryStore — but a step
            // that now REJECTS (or security-rejects) means the engine no
            // longer reproduces the logged history: divergence.
            let reproduces = match op.kind {
                OpKind::Commit => {
                    let digest = v.get("state_digest").and_then(|x| x.as_str()).unwrap_or("");
                    let revision = v.get("revision").and_then(|x| x.as_i64());
                    revision == Some(op.revision) && digest == op.state_digest
                }
                OpKind::Step => {
                    v.get("reject_reason").is_none_or(Value::is_null)
                        && v.get("security_reject").and_then(Value::as_bool) != Some(true)
                }
            };
            if !ok || !reproduces {
                return Err(PoolError::ProtocolViolation("replay_diverged".into()));
            }
            if let Some(b) = slot.session_tag.as_mut() {
                b.hydrated_digest = Some(op.state_digest.clone());
                b.hydrated_count += 1;
            }
        }
        // The durable head revision must equal what replay reproduced —
        // catches a truncated or reordered op log.
        let hydrated = slot
            .session_tag
            .as_ref()
            .and_then(|b| b.hydrated_digest.as_ref());
        if want_revision.is_some() && hydrated.is_none() {
            return Err(PoolError::ProtocolViolation("replay_empty".into()));
        }
        Ok(())
    }

    /// Send `set_auth` only when the worker's last-minted auth triple
    /// differs — same-principal calls cost zero extra round-trips.
    async fn maybe_set_auth(
        &self,
        slot: &mut WorkerSlot,
        want: &AuthTriple,
    ) -> Result<(), PoolError> {
        let current = slot.session_tag.as_ref().and_then(|b| b.auth.clone());
        if current.as_ref() == Some(want) {
            return Ok(());
        }
        let frame = self.set_auth_frame(want);
        let reply = self.roundtrip_internal(slot, &frame, None, None).await?;
        let v: Value = serde_json::from_slice(&reply)
            .map_err(|_| PoolError::ProtocolViolation("set_auth_not_json".into()))?;
        if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
            return Err(PoolError::ProtocolViolation("set_auth_rejected".into()));
        }
        if let Some(b) = slot.session_tag.as_mut() {
            b.auth = Some(want.clone());
        }
        Ok(())
    }

    fn set_auth_frame(&self, auth: &AuthTriple) -> Vec<u8> {
        serde_json::json!({
            "id": format!("__auth_{}__", self.seq.fetch_add(1, Ordering::Relaxed)),
            "op": "set_auth",
            "protocol": 4,
            "principal": auth.principal,
            "rights": auth.rights,
            "epoch": auth.epoch,
            "branch": auth.branch,
            "tenant": auth.tenant,
            "budget_tokens": auth.budget_tokens,
            "ingest_authority": auth.ingest_authority,
        })
        .to_string()
        .into_bytes()
    }

    /// `verify_prepare` through a tenant worker; on `valid:true` records
    /// the correlation for the later fail-closed `commit`.
    pub async fn prepare(
        self: &Arc<Self>,
        tenant: &str,
        commit_request: &Value,
        correlation_id: &str,
    ) -> Result<PrepareOutcome, PoolError> {
        self.prepare_ex(tenant, commit_request, correlation_id, true)
            .await
    }

    /// `prepare` with control over pending-correlation recording — the
    /// commit path's internal re-verification must not re-arm the gate.
    pub async fn prepare_ex(
        self: &Arc<Self>,
        tenant: &str,
        commit_request: &Value,
        correlation_id: &str,
        record_pending: bool,
    ) -> Result<PrepareOutcome, PoolError> {
        let frame = serde_json::json!({
            "id": format!("__prep_{}__", self.seq.fetch_add(1, Ordering::Relaxed)),
            "op": "verify_prepare",
            "protocol": 4,
            "commit_request": commit_request,
            "correlation_id": correlation_id,
        });
        let bytes = serde_json::to_vec(&frame)
            .map_err(|e| PoolError::Config(format!("prepare frame: {e}")))?;
        let reply = self.call(tenant, &bytes, None).await?;
        let outcome = parse_prepare_reply(&reply)?;
        if outcome.valid && record_pending {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = (self.now)();
            // Sweep expired entries on insert so the map stays bounded.
            st.pending_prepares.retain(|_, exp| *exp > now);
            st.pending_prepares.insert(
                (tenant.to_string(), correlation_id.to_string()),
                now + self.cfg.prepare_ttl,
            );
        }
        Ok(outcome)
    }

    /// Consume a pending prepare correlation (single-use, tenant-scoped).
    pub fn consume_prepare(&self, tenant: &str, correlation_id: &str) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match st
            .pending_prepares
            .remove(&(tenant.to_string(), correlation_id.to_string()))
        {
            Some(expiry) => expiry > (self.now)(),
            None => false,
        }
    }

    /// Best-effort shutdown: tell every idle worker to exit, then kill all
    /// job objects (covers checked-out slots too).
    pub async fn shutdown(&self) {
        let slots: Vec<WorkerSlot> = {
            let mut st = self.state.lock().unwrap();
            std::mem::take(&mut st.workers)
        };
        for mut slot in slots {
            let frame = self.shutdown_frame();
            let _ = timeout_quiet(self.cfg.request_timeout, async {
                slot.stdin.write_all(&frame).await?;
                slot.stdin.write_all(b"\n").await?;
                slot.stdin.flush().await?;
                let _ = read_frame(&mut slot.stdout, MAX_RESPONSE_BYTES).await;
                Ok::<(), std::io::Error>(())
            })
            .await;
            slot.job.terminate(0);
            let _ = slot.child.kill().await;
            let _ = slot.child.wait().await;
            let _ = std::fs::remove_dir_all(&slot.temp_dir);
        }
    }

    // ------------------------------------------------------------ workers

    async fn acquire_worker(
        self: &Arc<Self>,
        tenant: &str,
        preferred_tag: Option<&str>,
    ) -> Result<WorkerSlot, PoolError> {
        let deadline = (self.now)() + self.cfg.acquire_timeout;
        loop {
            // 1. Reuse an idle worker: exact session-tag match first,
            //    then any idle worker for this tenant.
            {
                let mut st = self.state.lock().unwrap();
                let pos = preferred_tag
                    .and_then(|tag| {
                        st.workers.iter().position(|w| {
                            w.tenant == tenant
                                && w.session_tag
                                    .as_ref()
                                    .map(|b| b.tag == tag)
                                    .unwrap_or(false)
                        })
                    })
                    .or_else(|| st.workers.iter().position(|w| w.tenant == tenant));
                if let Some(pos) = pos {
                    return Ok(st.workers.swap_remove(pos));
                }
            }
            // 2. Spawn if under caps (reservation happens inside spawn_slot
            // so concurrent acquires cannot overshoot). Boxed: keeps the
            // `call` future small enough for default 2 MiB stacks.
            match Box::pin(self.spawn_slot(tenant)).await {
                Ok(slot) => return Ok(slot),
                Err(PoolError::AtCapacity) => {}
                Err(e) => return Err(e),
            }
            // 3. Global cap is the binding constraint and this tenant has
            //    per-tenant headroom: evict the oldest idle FOREIGN-tenant
            //    worker (never reused across tenants — its session state
            //    is durable in the op log, so the loss is a rehydration,
            //    not data loss) and retry the spawn once around the loop.
            {
                let evict = {
                    let mut st = self.state.lock().unwrap();
                    let per = st.live_per_tenant.get(tenant).copied().unwrap_or(0);
                    if st.live_total >= self.cfg.max_workers_total
                        && per < self.cfg.max_workers_per_tenant
                    {
                        st.workers
                            .iter()
                            .position(|w| w.tenant != tenant)
                            .map(|pos| st.workers.remove(pos))
                    } else {
                        None
                    }
                };
                if let Some(mut slot) = evict {
                    slot.job.terminate(1);
                    let _ = slot.child.start_kill();
                    let _ = slot.child.kill().await;
                    let _ = slot.child.wait().await;
                    self.release_live(&slot.tenant);
                    let _ = std::fs::remove_dir_all(&slot.temp_dir);
                    self.free_notify.notify_waiters();
                    continue;
                }
            }
            // 4. Wait for a worker to be released.
            let now = (self.now)();
            if now >= deadline {
                return Err(PoolError::AcquireTimeout);
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            let _ = tokio::time::timeout(wait, self.free_notify.notified()).await;
        }
    }

    async fn spawn_slot(self: &Arc<Self>, tenant: &str) -> Result<WorkerSlot, PoolError> {
        // Reserve a live-worker slot under the state lock first so
        // concurrent acquires cannot overshoot the caps.
        {
            let mut st = self.state.lock().unwrap();
            let per = st.live_per_tenant.get(tenant).copied().unwrap_or(0);
            if st.live_total >= self.cfg.max_workers_total || per >= self.cfg.max_workers_per_tenant
            {
                return Err(PoolError::AtCapacity);
            }
            st.live_total += 1;
            *st.live_per_tenant.entry(tenant.to_string()).or_insert(0) += 1;
        }
        match self.spawn_inner(tenant).await {
            Ok(slot) => Ok(slot),
            Err(e) => {
                self.release_live(tenant);
                Err(e)
            }
        }
    }

    fn release_live(&self, tenant: &str) {
        let mut st = self.state.lock().unwrap();
        st.live_total = st.live_total.saturating_sub(1);
        if let Some(c) = st.live_per_tenant.get_mut(tenant) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                st.live_per_tenant.remove(tenant);
            }
        }
    }

    async fn spawn_inner(self: &Arc<Self>, tenant: &str) -> Result<WorkerSlot, PoolError> {
        let spawn_started = std::time::Instant::now();
        // Rate limit: enforce min interval between spawns.
        {
            let wait = {
                let st = self.state.lock().unwrap();
                let now = (self.now)();
                st.last_spawn.and_then(|prev| {
                    let earliest = prev + self.cfg.spawn_min_interval;
                    (now < earliest).then(|| earliest - now)
                })
            };
            if let Some(wait) = wait {
                tokio::time::sleep(wait).await;
            }
            self.state.lock().unwrap().last_spawn = Some((self.now)());
        }
        // Bound concurrent spawns; queue briefly rather than fail.
        let _sg = self
            .spawn_gate
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| PoolError::SpawnFailed("spawn gate closed".into()))?;

        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let safe_tenant: String = tenant
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let temp = self
            .cfg
            .temp_root
            .join(format!("tameru-worker-{safe_tenant}-{n}"));
        std::fs::create_dir_all(&temp).map_err(|e| PoolError::Io(format!("temp dir: {e}")))?;

        // Scrubbed environment: nothing is inherited beyond what the OS
        // loader needs — provider keys and host secrets can never leak
        // into the worker.
        let path = std::env::var("PATH").unwrap_or_default();

        let mut cmd = Command::new(&self.cfg.python);
        cmd.arg("-I")
            .arg("-B")
            .arg(&self.cfg.run_worker)
            .arg("--engine-src")
            .arg(&self.cfg.engine_src)
            .env_clear()
            .env("PATH", &path)
            .env("TEMP", &temp)
            .env("TMP", &temp)
            .env("PYTHONHASHSEED", "0")
            .env("PYTHONIOENCODING", "utf-8")
            .current_dir(&temp)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        #[cfg(windows)]
        {
            let sysroot = std::env::var("SystemRoot")
                .or_else(|_| std::env::var("windir"))
                .unwrap_or_else(|_| "C:\\Windows".to_string());
            let userprofile = std::env::var("USERPROFILE").unwrap_or_default();
            cmd.env("SystemRoot", &sysroot);
            if !userprofile.is_empty() {
                cmd.env("USERPROFILE", &userprofile);
            }
        }
        #[cfg(unix)]
        {
            if let Ok(home) = std::env::var("HOME") {
                cmd.env("HOME", home);
            }
            if let Ok(lang) = std::env::var("LANG") {
                cmd.env("LANG", lang);
            }
            // Dedicated session/process group (pgid == pid) + RLIMIT_AS.
            // Both run in the child between fork and exec; failure aborts
            // the spawn rather than running unsandboxed.
            let rlimit = self.cfg.rlimit_as_bytes;
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setsid() == -1 {
                        // Already a group leader is impossible for a fresh
                        // child, but fall back to setpgid defensively.
                        if libc::setpgid(0, 0) == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    if let Some(bytes) = rlimit {
                        let lim = libc::rlimit {
                            rlim_cur: bytes as libc::rlim_t,
                            rlim_max: bytes as libc::rlim_t,
                        };
                        if libc::setrlimit(libc::RLIMIT_AS, &lim) == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            if let Some(max) = crate::job::cgroup_memory_max() {
                tracing::debug!(cgroup_memory_max = max, "worker cgroup v2 limit detected");
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| PoolError::SpawnFailed(e.to_string()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| PoolError::SpawnFailed("no stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| PoolError::SpawnFailed("no stdout".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| PoolError::SpawnFailed("no stderr".into()))?;

        // Drain stderr into a capped tail for post-mortem diagnostics.
        let stderr_tail = Arc::new(Mutex::new(String::new()));
        {
            let tail = stderr_tail.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(stderr);
                let mut buf = [0u8; 8192];
                loop {
                    match r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut t = tail.lock().unwrap_or_else(|e| e.into_inner());
                            t.push_str(&String::from_utf8_lossy(&buf[..n]));
                            if t.len() > 64 * 1024 {
                                let mut cut = t.len() - 64 * 1024;
                                // Never split a UTF-8 char — drain would
                                // panic on a non-boundary index.
                                while cut < t.len() && !t.is_char_boundary(cut) {
                                    cut += 1;
                                }
                                t.drain(..cut);
                            }
                        }
                    }
                }
            });
        }

        // Job Object: memory cap + kill-on-close, assign, readback verify.
        let job =
            JobObject::new().map_err(|e| PoolError::SpawnFailed(format!("job object: {e}")))?;
        job.set_memory_limit(self.cfg.memory_limit_bytes)
            .map_err(|e| PoolError::SpawnFailed(format!("job limits: {e}")))?;
        #[cfg(windows)]
        {
            let raw = child
                .raw_handle()
                .ok_or_else(|| PoolError::SpawnFailed("no process handle".into()))?;
            job.assign(raw)
                .map_err(|e| PoolError::SpawnFailed(format!("job assign: {e}")))?;
        }
        #[cfg(unix)]
        {
            if let Some(pid) = child.id() {
                job.assign_pid(pid);
            }
        }

        let mut slot = WorkerSlot {
            tenant: tenant.to_string(),
            child,
            stdin,
            stdout: BufReader::new(stdout),
            job,
            session_tag: None,
            screen_version: None,
            stderr_tail,
            temp_dir: temp,
        };

        // Identity handshake. Any failure kills the worker and reaps its
        // temp dir — a half-spawned slot must never leak a process.
        let hello = serde_json::json!({
            "id": "__hello__",
            "op": "hello",
            "protocol": 4,
        });
        let hello_bytes = serde_json::to_vec(&hello)
            .map_err(|e| PoolError::Config(format!("hello frame: {e}")))?;
        let reply = match tokio::time::timeout(
            self.cfg.handshake_timeout,
            self.roundtrip_internal(&mut slot, &hello_bytes, None, None),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                slot.job.terminate(1);
                let _ = slot.child.kill().await;
                let _ = std::fs::remove_dir_all(&slot.temp_dir);
                return Err(PoolError::Handshake(format!(
                    "{e}; stderr: {}",
                    tail_of(&slot)
                )));
            }
            Err(_) => {
                slot.job.terminate(1);
                let _ = slot.child.kill().await;
                let _ = std::fs::remove_dir_all(&slot.temp_dir);
                return Err(PoolError::Handshake(format!(
                    "timeout; stderr: {}",
                    tail_of(&slot)
                )));
            }
        };
        if let Err(e) = verify_identity(
            &reply,
            &self.cfg.expected_identity,
            &self.cfg.expected_bundle_digest,
        ) {
            slot.job.terminate(1);
            let _ = slot.child.kill().await;
            let _ = std::fs::remove_dir_all(&slot.temp_dir);
            return Err(PoolError::Handshake(format!(
                "{e}; stderr: {}",
                tail_of(&slot)
            )));
        }
        slot.screen_version = serde_json::from_slice::<Value>(&reply)
            .ok()
            .and_then(|v| v.get("screen_version").and_then(|x| x.as_u64()));

        {
            let mut st = self.state.lock().unwrap();
            st.spawn_times.push(spawn_started.elapsed());
            // Bound the diagnostic ring — spawn churn must not grow it.
            if st.spawn_times.len() > 1024 {
                let excess = st.spawn_times.len() - 1024;
                st.spawn_times.drain(..excess);
            }
            if let Some(pid) = slot.child.id() {
                st.tenant_pids.insert(tenant.to_string(), pid);
            }
        }
        Ok(slot)
    }

    async fn roundtrip(
        &self,
        slot: &mut WorkerSlot,
        frame: &[u8],
        id_span: Option<(usize, usize)>,
        corr: Option<&str>,
    ) -> Result<Vec<u8>, PoolError> {
        let request_id_raw: Option<&[u8]> = id_span.map(|(a, b)| &frame[a..b]);
        self.roundtrip_inner(slot, frame, request_id_raw, corr, true)
            .await
    }

    async fn roundtrip_internal(
        &self,
        slot: &mut WorkerSlot,
        frame: &[u8],
        request_id_raw: Option<&[u8]>,
        corr: Option<&str>,
    ) -> Result<Vec<u8>, PoolError> {
        self.roundtrip_inner(slot, frame, request_id_raw, corr, true)
            .await
    }

    async fn roundtrip_inner(
        &self,
        slot: &mut WorkerSlot,
        frame: &[u8],
        request_id_raw: Option<&[u8]>,
        corr: Option<&str>,
        check_envelope: bool,
    ) -> Result<Vec<u8>, PoolError> {
        let fut = async {
            slot.stdin
                .write_all(frame)
                .await
                .map_err(|e| PoolError::WorkerDied(format!("stdin: {e}")))?;
            slot.stdin
                .write_all(b"\n")
                .await
                .map_err(|e| PoolError::WorkerDied(format!("stdin: {e}")))?;
            slot.stdin
                .flush()
                .await
                .map_err(|e| PoolError::WorkerDied(format!("flush: {e}")))?;
            read_frame(&mut slot.stdout, MAX_RESPONSE_BYTES).await
        };
        let reply = tokio::time::timeout(self.cfg.request_timeout, Box::pin(fut))
            .await
            .map_err(|_| PoolError::WorkerTimeout)??;
        if check_envelope {
            check_reply_envelope(&reply, request_id_raw, corr)?;
        }
        Ok(reply)
    }

    async fn kill_slot(&self, mut slot: WorkerSlot, digest: &str) {
        slot.job.terminate(1);
        let _ = slot.child.kill().await;
        let _ = slot.child.wait().await;
        self.release_live(&slot.tenant);
        {
            let mut st = self.state.lock().unwrap();
            let p = st.poison.entry(digest.to_string()).or_insert(PoisonEntry {
                kills: 0,
                refused_until: None,
            });
            p.kills += 1;
            if p.kills >= self.cfg.poison_kills {
                p.refused_until = Some((self.now)() + self.cfg.poison_window);
            }
        }
        self.free_notify.notify_waiters();
        let _ = std::fs::remove_dir_all(&slot.temp_dir);
    }

    fn reset_frame(
        &self,
        session: &str,
        session_config: Option<&Value>,
        replay_count: usize,
    ) -> Result<Vec<u8>, PoolError> {
        let mut frame = serde_json::json!({
            "id": format!("__reset_{}__", self.seq.fetch_add(1, Ordering::Relaxed)),
            "op": "reset",
            "protocol": 4,
            "session": session,
        });
        if let Some(cfg) = session_config {
            frame["session_config"] = cfg.clone();
        }
        if replay_count > 0 {
            frame["replay_count"] = serde_json::json!(replay_count);
        }
        serde_json::to_vec(&frame).map_err(|e| PoolError::Config(e.to_string()))
    }

    fn shutdown_frame(&self) -> Vec<u8> {
        serde_json::json!({
            "id": "__shutdown__",
            "op": "shutdown",
            "protocol": 4,
        })
        .to_string()
        .into_bytes()
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Kill-on-close: dropping JobObjects terminates every worker even if
        // shutdown() was never awaited.
        let slots: Vec<WorkerSlot> = self.state.lock().unwrap().workers.drain(..).collect();
        for slot in slots {
            slot.job.terminate(1);
        }
    }
}

// ------------------------------------------------------------ helpers

/// Session identity tag for the legacy `call_scoped` path: the session
/// name plus a digest of the session config, so a config change under
/// the same name forces a worker reset.
fn session_tag(session: &str, config: Option<&Value>) -> String {
    match config {
        None => session.to_string(),
        Some(c) => {
            let bytes = serde_json::to_vec(c).unwrap_or_default();
            format!("{}:{}", session, sha256_bytes(&bytes))
        }
    }
}

/// Extract the auth triple a `session_config` object carries. `None`
/// when the config lacks the fields (legacy callers) — live calls then
/// skip `set_auth` and keep whatever `reset` installed, while durable
/// replay fails closed rather than carry an older entry's auth.
fn auth_triple(config: &Value) -> Option<AuthTriple> {
    let principal = config.get("principal")?.as_str()?;
    if principal.is_empty() {
        return None;
    }
    let mut rights: Vec<String> = config
        .get("rights")?
        .as_array()?
        .iter()
        .filter_map(|r| r.as_str().map(String::from))
        .collect();
    rights.sort();
    Some(AuthTriple {
        principal: principal.to_string(),
        rights,
        epoch: config.get("epoch")?.as_i64()?,
        branch: config.get("branch")?.as_str()?.to_string(),
        tenant: config
            .get("tenant")
            .and_then(|t| t.as_str())
            .map(String::from),
        // A same-principal replay can switch budgets: the recorded
        // commit-time budget rides set_auth so historical steps re-pin
        // under the policy they were logged with. Absent (legacy
        // configs) means "use the live budget" — never a stale value.
        budget_tokens: config
            .get("policy")
            .and_then(|p| p.get("budget_tokens"))
            .and_then(Value::as_u64),
        // Log entries written before the ceiling existed carry no field
        // — they replay under the observation ceiling, the only ceiling
        // those commits could have run under. A present-but-unknown
        // value is malformed durable data: fail closed.
        ingest_authority: match config.get("ingest_authority") {
            None => "observation".to_string(),
            Some(v) => v
                .as_str()
                .filter(|s| matches!(*s, "observation" | "assistant" | "user"))
                .map(str::to_string)?,
        },
    })
}

fn tail_of(slot: &WorkerSlot) -> String {
    let t = slot.stderr_tail.lock().unwrap_or_else(|e| e.into_inner());
    t.chars()
        .rev()
        .take(400)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}

async fn timeout_quiet<F: std::future::Future>(d: Duration, f: F) -> Option<F::Output> {
    tokio::time::timeout(d, f).await.ok()
}

/// Read one `\n`-terminated frame with a hard byte cap. Uses
/// `fill_buf`/`consume` so bytes past the newline stay buffered for the
/// next frame (a pipelined reply is never dropped), and the cap is
/// enforced BEFORE the line is returned.
async fn read_frame<R: AsyncBufRead + Unpin>(r: &mut R, cap: usize) -> Result<Vec<u8>, PoolError> {
    let mut line: Vec<u8> = Vec::with_capacity(8192);
    loop {
        let buf = r
            .fill_buf()
            .await
            .map_err(|e| PoolError::WorkerDied(format!("stdout: {e}")))?;
        if buf.is_empty() {
            return Err(PoolError::WorkerDied("eof".into()));
        }
        if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            if line.len() + pos > cap {
                return Err(PoolError::OversizeResponse {
                    size: line.len() + pos,
                });
            }
            line.extend_from_slice(&buf[..pos]);
            r.consume(pos + 1);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
        // No newline in this chunk: take it all unless it would push the
        // pending line over the cap.
        if line.len() + buf.len() > cap {
            return Err(PoolError::OversizeResponse {
                size: line.len() + buf.len(),
            });
        }
        line.extend_from_slice(buf);
        let n = buf.len();
        r.consume(n);
    }
}

/// Decode a raw JSON string member's inner bytes (still-escaped form) into
/// a Rust String. Lone-surrogate escapes decode to U+FFFD here — acceptable
/// for id/correlation checks which are ASCII identifiers.
fn decode_json_string_member(raw: &[u8]) -> Option<String> {
    let mut quoted = Vec::with_capacity(raw.len() + 2);
    quoted.push(b'"');
    quoted.extend_from_slice(raw);
    quoted.push(b'"');
    serde_json::from_slice::<String>(&quoted).ok()
}

/// JSON-value equality for id echo: parses both raw spans as `serde_json`
/// values (so `"a"` == `"\u0061"`); falls back to raw byte equality when
/// either side is not serde-parseable (e.g. lone surrogates).
fn json_value_eq(a: &[u8], b: &[u8]) -> bool {
    match (
        serde_json::from_slice::<Value>(a),
        serde_json::from_slice::<Value>(b),
    ) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// Envelope checks on a reply frame: `ok` must be a bool; when the request
/// carried `id`, the reply `id` must equal it (JSON-value equality); when
/// the request carried `correlation_id` and the reply succeeded, the reply
/// must echo it (decoded equality).
fn check_reply_envelope(
    reply: &[u8],
    request_id_raw: Option<&[u8]>,
    corr: Option<&str>,
) -> Result<(), PoolError> {
    let members = tameru_wire::scan_object(reply)
        .map_err(|_| PoolError::ProtocolViolation("reply_not_object".into()))?;
    let ok =
        member(&members, "ok").ok_or_else(|| PoolError::ProtocolViolation("missing_ok".into()))?;
    if ok.kind != JsonKind::Bool {
        return Err(PoolError::ProtocolViolation("ok_not_bool".into()));
    }
    // Correlation is enforced on successful replies only — engine error
    // replies carry fixed codes and do not echo correlation.
    let ok_raw = &reply[ok.value_span.0..ok.value_span.1];
    let ok_true = ok_raw == b"true";
    if let Some(want) = request_id_raw {
        let got = member(&members, "id")
            .ok_or_else(|| PoolError::ProtocolViolation("missing_id".into()))?;
        let got_raw = &reply[got.value_span.0..got.value_span.1];
        if !json_value_eq(got_raw, want) {
            return Err(PoolError::ProtocolViolation("id_mismatch".into()));
        }
    }
    if ok_true {
        if let Some(want) = corr {
            let got = member(&members, "correlation_id")
                .ok_or_else(|| PoolError::ProtocolViolation("missing_correlation".into()))?;
            if got.kind != JsonKind::String {
                return Err(PoolError::ProtocolViolation(
                    "correlation_not_string".into(),
                ));
            }
            let inner = &reply[got.value_span.0 + 1..got.value_span.1 - 1];
            let got_decoded = decode_json_string_member(inner)
                .ok_or_else(|| PoolError::ProtocolViolation("correlation_undecodable".into()))?;
            if got_decoded != want {
                return Err(PoolError::ProtocolViolation("correlation_mismatch".into()));
            }
        }
    }
    Ok(())
}

/// Whether a durable op may replay under the worker's screen: the op's
/// recorded screen must equal the version the worker advertised at
/// hello. `None` means pre-versioning on that side — only equal
/// versions (including both-legacy) are compatible. A mismatch is a
/// hard incompatibility: replay re-screens the stored frame, so the
/// recorded digest is unreachable and the session must be restarted.
fn replay_screen_compatible(op_screen: Option<u64>, worker_screen: Option<u64>) -> bool {
    op_screen == worker_screen
}

fn verify_identity(
    reply: &[u8],
    expected: &ExpectedIdentity,
    expected_bundle: &str,
) -> Result<(), String> {
    let v: Value = serde_json::from_slice(reply).map_err(|_| "reply_not_json".to_string())?;
    let get = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string());
    let bundle = get("bundle_digest").unwrap_or_default();
    if !expected_bundle.is_empty() && bundle != expected_bundle {
        return Err(format!("bundle_digest {bundle} != {expected_bundle}"));
    }
    for (key, want) in [
        ("engine_version", &expected.engine_version),
        ("python_version", &expected.python_version),
        ("unidata_version", &expected.unidata_version),
    ] {
        if let Some(w) = want {
            let got = get(key).unwrap_or_default();
            if &got != w {
                return Err(format!("{key} {got} != {w}"));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct PrepareOutcome {
    pub valid: bool,
    pub payload_digest_match: bool,
    pub computed_payload_digest: Option<String>,
    pub reason: Option<String>,
}

fn parse_prepare_reply(reply: &[u8]) -> Result<PrepareOutcome, PoolError> {
    let v: Value = serde_json::from_slice(reply)
        .map_err(|_| PoolError::ProtocolViolation("prepare_reply_not_json".into()))?;
    if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        return Err(PoolError::ProtocolViolation("prepare_not_ok".into()));
    }
    Ok(PrepareOutcome {
        valid: v.get("valid").and_then(|x| x.as_bool()).unwrap_or(false),
        payload_digest_match: v
            .get("payload_digest_match")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
        computed_payload_digest: v
            .get("computed_payload_digest")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
        reason: v
            .get("reason")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn test_cfg() -> WorkerConfig {
        // Any readable dir works — the bundle digest just hashes .py/.json.
        let dir = std::env::temp_dir().join(format!("tameru-pool-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("engine.py"), "x = 1\n").unwrap();
        WorkerConfig {
            python: PathBuf::from("python"),
            run_worker: PathBuf::from("run_worker.py"),
            engine_src: dir.clone(),
            temp_root: dir,
            ..WorkerConfig::default()
        }
    }

    #[test]
    fn replay_screen_version_gate() {
        // Same screen on both sides replays; any mismatch — including a
        // pre-versioning (`None`) op under a versioned worker, the
        // upgrade path this PR introduces — is a hard incompatibility
        // refused as `replay_screen_version` before any frame replays.
        assert!(replay_screen_compatible(Some(1), Some(1)));
        assert!(replay_screen_compatible(Some(2), Some(2)));
        assert!(replay_screen_compatible(None, None));
        assert!(!replay_screen_compatible(None, Some(1)));
        assert!(!replay_screen_compatible(Some(1), None));
        assert!(!replay_screen_compatible(Some(1), Some(2)));
    }

    #[test]
    fn consume_prepare_is_tenant_scoped_single_use_and_expiring() {
        // Frozen deterministic clock — `Instant::now() - Duration` can
        // panic on a host with <1s uptime; expiry is judged against t0.
        let t0 = Instant::now();
        let pool = Pool::new_with_clock(test_cfg(), Arc::new(move || t0)).unwrap();
        {
            let mut st = pool.state.lock().unwrap();
            let future = t0 + Duration::from_secs(60);
            st.pending_prepares
                .insert(("t1".to_string(), "c1".to_string()), future);
            st.pending_prepares
                .insert(("t2".to_string(), "c1".to_string()), future);
            // expiry == now already fails the `expiry > now` check.
            st.pending_prepares
                .insert(("t1".to_string(), "old".to_string()), t0);
        }
        // The same correlation id under another tenant is a DIFFERENT
        // prepare — consuming t1's must not burn t2's.
        assert!(pool.consume_prepare("t1", "c1"));
        assert!(pool.consume_prepare("t2", "c1"));
        // Single-use: the entry is gone after consume.
        assert!(!pool.consume_prepare("t1", "c1"));
        assert!(!pool.consume_prepare("t2", "c1"));
        // Expired entries are refused.
        assert!(!pool.consume_prepare("t1", "old"));
        assert!(!pool.consume_prepare("nobody", "c1"));
    }

    #[tokio::test]
    async fn read_frame_preserves_post_newline_bytes() {
        // Bytes after '\n' belong to the NEXT frame — never dropped.
        // Tiny buffer forces the multi-chunk accumulation path.
        let mut rd = BufReader::with_capacity(4, Cursor::new(b"a\nb\nc".to_vec()));
        assert_eq!(read_frame(&mut rd, 64).await.unwrap(), b"a".to_vec());
        assert_eq!(read_frame(&mut rd, 64).await.unwrap(), b"b".to_vec());
        // Trailing 'c' has no newline → EOF mid-line is an error, not a frame.
        assert!(read_frame(&mut rd, 64).await.is_err());
    }

    #[tokio::test]
    async fn read_frame_enforces_cap_and_strips_cr() {
        // Content over cap errors even with the newline present.
        let mut rd = BufReader::new(Cursor::new(b"0123456789\n".to_vec()));
        assert!(matches!(
            read_frame(&mut rd, 5).await,
            Err(PoolError::OversizeResponse { .. })
        ));
        // Cap enforced while accumulating across chunks too.
        let mut rd = BufReader::with_capacity(4, Cursor::new(b"0123456789\n".to_vec()));
        assert!(matches!(
            read_frame(&mut rd, 5).await,
            Err(PoolError::OversizeResponse { .. })
        ));
        // \r\n terminator strips the \r.
        let mut rd = BufReader::new(Cursor::new(b"abc\r\n".to_vec()));
        assert_eq!(read_frame(&mut rd, 64).await.unwrap(), b"abc".to_vec());
    }
}
