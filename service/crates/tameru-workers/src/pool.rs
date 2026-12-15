//! Python worker pool: isolated `python -I -B -P` spawn per tenant,
//! bundle-digest pre-verification, identity handshake, scrubbed env,
//! empty temp CWD, Windows Job Object memory cap, correlation-id echo
//! checks, timeout kill + restart, bounded queue (429), spawn-rate
//! limiting, poison-digest refusal with injectable clock, and
//! `reset_process_state` before session switches.

use crate::job::JobObject;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tameru_wire::{
    correlation_id_raw, member, sha256_bytes, validate_frame, JsonKind, MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Notify, Semaphore};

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
    BundleMismatch { expected: String, actual: String },
    Handshake(String),
    SpawnFailed(String),
    AtCapacity,
    QueueFull,
    AcquireTimeout,
    OversizeRequest { size: usize },
    OversizeResponse { size: usize },
    InvalidRequest(&'static str),
    WorkerDied(String),
    WorkerTimeout,
    PoisonRefused,
    ProtocolViolation(String),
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
    pending_prepares: HashMap<String, Instant>,
    /// spawn→hello-handshake durations (cold-start evidence).
    spawn_times: Vec<Duration>,
    /// `cleared` count from the most recent session-switch reset.
    last_reset_cleared: Option<u64>,
    last_spawn: Instant,
}

struct WorkerSlot {
    tenant: String,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    job: JobObject,
    /// Identity of the session this worker is bound to: `session` plus a
    /// digest of the last `session_config` sent with the reset. A config
    /// change under the same session name still forces a reset.
    session_tag: Option<String>,
    stderr_tail: Arc<Mutex<String>>,
    temp_dir: PathBuf,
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
                last_spawn: Instant::now() - Duration::from_secs(3600),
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
        if frame.len() > MAX_REQUEST_BYTES {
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
        let id_span = member(&validated.members, "id").map(|m| m.value_span);
        let session_tag = session.map(|s| session_tag(s, session_config));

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

        let _permit = self
            .inflight
            .clone()
            .try_acquire_owned()
            .map_err(|_| PoolError::QueueFull)?;

        let mut slot = self.acquire_worker(tenant).await?;
        let result = Box::pin(async {
            if let Some(tag) = session_tag.as_deref() {
                if slot.session_tag.as_deref() != Some(tag) {
                    let reset_reply = self
                        .roundtrip_internal(
                            &mut slot,
                            &self.reset_frame(session.unwrap(), session_config)?,
                            None,
                            None,
                        )
                        .await?;
                    if let Ok(v) = serde_json::from_slice::<Value>(&reset_reply) {
                        if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
                            return Err(PoolError::ProtocolViolation("reset_rejected".into()));
                        }
                        if let Some(cleared) = v.get("cleared").and_then(|x| x.as_u64()) {
                            self.state.lock().unwrap().last_reset_cleared = Some(cleared);
                        }
                    }
                    slot.session_tag = Some(tag.to_string());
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
            let mut st = self.state.lock().unwrap();
            st.pending_prepares.insert(
                correlation_id.to_string(),
                (self.now)() + self.cfg.prepare_ttl,
            );
        }
        Ok(outcome)
    }

    /// Consume a pending prepare correlation (single-use).
    pub fn consume_prepare(&self, correlation_id: &str) -> bool {
        let mut st = self.state.lock().unwrap();
        match st.pending_prepares.remove(correlation_id) {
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
        }
    }

    // ------------------------------------------------------------ workers

    async fn acquire_worker(self: &Arc<Self>, tenant: &str) -> Result<WorkerSlot, PoolError> {
        let deadline = (self.now)() + self.cfg.acquire_timeout;
        loop {
            // 1. Reuse an idle worker for this tenant.
            {
                let mut st = self.state.lock().unwrap();
                if let Some(pos) = st.workers.iter().position(|w| w.tenant == tenant) {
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
            // 3. Wait for a worker to be released.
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
                let earliest = st.last_spawn + self.cfg.spawn_min_interval;
                if now < earliest {
                    Some(earliest - now)
                } else {
                    None
                }
            };
            if let Some(wait) = wait {
                tokio::time::sleep(wait).await;
            }
            self.state.lock().unwrap().last_spawn = (self.now)();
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
            .arg("-P")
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
                            let mut t = tail.lock().unwrap();
                            t.push_str(&String::from_utf8_lossy(&buf[..n]));
                            if t.len() > 64 * 1024 {
                                let cut = t.len() - 64 * 1024;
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
            stderr_tail,
            temp_dir: temp,
        };

        // Identity handshake.
        let hello = serde_json::json!({
            "id": "__hello__",
            "op": "hello",
            "protocol": 4,
        });
        let hello_bytes = serde_json::to_vec(&hello)
            .map_err(|e| PoolError::Config(format!("hello frame: {e}")))?;
        let reply = tokio::time::timeout(
            self.cfg.handshake_timeout,
            self.roundtrip_internal(&mut slot, &hello_bytes, None, None),
        )
        .await
        .map_err(|_| PoolError::Handshake("timeout".into()))?
        .map_err(|e| PoolError::Handshake(format!("{e}; stderr: {}", tail_of(&slot))))?;
        verify_identity(
            &reply,
            &self.cfg.expected_identity,
            &self.cfg.expected_bundle_digest,
        )
        .map_err(|e| {
            let _ = slot.child.start_kill();
            PoolError::Handshake(format!("{e}; stderr: {}", tail_of(&slot)))
        })?;

        {
            let mut st = self.state.lock().unwrap();
            st.spawn_times.push(spawn_started.elapsed());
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

/// Session identity tag: session name + digest of the session config, so
/// a config change under the same name forces a worker reset.
fn session_tag(session: &str, config: Option<&Value>) -> String {
    match config {
        None => session.to_string(),
        Some(c) => {
            let bytes = serde_json::to_vec(c).unwrap_or_default();
            format!("{}:{}", session, sha256_bytes(&bytes))
        }
    }
}

fn tail_of(slot: &WorkerSlot) -> String {
    let t = slot.stderr_tail.lock().unwrap();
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

/// Read one `\n`-terminated frame with a hard byte cap.
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, cap: usize) -> Result<Vec<u8>, PoolError> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 65536];
    loop {
        let n = r
            .read(&mut chunk)
            .await
            .map_err(|e| PoolError::WorkerDied(format!("stdout: {e}")))?;
        if n == 0 {
            return Err(PoolError::WorkerDied("eof".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let mut line = buf[..pos].to_vec();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
        if buf.len() > cap {
            return Err(PoolError::OversizeResponse { size: buf.len() });
        }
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
