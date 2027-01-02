//! Tameru Context API — the session-plane HTTP surface.
//!
//! Routes (all POST, JSON in/out):
//!
//! ```text
//! GET  /healthz
//! POST /v1/context/sessions/{session}/ingest
//! POST /v1/context/sessions/{session}/step
//! POST /v1/context/sessions/{session}/compress
//! POST /v1/context/sessions/{session}/restore
//! POST /v1/context/sessions/{session}/state
//! POST /v1/context/sessions/{session}/receipts
//! POST /v1/context/sessions/{session}/export
//! POST /v1/context/sessions/{session}/import
//! ```
//!
//! Every session op requires `Authorization: Bearer <token>`; the
//! principal's `(tenant, branch, rights, epoch)` is minted into the
//! worker's `session_config` on session open, so engine-side authz runs
//! under the caller's identity — the service never elevates rights.
//!
//! Failure policy: auth/security/verdict failures are fail-CLOSED (4xx,
//! fixed error codes, zero worker bytes beyond the rejected call);
//! functional compaction/session errors are fail-OPEN (the engine's own
//! error code is passed through). Error responses are content-free —
//! they carry a fixed `code` string only, never payload text.
//!
//! Durability: every committed session decision is appended to a
//! content-addressed op log in the `tameru-store` CAS (raw frame bytes
//! base64'd so lone surrogates survive) and mirrored as an `svc-*`
//! checkpoint lineage per `(tenant, branch, session)`. On worker
//! restart/eviction/session-switch the pool replays the log to
//! rehydrate the session — the store is authoritative, workers are
//! disposable. Requests on one session serialize on a per-session
//! async lock. Log/mirror failures are logged content-free and never
//! fail the operation (the next call rehydrates from the last durable
//! head).

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tameru_auth::{AuthError, Principal, TokenRegistry};
use tameru_store::types::{
    is_hex64, AuthContext, BlobPolicy, Checkpoint, ScopeKey, StoreCommitRequest, StoreError,
};
use tameru_store::SqliteStore;
use tameru_wire::{
    exceeds_json_depth, member_bytes, scan_object, sha256_bytes, validate_frame,
    MAX_V4_FRAME_BYTES, MAX_V4_JSON_DEPTH,
};
use tameru_workers::{CommittedOp, OpKind, Pool, PoolError, SessionIdentity, SessionTip};

/// Session-op → v4 wire op. The request body is passed through as the
/// v4 params object (closed-schema fields enforced by `validate_frame`).
const OP_MAP: &[(&str, &str)] = &[
    ("ingest", "ingest"),
    ("step", "step"),
    ("compress", "compress"),
    ("restore", "restore"),
    ("state", "session_state"),
    ("receipts", "receipts"),
    ("export", "export_manifest"),
    ("import", "import_manifest"),
];

/// Engine decision ops whose committed replies get CAS-mirrored.
const DECISION_OPS: &[&str] = &["ingest", "step", "import"];

/// Policy defaults for worker-side `ContextSession`s (mirrors the
/// engine's reference `_policy()`).
#[derive(Debug, Clone)]
pub struct SessionDefaults {
    pub strategy: String,
    pub budget_tokens: i64,
    pub pin_count: i64,
    pub policy_epoch: i64,
    pub workspace_fingerprint: String,
}

impl Default for SessionDefaults {
    fn default() -> Self {
        Self {
            strategy: "extract".to_string(),
            budget_tokens: 200_000,
            pin_count: 0,
            policy_epoch: 1,
            workspace_fingerprint: String::new(),
        }
    }
}

pub struct ApiState {
    pub pool: Arc<Pool>,
    pub store: Arc<SqliteStore>,
    pub auth: Arc<TokenRegistry>,
    pub defaults: SessionDefaults,
    /// Lease TTL for CAS commit mirroring (renewed on expiry).
    pub mirror_lease_ttl_seconds: f64,
    /// 32-byte master key for per-session restore-handle derivation —
    /// loaded from (or first written to) the durable store so opaque
    /// handles survive restarts and worker evictions.
    signing_key: [u8; 32],
    /// Max time an authenticated request body may take to arrive while
    /// holding an admission permit — stalled uploads release the slot.
    pub body_read_timeout: std::time::Duration,
    seq: AtomicU64,
    /// scope_id → (lease_epoch, holder_expiry_unix) for mirror commits.
    mirror_leases: Mutex<HashMap<String, (i64, f64)>>,
    /// canonical (tenant, branch, session) → async mutex serializing
    /// every op on that session (worker call + durable commit).
    session_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl ApiState {
    pub fn new(
        pool: Arc<Pool>,
        store: Arc<SqliteStore>,
        auth: Arc<TokenRegistry>,
        defaults: SessionDefaults,
    ) -> Self {
        Self {
            pool,
            store: store.clone(),
            auth,
            defaults,
            mirror_lease_ttl_seconds: 300.0,
            signing_key: load_or_create_signing_key(&store),
            body_read_timeout: std::time::Duration::from_secs(10),
            seq: AtomicU64::new(0),
            mirror_leases: Mutex::new(HashMap::new()),
            session_locks: Mutex::new(HashMap::new()),
        }
    }
}

pub fn router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/context/sessions/{session}/{op}", post(session_op))
        // No pre-handler body cap: auth/op/session validation must run
        // BEFORE any body bytes are buffered; session_op reads the body
        // itself under MAX_V4_FRAME_BYTES and answers 413 on oversize.
        .layer(axum::extract::DefaultBodyLimit::disable())
        .with_state(state)
}

// ------------------------------------------------------------------ auth

fn err(code: StatusCode, err_code: &str) -> Response {
    (code, Json(json!({"ok": false, "error": err_code}))).into_response()
}

fn authenticate(st: &ApiState, headers: &HeaderMap) -> Result<Principal, Response> {
    // Exactly one Authorization header — duplicates are ambiguous and
    // could smuggle a second credential past downstream checks.
    if headers
        .get_all(axum::http::header::AUTHORIZATION)
        .iter()
        .count()
        > 1
    {
        return Err(err(StatusCode::UNAUTHORIZED, "bad_credentials"));
    }
    let header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    st.auth.authenticate(header).map_err(|e| match e {
        AuthError::MissingCredentials => err(StatusCode::UNAUTHORIZED, "missing_credentials"),
        _ => err(StatusCode::UNAUTHORIZED, "bad_credentials"),
    })
}

// ------------------------------------------------------------------ ops

async fn healthz(State(st): State<Arc<ApiState>>) -> Response {
    // Liveness + store reachability. `scope_exists` is a read-only probe
    // — it must NOT allocate a scope row the way `heads` would.
    let probe_scope = ScopeKey {
        tenant: None,
        branch: "healthz".to_string(),
        session: "healthz".to_string(),
    };
    let store_ok = st.store.scope_exists(&probe_scope).is_ok();
    let code = if store_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(json!({"ok": store_ok, "store": store_ok}))).into_response()
}

async fn session_op(
    State(st): State<Arc<ApiState>>,
    Path((session, op)): Path<(String, String)>,
    req: Request,
) -> Response {
    // Auth, op and session validation all run BEFORE the body is read —
    // an unauthenticated or malformed request never pays the buffering
    // cost of an oversized payload.
    let principal = match authenticate(&st, req.headers()) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let v4_op = match OP_MAP.iter().find(|(k, _)| *k == op) {
        Some((_, v)) => *v,
        None => return err(StatusCode::NOT_FOUND, "unknown_op"),
    };
    if !valid_session_id(&session) {
        return err(StatusCode::BAD_REQUEST, "bad_session");
    }
    // Bounded admission BEFORE the body is buffered or the session lock
    // is awaited: authenticated callers queued behind a busy session
    // can never exceed `max_inflight` or pile up unbounded bodies.
    let admission = match st.pool.try_acquire_admission() {
        Ok(p) => p,
        Err(_) => return err(StatusCode::TOO_MANY_REQUESTS, "queue_saturated"),
    };
    // Bounded body read: a stalled authenticated upload must not hold
    // the admission permit (and starve unrelated sessions) forever.
    let body = match tokio::time::timeout(
        st.body_read_timeout,
        axum::body::to_bytes(req.into_body(), MAX_V4_FRAME_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return err(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large"),
        Err(_) => return err(StatusCode::REQUEST_TIMEOUT, "request_timeout"),
    };
    // Depth pre-scan BEFORE the member scanner: scan_object descends
    // recursively, so a nesting bomb must be refused while still flat.
    if exceeds_json_depth(&body, MAX_V4_JSON_DEPTH) {
        return err(StatusCode::BAD_REQUEST, "bad_request");
    }
    // Byte-transparent member scan: caller values keep their raw bytes
    // (lone-surrogate escapes included) — serde_json is never applied to
    // the payload, only to member KEYS for schema checks.
    let members = if body.is_empty() {
        Vec::new()
    } else {
        match scan_object(&body) {
            Ok(m) => m,
            Err(_) => return err(StatusCode::BAD_REQUEST, "bad_request"),
        }
    };
    // Decode each key (escaped reserved keys like \u006f\u0070 decode to
    // "op" and are caught), reject duplicate keys fail-closed — v4's
    // strict decoder refuses them — then reject reserved envelope fields.
    let mut decoded: Vec<(String, &tameru_wire::Member<'_>)> = Vec::with_capacity(members.len());
    for m in &members {
        let quoted = format!("\"{}\"", m.key);
        match serde_json::from_str::<String>(&quoted) {
            Ok(k) => decoded.push((k, m)),
            Err(_) => return err(StatusCode::BAD_REQUEST, "bad_request"),
        }
    }
    let mut seen: HashSet<&str> = HashSet::with_capacity(decoded.len());
    let mut kept: Vec<&tameru_wire::Member<'_>> = Vec::with_capacity(decoded.len());
    let mut has_correlation = false;
    for (k, m) in &decoded {
        if k == "op" || k == "protocol" || k == "id" {
            return err(StatusCode::BAD_REQUEST, "reserved_field");
        }
        if !seen.insert(k.as_str()) {
            return err(StatusCode::BAD_REQUEST, "bad_request");
        }
        if k == "correlation_id" {
            has_correlation = true;
        }
        kept.push(*m);
    }
    // Rebuild the v4 frame by raw concatenation — member values pass
    // through byte-identical, never decoded/re-encoded.
    let seq = st.seq.fetch_add(1, Ordering::Relaxed);
    let mut frame_bytes = Vec::with_capacity(body.len() + 192);
    frame_bytes.extend_from_slice(b"{\"id\":\"ctx-");
    frame_bytes.extend_from_slice(seq.to_string().as_bytes());
    frame_bytes.extend_from_slice(b"\",\"op\":\"");
    frame_bytes.extend_from_slice(v4_op.as_bytes());
    frame_bytes.extend_from_slice(b"\",\"protocol\":4");
    if !has_correlation {
        let corr_seq = st.seq.fetch_add(1, Ordering::Relaxed);
        frame_bytes.extend_from_slice(b",\"correlation_id\":\"corr-");
        frame_bytes.extend_from_slice(corr_seq.to_string().as_bytes());
        frame_bytes.push(b'"');
    }
    for m in &kept {
        frame_bytes.push(b',');
        frame_bytes.push(b'"');
        frame_bytes.extend_from_slice(m.key.as_bytes());
        frame_bytes.extend_from_slice(b"\":");
        frame_bytes.extend_from_slice(member_bytes(&body, m));
    }
    frame_bytes.push(b'}');
    // Closed-schema gate before the worker sees a byte.
    if let Err(e) = tameru_wire::validate_frame(&frame_bytes) {
        return err(StatusCode::BAD_REQUEST, e.code());
    }
    // v4 frame cap counts the trailing `\n` the pool appends; depth is
    // re-checked on the final frame (envelope included) before any
    // worker is acquired.
    if frame_bytes.len() + 1 > MAX_V4_FRAME_BYTES {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large");
    }
    if exceeds_json_depth(&frame_bytes, MAX_V4_JSON_DEPTH) {
        return err(StatusCode::BAD_REQUEST, "bad_request");
    }
    // Distinct tenant identities: `None` and `Some("default")` are
    // different principals — the canonical key keeps them apart for
    // worker isolation, session locks, and handle derivation.
    let tenant = canonical_tenant_key(principal.tenant.as_deref());
    let branch = principal.branch.clone();
    let config = session_config(&st, &principal, &session);
    let identity = SessionIdentity::new(&tenant, &branch, &session, &config);
    // Serialize every op on this session: worker call + durable commit.
    // `tenant` is already the canonical key — `None` and `Some("default")`
    // principals get distinct locks.
    let lock_key = format!("{tenant}\u{0}{branch}\u{0}{session}");
    let session_lock = {
        let mut locks = st.session_locks.lock().unwrap_or_else(|e| e.into_inner());
        // Evict idle entries: strong_count == 1 means only this map
        // holds the Arc — no request is using or waiting on that
        // mutex, so dropping it cannot split a live critical section.
        locks.retain(|_, arc| Arc::strong_count(arc) > 1);
        locks
            .entry(lock_key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _guard = session_lock.lock().await;
    // Durable head: parentage + the pool's warm-binding tip, WITHOUT
    // walking the op-log chain — the pool invokes the loader only when
    // the acquired worker is not already bound to this head, so a warm
    // call costs O(1) store reads. A store read failure fails closed —
    // replaying an unknown head would silently diverge the session.
    let head = match load_session_head(&st, &principal, &session) {
        Ok(h) => h,
        Err(e) => {
            tracing::debug!(error = %e, "session_head_load_failed");
            return err(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable");
        }
    };
    let reply = match st
        .pool
        .call_scoped_session_admitted(
            &tenant,
            &identity,
            &frame_bytes,
            &config,
            head.tip.as_ref(),
            || load_session_ops(&st, &principal, &session, &head),
            &admission,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return pool_error_response(&e),
    };
    let mut reply_json: Value = match serde_json::from_slice(&reply) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_GATEWAY, "protocol_violation"),
    };
    if reply_json.get("ok").and_then(|x| x.as_bool()) == Some(true) {
        // The worker's `_replay_frame` is service-internal (durable op
        // log material) — strip it before ANY response leaves.
        // `_screen_version` binds the op to the secret screen that
        // screened the frame; it is recorded on the op-log node so
        // rehydration can refuse frames a different screen wrote.
        let (replay_frame, screen_version) = match reply_json.as_object_mut() {
            Some(o) => {
                o.remove("_step_result_text");
                (
                    o.remove("_replay_frame")
                        .and_then(|v| v.as_str().map(str::to_string)),
                    o.remove("_screen_version").and_then(|v| v.as_u64()),
                )
            }
            None => (None, None),
        };
        if DECISION_OPS.contains(&op.as_str()) {
            // Fail closed on durable-write failure: the worker's warm
            // binding now mismatches the store head, so the next call
            // rehydrates cleanly from the authoritative log.
            if let Err((status, code)) = persist_session_op(
                &st,
                &principal,
                &op,
                &session,
                &reply_json,
                replay_frame.as_deref(),
                screen_version,
                &config,
                &head,
            ) {
                return err(status, code);
            }
        }
        return (StatusCode::OK, Json(reply_json)).into_response();
    }
    // Engine error reply: fixed code only — never echo payload text.
    let code = reply_json
        .get("error")
        .and_then(|x| x.as_str())
        .unwrap_or("engine_error");
    engine_error_response(code)
}

/// The `session_config` object embedded in the worker's session-switch
/// `reset` frame — the host-minted identity the engine session runs
/// under. Rights come straight from the authenticated principal.
fn session_config(st: &ApiState, p: &Principal, session: &str) -> Value {
    // Per-session handle-signing key: SHA-256 over the persisted master
    // key and the canonical (tenant, branch, session) identity — stable
    // across restarts, distinct per session, never leaves the service.
    // canonical_tenant_key keeps `None` and `Some("default")` apart.
    let handle_key_hex = derive_handle_key_hex(
        &st.signing_key,
        &canonical_tenant_key(p.tenant.as_deref()),
        &p.branch,
        session,
    );
    json!({
        "tenant": p.tenant,
        "branch": p.branch,
        "session_id": session,
        "principal": p.name,
        "rights": p.rights.iter().collect::<Vec<_>>(),
        "epoch": p.epoch,
        // Operator-granted ingest ceiling — the worker screens every
        // wire ingest under it (a wire role can only lower it further).
        "ingest_authority": p.ingest_authority,
        "handle_key_hex": handle_key_hex,
        "policy": {
            "strategy": st.defaults.strategy,
            "budget_tokens": st.defaults.budget_tokens,
            "pin_count": st.defaults.pin_count,
            "policy_epoch": st.defaults.policy_epoch,
            "workspace_fingerprint": st.defaults.workspace_fingerprint,
        },
    })
}

// ------------------------------------------------------------- responses

/// Tenant identity for keys that must distinguish `None` from
/// `Some("default")`: tagged so the two can never collide.
fn canonical_tenant_key(tenant: Option<&str>) -> String {
    match tenant {
        None => "\u{1}none".to_string(),
        Some(t) => format!("\u{2}{t}"),
    }
}

fn engine_error_response(code: &str) -> Response {
    // Engine-supplied codes are echoed to clients — sanitize to the
    // fixed `[a-z0-9_-]` vocabulary so a hostile/buggy worker cannot
    // inject arbitrary text into the error field.
    let safe = if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        "engine_error"
    } else {
        code
    };
    let status = match safe {
        "unauthorised" | "forbidden" | "missing_right" => StatusCode::FORBIDDEN,
        "quota_exceeded" => StatusCode::TOO_MANY_REQUESTS,
        "internal_error" => StatusCode::BAD_GATEWAY,
        "stale_parent" | "stale_lease_epoch" | "stale_policy" => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    };
    err(status, safe)
}

fn pool_error_response(e: &PoolError) -> Response {
    use PoolError::*;
    let (code, msg) = match e {
        QueueFull | AtCapacity => (StatusCode::TOO_MANY_REQUESTS, "queue_saturated"),
        OversizeRequest { .. } => (StatusCode::PAYLOAD_TOO_LARGE, "request_too_large"),
        OversizeResponse { .. } => (StatusCode::BAD_GATEWAY, "response_too_large"),
        PoisonRefused => (StatusCode::FORBIDDEN, "poison_refused"),
        InvalidRequest(c) => (StatusCode::BAD_REQUEST, *c),
        AcquireTimeout => (StatusCode::SERVICE_UNAVAILABLE, "acquire_timeout"),
        WorkerTimeout | WorkerDied(_) => (StatusCode::BAD_GATEWAY, "worker_failed"),
        ProtocolViolation(_) => (StatusCode::BAD_GATEWAY, "protocol_violation"),
        LogUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable"),
        Handshake(_) | SpawnFailed(_) | BundleMismatch { .. } | Config(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "worker_unavailable")
        }
        Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "io_error"),
    };
    err(code, msg)
}

// ------------------------------------------------- durable op log + CAS

/// Mirror lineage branch/scope name for a `(branch, session)` pair:
/// `svc-<branch24>-<session24>-<hash8>` where the hash binds BOTH names
/// — two principals on different branches sharing a session name get
/// isolated mirror lineages. CAS genesis commits may only land on a
/// scope's own branch, so each session mirror gets its own
/// `(tenant, svc-*)` scope partition. Public so operators and tests can
/// locate mirror lineage.
pub fn mirror_branch_name(branch: &str, session: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{branch}\u{0}{session}").as_bytes());
    let suffix: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    let prefix = |s: &str| sanitize_branch(s).chars().take(24).collect::<String>();
    format!("svc-{}-{}-{}", prefix(branch), prefix(session), suffix)
}

/// Cheap durable-head view of a session mirror: the parentage fields
/// the next commit needs plus the pool's warm-binding tip. Deliberately
/// does NOT walk the op-log chain — `tip` is `Some` only for a
/// well-formed `oplog:` head, and the pool loads the chain lazily only
/// when the acquired worker is not already bound to that head.
struct SessionHead {
    /// Content address of the head op-log node — the next `svc-oplog/3`
    /// node links `prev` to it.
    head_node_ref: Option<String>,
    /// Current mirror head checkpoint id (parent link for the next commit).
    head_checkpoint_id: Option<String>,
    /// Store-assigned head revision + state digest (CAS parent tuple).
    head_revision: Option<i64>,
    head_digest: Option<String>,
    /// Warm-binding tip derived from the head checkpoint
    /// (`created_seq`/`state_digest`/head revision) — `Some(count 0)`
    /// for a confirmed-absent head, `None` for legacy/non-oplog heads,
    /// which always take the full-load path.
    tip: Option<SessionTip>,
    /// Durable ops the head reflects (checkpoint `created_seq`).
    op_count: usize,
}

/// Tip for a confirmed-absent head — zero durable ops, empty digest.
/// The pool's warm check accepts `count == 0` against an untouched
/// worker binding, so in-memory session state (step receipts) survives
/// until the first durable commit lands.
fn absent_tip() -> SessionTip {
    SessionTip {
        count: 0,
        state_digest: String::new(),
        revision: 0,
    }
}

impl SessionHead {
    fn empty() -> Self {
        Self {
            head_node_ref: None,
            head_checkpoint_id: None,
            head_revision: None,
            head_digest: None,
            tip: None,
            op_count: 0,
        }
    }
}

/// Service-minted mirror `AuthContext`: full durability rights on the
/// internal `svc-*` scope regardless of the caller's own rights — a
/// read-only principal may still trigger rehydration of a committed
/// session. The engine worker separately enforces the caller's exact
/// rights; this context only ever touches the mirror lineage.
fn mirror_auth_context(p: &Principal, mirror_branch: &str) -> AuthContext {
    AuthContext {
        principal: format!("svc-mirror:{}", p.name),
        rights: ["read", "commit", "blob_write", "lease"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        branch: mirror_branch.to_string(),
        epoch: p.epoch,
        tenant: p.tenant.clone(),
    }
}

fn mirror_scope(p: &Principal, mirror_branch: &str, session: &str) -> ScopeKey {
    ScopeKey {
        tenant: p.tenant.clone(),
        branch: mirror_branch.to_string(),
        session: session.to_string(),
    }
}

/// Load the session's durable head WITHOUT walking the op-log chain:
/// mirror head checkpoint + store-assigned revision only. For a
/// well-formed `oplog:` head the checkpoint's `created_seq`/
/// `state_digest` ARE the durable op count and last digest, so the pool
/// can verify a warm worker against `tip` without reading a single
/// node; the chain itself loads lazily via `load_session_ops`. Returns
/// `Err` on any store failure — callers fail closed rather than
/// rehydrate an unknown head. A confirmed-absent head (scope missing,
/// or no head on the mirror branch) yields a `count == 0` tip WITHOUT
/// allocating the scope row, so the pool warm-binds the empty session
/// instead of rehydrating away in-memory state like step receipts.
fn load_session_head(st: &ApiState, p: &Principal, session: &str) -> Result<SessionHead, String> {
    let mirror_branch = mirror_branch_name(&p.branch, session);
    let auth = mirror_auth_context(p, &mirror_branch);
    let scope = mirror_scope(p, &mirror_branch, session);
    match st.store.scope_exists(&scope) {
        Ok(true) => {}
        Ok(false) => {
            return Ok(SessionHead {
                tip: Some(absent_tip()),
                ..SessionHead::empty()
            })
        }
        Err(e) => return Err(e.to_string()),
    }
    let heads = st.store.heads(&auth, &scope).map_err(|e| e.to_string())?;
    let head_cp = heads.get(&mirror_branch).cloned();
    let revisions = st
        .store
        .head_revisions(&auth, &scope)
        .map_err(|e| e.to_string())?;
    let (head_revision, head_digest) = revisions
        .get(&mirror_branch)
        .map(|(r, d)| (Some(*r), Some(d.clone())))
        .unwrap_or((None, None));
    let mut head = SessionHead {
        head_checkpoint_id: head_cp.as_ref().map(|c| c.checkpoint_id.clone()),
        head_revision,
        head_digest,
        ..SessionHead::empty()
    };
    // A scope with no head on the mirror branch is the same
    // confirmed-absent case as a missing scope.
    if head_cp.is_none() {
        head.tip = Some(absent_tip());
    }
    if let Some(cp) = &head_cp {
        if let Some(rest) = cp.checkpoint_id.strip_prefix("oplog:") {
            // checkpoint_id = "oplog:<ref_id>:s<seq>"; ref_id is the
            // 64-hex content address before the last ':'.
            let ref_id = rest.rsplit(':').nth(1).unwrap_or("");
            if is_hex64(ref_id) {
                head.head_node_ref = Some(ref_id.to_string());
                let count = cp.created_seq.max(0) as usize;
                head.op_count = count;
                head.tip = Some(SessionTip {
                    count,
                    state_digest: cp.state_digest.clone(),
                    revision: head_revision.unwrap_or(0),
                });
            }
        }
        // A head without an `oplog:` checkpoint (pre-oplog lineage or a
        // foreign commit) yields no tip — the caller always takes the
        // full-load path, finds an empty log, and the next commit
        // writes the first node so the lineage self-heals.
    }
    Ok(head)
}

/// Walk the durable op chain for a head loaded by `load_session_head` —
/// invoked by the pool ONLY when the warm binding does not match the
/// tip. A head without an `oplog:` node ref yields an empty log
/// (legacy/foreign lineage self-heals on the next commit). `Err` on
/// any store/parse failure — the pool fails closed.
fn load_session_ops(
    st: &ApiState,
    p: &Principal,
    session: &str,
    head: &SessionHead,
) -> Result<Vec<CommittedOp>, String> {
    let Some(head_ref) = head.head_node_ref.as_deref() else {
        return Ok(Vec::new());
    };
    let mirror_branch = mirror_branch_name(&p.branch, session);
    let auth = mirror_auth_context(p, &mirror_branch);
    load_oplog_chain(st, &auth, head_ref)
}

/// Walk the `svc-oplog/3` linked-node chain from the head ref back to
/// the genesis node, returning entries oldest-first. A `prev` pointer
/// may legitimately name a terminal legacy manifest (`svc-oplog/2` with
/// per-entry `frame_ref`s, or `svc-oplog/1` with inline `frame_b64`),
/// which is expanded in place after a format upgrade. A repeated ref
/// (cycle) or malformed node fails closed.
fn load_oplog_chain(
    st: &ApiState,
    auth: &AuthContext,
    head_ref: &str,
) -> Result<Vec<CommittedOp>, String> {
    // Newest-first accumulator of raw entry objects.
    let mut rev_entries: Vec<Value> = Vec::new();
    let mut cur = Some(head_ref.to_string());
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    while let Some(r) = cur {
        if !visited.insert(r.clone()) {
            return Err("bad_oplog".into());
        }
        let blob = st
            .store
            .read_range(auth, &r, 0, None, None)
            .map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_slice(&blob).map_err(|e| e.to_string())?;
        let schema = v.get("schema").and_then(|x| x.as_str()).unwrap_or("");
        if schema == "svc-oplog/3" {
            let entry = v.get("entry").cloned().ok_or("bad_oplog")?;
            rev_entries.push(entry);
            cur = match v.get("prev") {
                Some(Value::Null) | None => None,
                Some(Value::String(p)) if is_hex64(p) => Some(p.clone()),
                _ => return Err("bad_oplog".into()),
            };
        } else {
            // Terminal legacy manifest: its entries are already
            // oldest-first inside the blob — push them reversed so the
            // global reverse below restores chronological order.
            let arr = v
                .get("entries")
                .and_then(|x| x.as_array())
                .ok_or("bad_oplog")?;
            for e in arr.iter().rev() {
                rev_entries.push(e.clone());
            }
            break;
        }
    }
    rev_entries.reverse();
    rev_entries
        .iter()
        .map(|e| oplog_entry_to_op(st, auth, e))
        .collect()
}

/// Convert one op-log entry (`svc-oplog/3` node entry or a legacy
/// manifest entry) into a `CommittedOp`, fetching the replay frame from
/// its CAS blob (`frame_ref`) or decoding inline `frame_b64`
/// (`svc-oplog/1`).
fn oplog_entry_to_op(st: &ApiState, auth: &AuthContext, e: &Value) -> Result<CommittedOp, String> {
    let revision = e
        .get("revision")
        .and_then(|x| x.as_i64())
        .ok_or("bad_oplog")?;
    let state_digest = e
        .get("state_digest")
        .and_then(|x| x.as_str())
        .ok_or("bad_oplog")?
        .to_string();
    let session_config = e.get("session_config").cloned().ok_or("bad_oplog")?;
    let kind = if e.get("kind").and_then(|x| x.as_str()) == Some("step") {
        OpKind::Step
    } else {
        OpKind::Commit
    };
    let frame = if let Some(frame_ref) = e.get("frame_ref").and_then(|x| x.as_str()) {
        if !is_hex64(frame_ref) {
            return Err("bad_oplog".into());
        }
        st.store
            .read_range(auth, frame_ref, 0, None, None)
            .map_err(|err| err.to_string())?
    } else {
        // Legacy svc-oplog/1 inline frame.
        let frame_b64 = e
            .get("frame_b64")
            .and_then(|x| x.as_str())
            .ok_or("bad_oplog")?;
        base64::engine::general_purpose::STANDARD
            .decode(frame_b64)
            .map_err(|_| "bad_oplog".to_string())?
    };
    Ok(CommittedOp {
        kind,
        revision,
        state_digest,
        session_config,
        frame,
        screen_version: e.get("screen").and_then(|x| x.as_u64()),
    })
}

/// Map a store failure to the HTTP error the caller must see — durable
/// persistence is fail-CLOSED: `quota_exceeded` surfaces as 429, every
/// other store fault as 503 `store_unavailable`.
fn store_persist_error(e: &StoreError) -> (StatusCode, &'static str) {
    match e {
        StoreError::Rejected(r) if r.reason == "quota_exceeded" => {
            (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded")
        }
        _ => (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable"),
    }
}

/// Persist one durable op (commit OR qualifying step) and CAS-mirror
/// it. Each op's worker-redacted replay frame is stored ONCE as its own
/// content-addressed blob plus a tiny `svc-oplog/3` linked node —
/// O(1) metadata and storage per op, never cumulative manifests.
/// Returns `Err((status, code))` on any durable-write failure — the
/// caller refuses the 200 and the next request self-heals by
/// rehydrating from the authoritative store head.
#[allow(clippy::too_many_arguments)]
fn persist_session_op(
    st: &ApiState,
    p: &Principal,
    op: &str,
    session: &str,
    reply: &Value,
    replay_frame: Option<&str>,
    screen_version: Option<u64>,
    config: &Value,
    head: &SessionHead,
) -> Result<(), (StatusCode, &'static str)> {
    let ok = reply.get("ok").and_then(|x| x.as_bool()) == Some(true);
    let committed = reply.get("committed").and_then(|x| x.as_bool()) == Some(true);
    let reply_revision = reply.get("revision").and_then(|x| x.as_i64()).unwrap_or(0);
    let reply_digest = reply
        .get("state_digest")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let commit_ok = committed && reply_revision > 0 && is_hex64(&reply_digest);
    // A committing op records its own (revision, state_digest); a
    // non-committing step records the durable head it was pinned under
    // (genesis digest before the first commit) — but ONLY when the
    // worker attached replay material, which it does exactly for
    // persistable steps (acted or pinned lossy evidence, never
    // denied/rejected/no-op). Anything else writes zero bytes.
    let (kind, revision, state_digest) = if commit_ok {
        (OpKind::Commit, reply_revision, reply_digest)
    } else if op == "step" && ok {
        let rejected = reply.get("reject_reason").is_some_and(|x| !x.is_null())
            || reply.get("security_reject").and_then(|x| x.as_bool()) == Some(true);
        if rejected || replay_frame.is_none() {
            return Ok(());
        }
        (
            OpKind::Step,
            head.head_revision.unwrap_or(0),
            head.head_digest
                .clone()
                .unwrap_or_else(|| sha256_bytes(b"")),
        )
    } else {
        return Ok(());
    };
    // The durable frame MUST be the worker-redacted replay form — raw
    // caller bytes are never persisted — and it must still fit the v4
    // decoder limits, or replay would fail on a frame we wrote.
    let Some(frame_str) = replay_frame else {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "store_unavailable"));
    };
    let frame_bytes = frame_str.as_bytes();
    if frame_bytes.len() + 1 > MAX_V4_FRAME_BYTES {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, "request_too_large"));
    }
    if validate_frame(frame_bytes).is_err() {
        return Err((StatusCode::BAD_GATEWAY, "protocol_violation"));
    }
    let mirror_branch = mirror_branch_name(&p.branch, session);
    let auth = mirror_auth_context(p, &mirror_branch);
    let scope = mirror_scope(p, &mirror_branch, session);
    let seq = (head.op_count + 1) as i64;

    // Key material never enters the durable log.
    let mut stored_config = config.clone();
    if let Some(o) = stored_config.as_object_mut() {
        o.remove("handle_key_hex");
    }

    // 1. This op's replay frame as its own content-addressed blob.
    let frame_sha = sha256_bytes(frame_bytes);
    let frame_ref = st
        .store
        .put_blob(
            &auth,
            &scope,
            frame_bytes,
            Some(&BlobPolicy {
                source_key: Some(format!(
                    "svc-op:{mirror_branch}:seq:{seq}:{}",
                    &frame_sha[..16]
                )),
                retention_class: "default".to_string(),
                ..BlobPolicy::default()
            }),
        )
        .map_err(|e| store_persist_error(&e))?;

    // 2. The linked node: ~400 bytes naming this op and pointing at the
    //    previous head — the only per-op metadata ever written.
    let node_value = json!({
        "schema": "svc-oplog/3",
        "prev": head.head_node_ref,
        "entry": {
            "seq": seq,
            "kind": if kind == OpKind::Commit { "commit" } else { "step" },
            "revision": revision,
            "state_digest": state_digest,
            "session_config": stored_config,
            "frame_ref": frame_ref.ref_id,
            "screen": screen_version,
        },
    });
    let node_bytes = serde_json::to_vec(&node_value)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "store_unavailable"))?;
    let node_sha = sha256_bytes(&node_bytes);
    let node_ref = st
        .store
        .put_blob(
            &auth,
            &scope,
            &node_bytes,
            Some(&BlobPolicy {
                source_key: Some(format!(
                    "svc-oplog:{mirror_branch}:seq:{seq}:{}",
                    &node_sha[..16]
                )),
                retention_class: "default".to_string(),
                ..BlobPolicy::default()
            }),
        )
        .map_err(|e| store_persist_error(&e))?;

    // 3. CAS checkpoint pinning ONLY this node + its frame — two blobs
    //    per commit, so storage and metadata stay O(1) per op. Every
    //    historical node and frame was pinned by its own commit's
    //    referenced_blobs, so the whole `prev` chain stays protected
    //    while per-op storage stays O(1).
    let checkpoint_id = format!("oplog:{}:s{seq}", node_ref.ref_id);
    let checkpoint = Checkpoint {
        checkpoint_id,
        branch: mirror_branch.clone(),
        state_digest: state_digest.clone(),
        created_seq: seq,
        record_count: 0,
        parent: head.head_checkpoint_id.clone(),
        authority_floor: None,
    };
    let payload_digest = checkpoint.payload_digest();
    let commit_id = format!("{mirror_branch}-s{seq}-{}", &node_sha[..16]);
    let idempotency_key = format!("{mirror_branch}-idem-s{seq}-{}", &node_sha[..16]);
    let referenced = vec![node_ref.ref_id.clone(), frame_ref.ref_id.clone()];

    // Parent + lease, with one retry on stale_lease_epoch.
    for attempt in 0..2 {
        let lease_epoch = match ensure_mirror_lease(st, &auth, &scope) {
            Some(e) => e,
            None => return Err((StatusCode::SERVICE_UNAVAILABLE, "store_unavailable")),
        };
        let req = StoreCommitRequest {
            commit_id: commit_id.chars().take(128).collect(),
            idempotency_key: idempotency_key.chars().take(256).collect(),
            scope: scope.clone(),
            branch: mirror_branch.clone(),
            parent_revision: head.head_revision,
            parent_digest: head.head_digest.clone(),
            checkpoint: checkpoint.clone(),
            payload_digest: payload_digest.clone(),
            lease_epoch,
            policy_epoch: st.defaults.policy_epoch,
            referenced_blobs: referenced.clone(),
            is_fork: false,
            fork_parent_branch: None,
            merged_branches: Vec::new(),
        };
        match st.store.commit(&auth, &req) {
            Ok(c) => {
                if c.deduplicated && c.checkpoint.state_digest != state_digest {
                    tracing::warn!("oplog_dedup_digest_mismatch");
                }
                return Ok(());
            }
            Err(StoreError::Rejected(r)) if r.reason == "stale_lease_epoch" && attempt == 0 => {
                let scope_id = scope.scope_id();
                st.mirror_leases
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&scope_id);
                continue;
            }
            Err(e) => return Err(store_persist_error(&e)),
        }
    }
    Err((StatusCode::SERVICE_UNAVAILABLE, "store_unavailable"))
}

/// Return a live lease epoch for the scope, acquiring one when missing
/// or expired. `None` on store rejection (caller skips the mirror).
fn ensure_mirror_lease(st: &ApiState, auth: &AuthContext, scope: &ScopeKey) -> Option<i64> {
    let scope_id = scope.scope_id();
    let now = unix_now();
    {
        let leases = st.mirror_leases.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((epoch, expires)) = leases.get(&scope_id) {
            // 5s safety margin: a lease that expires mid-commit would
            // surface as stale_lease_epoch anyway — don't hand it out.
            if *expires > now + 5.0 {
                return Some(*epoch);
            }
        }
    }
    match st
        .store
        .acquire_lease(auth, scope, st.mirror_lease_ttl_seconds)
    {
        Ok(lease) => {
            let mut leases = st.mirror_leases.lock().unwrap_or_else(|e| e.into_inner());
            // Prune expired entries on insert so the map stays bounded.
            leases.retain(|_, (_, exp)| *exp > now);
            leases.insert(scope_id, (lease.epoch, now + st.mirror_lease_ttl_seconds));
            Some(lease.epoch)
        }
        Err(_) => None,
    }
}

fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

// ------------------------------------------------- signing key (handles)

/// Internal scope holding the persisted handle-signing master key.
fn signing_scope() -> ScopeKey {
    ScopeKey {
        tenant: None,
        branch: "svc-internal-signing-key".to_string(),
        session: "master".to_string(),
    }
}

/// Service-minted auth for the signing-key scope — full durability
/// rights, independent of any caller principal.
fn signing_auth_context() -> AuthContext {
    AuthContext {
        principal: "svc-signing".to_string(),
        rights: ["read", "commit", "blob_write", "lease"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        branch: "svc-internal-signing-key".to_string(),
        epoch: 1,
        tenant: None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Per-session restore-handle key: SHA-256 over the persisted master
/// key and the canonical (tenant, branch, session) identity — stable
/// across restarts, distinct per session.
fn derive_handle_key_hex(master: &[u8; 32], tenant: &str, branch: &str, session: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(master);
    h.update(b"\0");
    h.update(tenant.as_bytes());
    h.update(b"\0");
    h.update(branch.as_bytes());
    h.update(b"\0");
    h.update(session.as_bytes());
    hex_encode(&h.finalize())
}

/// Read the persisted 32-byte handle-signing master key, if present and
/// well-formed. `None` on any store/parse failure — callers decide
/// whether to create or fall back.
fn read_signing_key(store: &Arc<SqliteStore>) -> Option<[u8; 32]> {
    let scope = signing_scope();
    let auth = signing_auth_context();
    // Load path: head checkpoint "signkey:<ref>:s<n>" → 64-hex blob.
    let heads = store.heads(&auth, &scope).ok()?;
    let cp = heads.values().next()?;
    let rest = cp.checkpoint_id.strip_prefix("signkey:")?;
    let ref_id = rest.rsplit(':').nth(1).unwrap_or("");
    if !is_hex64(ref_id) {
        return None;
    }
    let blob = store.read_range(&auth, ref_id, 0, None, None).ok()?;
    let text = String::from_utf8(blob).ok()?;
    let raw = hex_decode(text.trim())?;
    <[u8; 32]>::try_from(raw.as_slice()).ok()
}

/// Load the persisted 32-byte handle-signing master key, generating and
/// pinning one on first boot. On store failure falls back to an
/// ephemeral key — handles then verify only within this process and
/// restore fails closed after a restart, never silently under a
/// different key. A concurrent first boot that wins the commit race is
/// detected by re-reading the persisted key before falling back.
fn load_or_create_signing_key(store: &Arc<SqliteStore>) -> [u8; 32] {
    use rand::RngCore;
    if let Some(key) = read_signing_key(store) {
        return key;
    }
    let scope = signing_scope();
    let auth = signing_auth_context();
    // Create path: random key → 64-hex blob → checkpoint pin.
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let key_hex = hex_encode(&key);
    let blob = match store.put_blob(
        &auth,
        &scope,
        key_hex.as_bytes(),
        Some(&BlobPolicy {
            source_key: Some("master".to_string()),
            retention_class: "default".to_string(),
            ..BlobPolicy::default()
        }),
    ) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "signing_key_persist_failed");
            // A racing boot may have committed between our read and
            // this write — prefer the persisted key over ephemeral.
            return read_signing_key(store).unwrap_or(key);
        }
    };
    // CAS parent tuple when the scope already has a head (defensive —
    // first boot normally has none).
    let (parent_revision, parent_digest) = store
        .head_revisions(&auth, &scope)
        .ok()
        .and_then(|r| r.get(&scope.branch).cloned())
        .map(|(r, d)| (Some(r), Some(d)))
        .unwrap_or((None, None));
    let parent = store
        .heads(&auth, &scope)
        .ok()
        .and_then(|h| h.get(&scope.branch).map(|c| c.checkpoint_id.clone()));
    let checkpoint = Checkpoint {
        checkpoint_id: format!("signkey:{}:s1", blob.ref_id),
        branch: scope.branch.clone(),
        state_digest: sha256_bytes(key_hex.as_bytes()),
        created_seq: 1,
        record_count: 0,
        parent,
        authority_floor: None,
    };
    let payload_digest = checkpoint.payload_digest();
    let lease = match store.acquire_lease(&auth, &scope, 300.0) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = %e, "signing_key_lease_failed");
            return read_signing_key(store).unwrap_or(key);
        }
    };
    let req = StoreCommitRequest {
        commit_id: format!("svc-signing-{}", &blob.ref_id[..16]),
        idempotency_key: format!("svc-signing-idem-{}", &blob.ref_id[..16]),
        scope: scope.clone(),
        branch: scope.branch.clone(),
        parent_revision,
        parent_digest,
        checkpoint,
        payload_digest,
        lease_epoch: lease.epoch,
        policy_epoch: 1,
        referenced_blobs: vec![blob.ref_id],
        is_fork: false,
        fork_parent_branch: None,
        merged_branches: Vec::new(),
    };
    match store.commit(&auth, &req) {
        Ok(_) => key,
        Err(e) => {
            tracing::warn!(error = %e, "signing_key_commit_failed");
            // Concurrent first boot: the winner's key is now persisted —
            // adopt it instead of minting divergent ephemeral handles.
            read_signing_key(store).unwrap_or(key)
        }
    }
}

/// Branch-safe session id: `[A-Za-z0-9._-]`, ≤64 chars.
fn sanitize_branch(session: &str) -> String {
    let cleaned: String = session
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "session".to_string()
    } else {
        cleaned
    }
}

/// Validate a session identifier shared across the Context API and inference
/// gateway front doors: non-empty, <= 256 bytes, no ASCII/Unicode control chars.
pub fn valid_session_id(session: &str) -> bool {
    !session.trim().is_empty() && session.len() <= 256 && !session.chars().any(|c| c.is_control())
}

/// One candidate input for a gateway-mode `ContextSession.step` compaction.
#[derive(Debug, Clone)]
pub struct GatewayStepInput {
    pub original_input: String,
    pub query: String,
}

/// Outcome of one `ContextSession.step` executed on behalf of the gateway.
#[derive(Debug, Clone)]
pub struct GatewayStepResult {
    pub revision: i64,
    pub receipt_id: String,
    pub state_digest: String,
    /// Compacted text from `tameru.step_result`; `None` when the step was
    /// rejected, degraded, or non-lossy (caller keeps original text fail-open).
    pub compacted_text: Option<String>,
    /// Opaque restore handle for the pinned screened original, if minted.
    pub handle: Option<String>,
    pub reject_reason: Option<String>,
    pub degraded: bool,
}

/// Batch outcome for all `ContextSession.step` calls executed for one gateway
/// inference request.
#[derive(Debug, Clone)]
pub struct GatewayCompactOutcome {
    pub revision: i64,
    pub state_digest: String,
    pub results: Vec<GatewayStepResult>,
}

/// Error from a gateway-initiated `ContextSession` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewaySessionError {
    /// Security / authorization failure — MUST fail CLOSED (HTTP 403).
    Forbidden(&'static str),
    /// Caller's `X-Tameru-Revision` does not match session revision — MUST fail CLOSED (HTTP 409).
    StaleRevision { expected: i64, actual: i64 },
    /// Invalid session id or client parameter — HTTP 400.
    BadRequest(&'static str),
    /// Functional / capacity / worker / store failure — gateway MAY fail OPEN.
    Functional(&'static str),
}

fn is_security_error_code(code: &str) -> bool {
    matches!(
        code,
        "unauthorised"
            | "forbidden"
            | "missing_right"
            | "epoch_mismatch"
            | "branch_mismatch"
            | "tenant_mismatch"
    )
}

fn sanitize_correlation(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "gw".to_string()
    } else {
        cleaned
    }
}

/// v4 protocol text cap (`protocol/v4.py::_MAX_TEXT_CHARS`): maximum Unicode
/// scalar length for `original_input` and `query` on a `step` frame.
pub const MAX_V4_TEXT_CHARS: usize = 1_048_576;

impl ApiState {
    /// Run an authoritative `session_state` check under `principal` and return
    /// `(revision, state_digest)`.
    ///
    /// Security/authorization errors (missing `read` right, epoch mismatch,
    /// poison refusal) fail CLOSED as `GatewaySessionError::Forbidden`.
    pub async fn gateway_verify_session_access(
        &self,
        principal: &Principal,
        session: &str,
        correlation_id: &str,
    ) -> Result<(i64, String), GatewaySessionError> {
        if !valid_session_id(session) {
            return Err(GatewaySessionError::BadRequest("bad_session"));
        }
        let admission = self
            .pool
            .try_acquire_admission()
            .map_err(|_| GatewaySessionError::Functional("queue_saturated"))?;

        let tenant = canonical_tenant_key(principal.tenant.as_deref());
        let branch = principal.branch.clone();
        let config = session_config(self, principal, session);
        let identity = SessionIdentity::new(&tenant, &branch, session, &config);

        let lock_key = format!("{tenant}\u{0}{branch}\u{0}{session}");
        let session_lock = {
            let mut locks = self.session_locks.lock().unwrap_or_else(|e| e.into_inner());
            locks.retain(|_, arc| Arc::strong_count(arc) > 1);
            locks
                .entry(lock_key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let _guard = session_lock.lock().await;

        let corr_base = sanitize_correlation(correlation_id);
        self.gateway_session_state_locked(
            principal,
            session,
            &tenant,
            &identity,
            &config,
            &admission,
            &format!("{corr_base}-auth"),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn gateway_session_state_locked(
        &self,
        principal: &Principal,
        session: &str,
        tenant: &str,
        identity: &SessionIdentity,
        config: &Value,
        admission: &tokio::sync::OwnedSemaphorePermit,
        correlation_id: &str,
    ) -> Result<(i64, String), GatewaySessionError> {
        let head = load_session_head(self, principal, session)
            .map_err(|_| GatewaySessionError::Functional("store_unavailable"))?;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let frame_bytes = serde_json::to_vec(&json!({
            "id": format!("gw-{seq}"),
            "op": "session_state",
            "protocol": 4,
            "correlation_id": correlation_id,
        }))
        .map_err(|_| GatewaySessionError::Functional("encode_failed"))?;
        let reply = self
            .pool
            .call_scoped_session_admitted(
                tenant,
                identity,
                &frame_bytes,
                config,
                head.tip.as_ref(),
                || load_session_ops(self, principal, session, &head),
                admission,
            )
            .await
            .map_err(|e| match e {
                PoolError::PoisonRefused => GatewaySessionError::Forbidden("poison_refused"),
                _ => GatewaySessionError::Functional("worker_failed"),
            })?;
        let reply_json: Value = serde_json::from_slice(&reply)
            .map_err(|_| GatewaySessionError::Functional("protocol_violation"))?;
        if reply_json.get("ok").and_then(|x| x.as_bool()) != Some(true) {
            let code = reply_json
                .get("error")
                .and_then(|x| x.as_str())
                .unwrap_or("engine_error");
            if is_security_error_code(code) {
                return Err(GatewaySessionError::Forbidden("forbidden"));
            }
            return Err(GatewaySessionError::Functional("engine_error"));
        }
        let actual_rev = reply_json
            .get("state")
            .and_then(|s| s.get("revision"))
            .and_then(|r| r.as_i64())
            .unwrap_or(0);
        let digest = reply_json
            .get("state")
            .and_then(|s| s.get("state_digest"))
            .and_then(|d| d.as_str())
            .unwrap_or_default()
            .to_string();
        Ok((actual_rev, digest))
    }

    /// Execute a batch of `ContextSession.step` operations on behalf of the
    /// inference gateway under the shared per-session lock and durable op-log.
    ///
    /// - Runs an authoritative `session_state` check BEFORE any lossy step
    ///   (verifying read authorization fail-closed, enforcing
    ///   `expected_revision` when supplied, and seeding the live revision even
    ///   when every candidate is skipped).
    /// - Pre-sizes and validates every candidate against both
    ///   `MAX_V4_TEXT_CHARS` and `MAX_V4_FRAME_BYTES` before executing any step
    ///   so oversized entries skip per-candidate without aborting the batch or
    ///   leaving partial durable state.
    /// - When `steps` is empty, executes one non-lossy `step` so the gateway
    ///   still records an authoritative receipt and returns the live revision.
    /// - Security/authorization errors fail CLOSED (`Forbidden`); stale
    ///   revisions fail CLOSED (`StaleRevision`); functional/worker/store
    ///   failures return `Functional` so the gateway can fail OPEN.
    pub async fn gateway_compact_steps(
        &self,
        principal: &Principal,
        session: &str,
        expected_revision: Option<i64>,
        steps: &[GatewayStepInput],
        correlation_id: &str,
    ) -> Result<GatewayCompactOutcome, GatewaySessionError> {
        if !valid_session_id(session) {
            return Err(GatewaySessionError::BadRequest("bad_session"));
        }
        let admission = self
            .pool
            .try_acquire_admission()
            .map_err(|_| GatewaySessionError::Functional("queue_saturated"))?;

        let tenant = canonical_tenant_key(principal.tenant.as_deref());
        let branch = principal.branch.clone();
        let config = session_config(self, principal, session);
        let identity = SessionIdentity::new(&tenant, &branch, session, &config);

        let lock_key = format!("{tenant}\u{0}{branch}\u{0}{session}");
        let session_lock = {
            let mut locks = self.session_locks.lock().unwrap_or_else(|e| e.into_inner());
            locks.retain(|_, arc| Arc::strong_count(arc) > 1);
            locks
                .entry(lock_key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let _guard = session_lock.lock().await;

        let corr_base = sanitize_correlation(correlation_id);

        // Always establish the authoritative live session state (and enforce
        // read authorization + optimistic concurrency) BEFORE any lossy step
        // pins blobs or mints receipts, and seed `last_revision`/`last_digest`
        // so an all-skipped batch still reports the true session revision.
        let (initial_revision, initial_digest) = self
            .gateway_session_state_locked(
                principal,
                session,
                &tenant,
                &identity,
                &config,
                &admission,
                &format!("{corr_base}-rev"),
            )
            .await?;
        if let Some(expected) = expected_revision {
            if initial_revision != expected {
                return Err(GatewaySessionError::StaleRevision {
                    expected,
                    actual: initial_revision,
                });
            }
        }

        // Pre-size and validate EVERY candidate BEFORE executing ANY step so
        // oversized or unvalidatable candidates skip per-candidate without
        // leaving partial durable step/receipt state in the session.
        enum PreparedStep {
            Execute {
                is_lossy: bool,
                frame_bytes: Vec<u8>,
            },
            Skip(&'static str),
        }

        let prepared: Vec<PreparedStep> = if steps.is_empty() {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let frame_bytes = serde_json::to_vec(&json!({
                "id": format!("gw-{seq}"),
                "op": "step",
                "protocol": 4,
                "correlation_id": format!("{corr_base}-0"),
                "event_kind": "optional",
                "cache_state": "unknown",
                "lossy_compress": false,
            }))
            .map_err(|_| GatewaySessionError::Functional("encode_failed"))?;
            if frame_bytes.len() + 1 > MAX_V4_FRAME_BYTES
                || tameru_wire::validate_frame(&frame_bytes).is_err()
            {
                return Err(GatewaySessionError::Functional("invalid_frame"));
            }
            vec![PreparedStep::Execute {
                is_lossy: false,
                frame_bytes,
            }]
        } else {
            let mut out = Vec::with_capacity(steps.len());
            for (idx, s) in steps.iter().enumerate() {
                if s.original_input.chars().count() > MAX_V4_TEXT_CHARS
                    || s.query.chars().count() > MAX_V4_TEXT_CHARS
                {
                    out.push(PreparedStep::Skip("text_too_large"));
                    continue;
                }
                let seq = self.seq.fetch_add(1, Ordering::Relaxed);
                let frame_value = json!({
                    "id": format!("gw-{seq}"),
                    "op": "step",
                    "protocol": 4,
                    "correlation_id": format!("{corr_base}-{idx}"),
                    "event_kind": "optional",
                    "cache_state": "unknown",
                    "lossy_compress": true,
                    "original_input": s.original_input,
                    "query": s.query,
                });
                let frame_bytes = match serde_json::to_vec(&frame_value) {
                    Ok(b) => b,
                    Err(_) => {
                        out.push(PreparedStep::Skip("encode_failed"));
                        continue;
                    }
                };
                if frame_bytes.len() + 1 > MAX_V4_FRAME_BYTES {
                    out.push(PreparedStep::Skip("frame_too_large"));
                    continue;
                }
                if tameru_wire::validate_frame(&frame_bytes).is_err() {
                    out.push(PreparedStep::Skip("invalid_frame"));
                    continue;
                }
                out.push(PreparedStep::Execute {
                    is_lossy: true,
                    frame_bytes,
                });
            }
            out
        };

        let mut results = Vec::with_capacity(prepared.len());
        let mut last_revision = initial_revision;
        let mut last_digest = initial_digest;

        for item in prepared {
            let (is_lossy, frame_bytes) = match item {
                PreparedStep::Skip(reason) => {
                    results.push(GatewayStepResult {
                        revision: last_revision,
                        receipt_id: String::new(),
                        state_digest: last_digest.clone(),
                        compacted_text: None,
                        handle: None,
                        reject_reason: Some(reason.to_string()),
                        degraded: false,
                    });
                    continue;
                }
                PreparedStep::Execute {
                    is_lossy,
                    frame_bytes,
                } => (is_lossy, frame_bytes),
            };

            let head = load_session_head(self, principal, session)
                .map_err(|_| GatewaySessionError::Functional("store_unavailable"))?;
            let reply = self
                .pool
                .call_scoped_session_admitted(
                    &tenant,
                    &identity,
                    &frame_bytes,
                    &config,
                    head.tip.as_ref(),
                    || load_session_ops(self, principal, session, &head),
                    &admission,
                )
                .await
                .map_err(|e| match e {
                    PoolError::PoisonRefused => GatewaySessionError::Forbidden("poison_refused"),
                    _ => GatewaySessionError::Functional("worker_failed"),
                })?;
            let mut reply_json: Value = serde_json::from_slice(&reply)
                .map_err(|_| GatewaySessionError::Functional("protocol_violation"))?;
            if reply_json.get("ok").and_then(|x| x.as_bool()) != Some(true) {
                let code = reply_json
                    .get("error")
                    .and_then(|x| x.as_str())
                    .unwrap_or("engine_error");
                if is_security_error_code(code) {
                    return Err(GatewaySessionError::Forbidden("forbidden"));
                }
                return Err(GatewaySessionError::Functional("engine_error"));
            }
            let (replay_frame, screen_version, step_result_text) = match reply_json.as_object_mut()
            {
                Some(o) => (
                    o.remove("_replay_frame")
                        .and_then(|v| v.as_str().map(str::to_string)),
                    o.remove("_screen_version").and_then(|v| v.as_u64()),
                    o.remove("_step_result_text")
                        .and_then(|v| v.as_str().map(str::to_string)),
                ),
                None => (None, None, None),
            };
            if reply_json.get("security_reject").and_then(|x| x.as_bool()) == Some(true) {
                return Err(GatewaySessionError::Forbidden("forbidden"));
            }
            persist_session_op(
                self,
                principal,
                "step",
                session,
                &reply_json,
                replay_frame.as_deref(),
                screen_version,
                &config,
                &head,
            )
            .map_err(|_| GatewaySessionError::Functional("store_unavailable"))?;

            let revision = reply_json
                .get("revision")
                .and_then(|x| x.as_i64())
                .unwrap_or(last_revision);
            let receipt_id = reply_json
                .get("receipt_id")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string();
            let state_digest = reply_json
                .get("state_digest")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string();
            let handle = reply_json
                .get("handle")
                .and_then(|x| x.as_str())
                .map(str::to_string);
            let reject_reason = reply_json
                .get("reject_reason")
                .and_then(|x| x.as_str())
                .map(str::to_string);
            let degraded = reply_json
                .get("degraded")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            let compacted_text = if is_lossy && reject_reason.is_none() && !degraded {
                step_result_text
            } else {
                None
            };
            last_revision = revision;
            last_digest = state_digest.clone();
            results.push(GatewayStepResult {
                revision,
                receipt_id,
                state_digest,
                compacted_text,
                handle,
                reject_reason,
                degraded,
            });
        }

        Ok(GatewayCompactOutcome {
            revision: last_revision,
            state_digest: last_digest,
            results,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use tameru_store::types::{AuthContext, ScopeKey};

    fn test_state() -> Arc<ApiState> {
        // Any readable dir works — the bundle digest just hashes .py/.json.
        let dir = std::env::temp_dir().join(format!("tameru-ctx-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("engine.py"), "x = 1\n").unwrap();
        let cfg = tameru_workers::WorkerConfig {
            python: PathBuf::from("python"),
            run_worker: PathBuf::from("run_worker.py"),
            engine_src: dir.clone(),
            temp_root: dir,
            ..tameru_workers::WorkerConfig::default()
        };
        let pool = Pool::new(cfg).expect("pool");
        let store = SqliteStore::open_memory().expect("store");
        let auth = Arc::new(TokenRegistry::single_token("tok").unwrap());
        Arc::new(ApiState::new(
            pool,
            Arc::new(store),
            auth,
            SessionDefaults::default(),
        ))
    }

    #[test]
    fn canonical_tenant_key_separates_none_from_default() {
        // `None` and `Some("default")` are DIFFERENT principals — the
        // tagged key must never let them collide.
        assert_ne!(
            canonical_tenant_key(None),
            canonical_tenant_key(Some("default"))
        );
        assert_eq!(canonical_tenant_key(None), canonical_tenant_key(None));
        assert_eq!(
            canonical_tenant_key(Some("t1")),
            canonical_tenant_key(Some("t1"))
        );
        assert_ne!(
            canonical_tenant_key(Some("t1")),
            canonical_tenant_key(Some("t2"))
        );
    }

    #[tokio::test]
    async fn engine_error_response_sanitizes_code() {
        // Hostile/oversized/uppercase codes collapse to engine_error.
        let long = "x".repeat(65);
        for bad in ["", "HAS SPACE", "bad;code", "UPPER", "a/b", long.as_str()] {
            let r = engine_error_response(bad);
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad:?}");
            let body = r.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8_lossy(&body);
            assert!(text.contains("engine_error"), "{text}");
            if !bad.is_empty() {
                assert!(!text.contains(bad), "{text}");
            }
        }
        // Known codes keep their status mapping.
        assert_eq!(
            engine_error_response("internal_error").status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            engine_error_response("quota_exceeded").status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            engine_error_response("unauthorised").status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn authenticate_rejects_duplicate_authorization() {
        let st = test_state();
        let mut h = HeaderMap::new();
        h.append(
            axum::http::header::AUTHORIZATION,
            "Bearer tok".parse().unwrap(),
        );
        h.append(
            axum::http::header::AUTHORIZATION,
            "Bearer tok".parse().unwrap(),
        );
        let r = authenticate(&st, &h).unwrap_err();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // A single Authorization header still authenticates.
        let mut h2 = HeaderMap::new();
        h2.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer tok".parse().unwrap(),
        );
        assert!(authenticate(&st, &h2).is_ok());
    }

    #[test]
    fn read_signing_key_is_none_on_fresh_store() {
        let store = SqliteStore::open_memory().unwrap();
        assert!(read_signing_key(&Arc::new(store)).is_none());
    }

    #[test]
    fn mirror_lease_inside_margin_is_not_reused() {
        let st = test_state();
        let scope = ScopeKey {
            tenant: None,
            branch: "main".into(),
            session: "s1".into(),
        };
        let auth = AuthContext {
            principal: "p".into(),
            rights: BTreeSet::from(["lease".to_string()]),
            branch: "main".into(),
            epoch: 1,
            tenant: None,
        };
        // Seed a cached lease expiring inside the 5s safety margin —
        // ensure_mirror_lease must NOT hand it out.
        let scope_id = scope.scope_id();
        let now = unix_now();
        st.mirror_leases
            .lock()
            .unwrap()
            .insert(scope_id.clone(), (99, now + 3.0));
        let epoch = ensure_mirror_lease(&st, &auth, &scope).expect("fresh lease");
        assert_ne!(epoch, 99, "near-expiry lease must not be reused");
        let leases = st.mirror_leases.lock().unwrap();
        let (_, exp) = leases.get(&scope_id).expect("lease cached");
        assert!(*exp > now + 5.0, "fresh lease expiry {exp} vs now {now}");
    }
}
