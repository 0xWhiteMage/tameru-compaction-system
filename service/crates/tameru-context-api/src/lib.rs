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
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tameru_auth::{AuthError, Principal, TokenRegistry};
use tameru_store::types::{
    is_hex64, AuthContext, BlobPolicy, Checkpoint, ScopeKey, StoreCommitRequest,
};
use tameru_store::SqliteStore;
use tameru_wire::{
    exceeds_json_depth, member_bytes, scan_object, MAX_V4_FRAME_BYTES, MAX_V4_JSON_DEPTH,
};
use tameru_workers::{CommittedOp, Pool, PoolError, SessionIdentity};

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
            store,
            auth,
            defaults,
            mirror_lease_ttl_seconds: 300.0,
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
    // Liveness + store reachability. `heads` on a probe scope proves the
    // CAS database answers; any app-level Rejected still means "up".
    let probe_auth = AuthContext {
        principal: "healthz".to_string(),
        rights: ["admin".to_string()].into_iter().collect(),
        branch: "healthz".to_string(),
        epoch: 1,
        tenant: None,
    };
    let probe_scope = ScopeKey {
        tenant: None,
        branch: "healthz".to_string(),
        session: "healthz".to_string(),
    };
    let store_ok = match st.store.heads(&probe_auth, &probe_scope) {
        Ok(_) => true,
        Err(tameru_store::types::StoreError::Io(_)) => false,
        Err(_) => true,
    };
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
    if session.is_empty() || session.len() > 256 {
        return err(StatusCode::BAD_REQUEST, "bad_session");
    }
    let body = match axum::body::to_bytes(req.into_body(), MAX_V4_FRAME_BYTES).await {
        Ok(b) => b,
        Err(_) => return err(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large"),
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
    // "op" and are caught), drop earlier duplicates (JSON last-wins),
    // then reject reserved envelope fields.
    let mut decoded: Vec<(String, &tameru_wire::Member<'_>)> = Vec::with_capacity(members.len());
    for m in &members {
        let quoted = format!("\"{}\"", m.key);
        match serde_json::from_str::<String>(&quoted) {
            Ok(k) => decoded.push((k, m)),
            Err(_) => return err(StatusCode::BAD_REQUEST, "bad_request"),
        }
    }
    let mut last_of: HashMap<&str, usize> = HashMap::with_capacity(decoded.len());
    for (i, (k, _)) in decoded.iter().enumerate() {
        last_of.insert(k.as_str(), i);
    }
    let mut kept: Vec<&tameru_wire::Member<'_>> = Vec::with_capacity(decoded.len());
    let mut has_correlation = false;
    for (i, (k, m)) in decoded.iter().enumerate() {
        if last_of.get(k.as_str()) != Some(&i) {
            continue;
        }
        if k == "op" || k == "protocol" || k == "id" {
            return err(StatusCode::BAD_REQUEST, "reserved_field");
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
    let tenant = principal
        .tenant
        .clone()
        .unwrap_or_else(|| "default".to_string());
    let branch = principal.branch.clone();
    let config = session_config(&st, &principal, &session);
    let identity = SessionIdentity::new(&tenant, &branch, &session, &config);
    // Serialize every op on this session: worker call + durable commit.
    let lock_key = format!("{tenant}\u{0}{branch}\u{0}{session}");
    let session_lock = {
        let mut locks = st.session_locks.lock().unwrap();
        locks
            .entry(lock_key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _guard = session_lock.lock().await;
    // Durable op log: committed frames for rehydration + this commit's
    // parentage. A store read failure fails closed — replaying an
    // unknown head would silently diverge the session.
    let log = match load_session_log(&st, &principal, &session) {
        Ok(l) => l,
        Err(e) => {
            tracing::debug!(error = %e, "session_log_load_failed");
            return err(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable");
        }
    };
    let reply = match st
        .pool
        .call_scoped_session(&tenant, &identity, &frame_bytes, &config, &log.entries)
        .await
    {
        Ok(r) => r,
        Err(e) => return pool_error_response(&e),
    };
    let reply_json: Value = match serde_json::from_slice(&reply) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_GATEWAY, "protocol_violation"),
    };
    if reply_json.get("ok").and_then(|x| x.as_bool()) == Some(true) {
        if DECISION_OPS.contains(&op.as_str()) {
            persist_committed_op(
                &st,
                &principal,
                &session,
                &reply_json,
                &frame_bytes,
                &config,
                &log,
            );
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
    json!({
        "tenant": p.tenant,
        "branch": p.branch,
        "session_id": session,
        "principal": p.name,
        "rights": p.rights.iter().collect::<Vec<_>>(),
        "epoch": p.epoch,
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

fn engine_error_response(code: &str) -> Response {
    let status = match code {
        "unauthorised" | "forbidden" | "missing_right" => StatusCode::FORBIDDEN,
        "quota_exceeded" => StatusCode::TOO_MANY_REQUESTS,
        "internal_error" => StatusCode::BAD_GATEWAY,
        "stale_parent" | "stale_lease_epoch" | "stale_policy" => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    };
    err(status, code)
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

/// The durable per-session op log as loaded from the CAS head.
struct SessionLog {
    /// Committed decision ops, oldest first — replayed to rehydrate.
    entries: Vec<CommittedOp>,
    /// Current mirror head checkpoint id (parent link for the next commit).
    head_checkpoint_id: Option<String>,
    /// Store-assigned head revision + state digest (CAS parent tuple).
    head_revision: Option<i64>,
    head_digest: Option<String>,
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

/// Load the session's durable op log: mirror head → `oplog:` checkpoint
/// → content-addressed manifest blob → ordered committed frames.
/// Returns `Err` on any store/parse failure — callers fail closed
/// rather than rehydrate an unknown head.
fn load_session_log(st: &ApiState, p: &Principal, session: &str) -> Result<SessionLog, String> {
    let mirror_branch = mirror_branch_name(&p.branch, session);
    let auth = mirror_auth_context(p, &mirror_branch);
    let scope = mirror_scope(p, &mirror_branch, session);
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
    let mut entries = Vec::new();
    if let Some(cp) = &head_cp {
        if let Some(rest) = cp.checkpoint_id.strip_prefix("oplog:") {
            // checkpoint_id = "oplog:<ref_id>:r<revision>"; ref_id is
            // the 64-hex content address before the last ':'.
            let ref_id = rest.rsplit(':').nth(1).unwrap_or("");
            if is_hex64(ref_id) {
                let manifest = st
                    .store
                    .read_range(&auth, ref_id, 0, None, None)
                    .map_err(|e| e.to_string())?;
                entries = parse_oplog(&manifest)?;
            }
        }
        // A head without an `oplog:` checkpoint (pre-oplog lineage or a
        // foreign commit) yields an empty log — the next commit writes
        // the first oplog manifest and the lineage self-heals.
    }
    Ok(SessionLog {
        entries,
        head_checkpoint_id: head_cp.map(|c| c.checkpoint_id),
        head_revision,
        head_digest,
    })
}

/// Parse an op-log manifest blob: `{"schema":"svc-oplog/1","entries":[
/// {revision,state_digest,session_config,frame_b64}, ...]}`.
fn parse_oplog(manifest: &[u8]) -> Result<Vec<CommittedOp>, String> {
    let v: Value = serde_json::from_slice(manifest).map_err(|e| e.to_string())?;
    let entries = v
        .get("entries")
        .and_then(|e| e.as_array())
        .ok_or("bad_oplog")?;
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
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
        let frame_b64 = e
            .get("frame_b64")
            .and_then(|x| x.as_str())
            .ok_or("bad_oplog")?;
        let frame = base64::engine::general_purpose::STANDARD
            .decode(frame_b64)
            .map_err(|_| "bad_oplog".to_string())?;
        out.push(CommittedOp {
            revision,
            state_digest,
            session_config,
            frame,
        });
    }
    Ok(out)
}

/// Append one committed decision op to the durable log and CAS-mirror
/// it. Best-effort and content-free on failure: the engine session is
/// authoritative for the live reply; durability is reconciled by the
/// next call's rehydration from the last durable head.
#[allow(clippy::too_many_arguments)]
fn persist_committed_op(
    st: &ApiState,
    p: &Principal,
    session: &str,
    reply: &Value,
    frame_bytes: &[u8],
    config: &Value,
    log: &SessionLog,
) {
    let committed = reply.get("committed").and_then(|x| x.as_bool()) == Some(true);
    let revision = reply.get("revision").and_then(|x| x.as_i64()).unwrap_or(0);
    let state_digest = reply
        .get("state_digest")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if !committed || revision <= 0 || !is_hex64(&state_digest) {
        return;
    }
    let mirror_branch = mirror_branch_name(&p.branch, session);
    let auth = mirror_auth_context(p, &mirror_branch);
    let scope = mirror_scope(p, &mirror_branch, session);

    // 1. Manifest: the full ordered op list plus this commit. frame_b64
    //    keeps lone-surrogate escapes byte-exact across restarts.
    let mut entries = log.entries.clone();
    entries.push(CommittedOp {
        revision,
        state_digest: state_digest.clone(),
        session_config: config.clone(),
        frame: frame_bytes.to_vec(),
    });
    let entry_values: Vec<Value> = entries
        .iter()
        .map(|o| {
            json!({
                "revision": o.revision,
                "state_digest": o.state_digest.clone(),
                "session_config": o.session_config.clone(),
                "frame_b64": base64::engine::general_purpose::STANDARD
                    .encode(&o.frame),
            })
        })
        .collect();
    let manifest_value = json!({
        "schema": "svc-oplog/1",
        "entries": entry_values,
    });
    let manifest_bytes = match serde_json::to_vec(&manifest_value) {
        Ok(b) => b,
        Err(_) => return,
    };
    let digest16 = &state_digest[..16];
    let blob_policy = BlobPolicy {
        source_key: Some(format!("svc-oplog:{mirror_branch}:r{revision}:{digest16}")),
        retention_class: "checkpoint".to_string(),
        ..BlobPolicy::default()
    };
    let blob_ref = match st
        .store
        .put_blob(&auth, &scope, &manifest_bytes, Some(&blob_policy))
    {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(error = %e, "oplog_blob_skipped");
            return;
        }
    };

    // 2. CAS checkpoint pinning the manifest blob. commit_id and
    //    idempotency_key bind BOTH revision and digest head — a restart
    //    or new incarnation can never collide on a different commit's
    //    digest, and a deduped response is verified against it.
    let checkpoint_id = format!("oplog:{}:r{}", blob_ref.ref_id, revision);
    let checkpoint = Checkpoint {
        checkpoint_id,
        branch: mirror_branch.clone(),
        state_digest: state_digest.clone(),
        created_seq: revision,
        record_count: 0,
        parent: log.head_checkpoint_id.clone(),
        authority_floor: None,
    };
    let payload_digest = checkpoint.payload_digest();
    let commit_id = format!("{mirror_branch}-r{revision}-{digest16}");
    let idempotency_key = format!("{mirror_branch}-idem-r{revision}-{digest16}");

    // Parent + lease, with one retry on stale_lease_epoch.
    for attempt in 0..2 {
        let lease_epoch = match ensure_mirror_lease(st, &auth, &scope) {
            Some(e) => e,
            None => return,
        };
        let req = StoreCommitRequest {
            commit_id: commit_id.chars().take(128).collect(),
            idempotency_key: idempotency_key.chars().take(256).collect(),
            scope: scope.clone(),
            branch: mirror_branch.clone(),
            parent_revision: log.head_revision,
            parent_digest: log.head_digest.clone(),
            checkpoint: checkpoint.clone(),
            payload_digest: payload_digest.clone(),
            lease_epoch,
            policy_epoch: st.defaults.policy_epoch,
            referenced_blobs: vec![blob_ref.ref_id.clone()],
            is_fork: false,
            fork_parent_branch: None,
            merged_branches: Vec::new(),
        };
        match st.store.commit(&auth, &req) {
            Ok(c) => {
                if c.deduplicated && c.checkpoint.state_digest != state_digest {
                    tracing::warn!("oplog_dedup_digest_mismatch");
                }
                return;
            }
            Err(tameru_store::types::StoreError::Rejected(r))
                if r.reason == "stale_lease_epoch" && attempt == 0 =>
            {
                let scope_id = scope.scope_id();
                st.mirror_leases.lock().unwrap().remove(&scope_id);
                continue;
            }
            Err(e) => {
                tracing::debug!(error = %e, "cas_mirror_skipped");
                return;
            }
        }
    }
}

/// Return a live lease epoch for the scope, acquiring one when missing
/// or expired. `None` on store rejection (caller skips the mirror).
fn ensure_mirror_lease(st: &ApiState, auth: &AuthContext, scope: &ScopeKey) -> Option<i64> {
    let scope_id = scope.scope_id();
    let now = unix_now();
    {
        let leases = st.mirror_leases.lock().unwrap();
        if let Some((epoch, expires)) = leases.get(&scope_id) {
            if *expires > now {
                return Some(*epoch);
            }
        }
    }
    match st
        .store
        .acquire_lease(auth, scope, st.mirror_lease_ttl_seconds)
    {
        Ok(lease) => {
            st.mirror_leases
                .lock()
                .unwrap()
                .insert(scope_id, (lease.epoch, now + st.mirror_lease_ttl_seconds));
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
