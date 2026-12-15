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
//! Durability: every committed session decision is mirrored into the
//! `tameru-store` CAS as a `svc-*` checkpoint lineage (state digest +
//! revision provenance; `record_count` counts CAS-referenced records,
//! which is zero — engine session records live worker-side). Mirror
//! failures are logged content-free and never fail the operation.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tameru_auth::{AuthError, Principal, TokenRegistry};
use tameru_store::types::{AuthContext, Checkpoint, ScopeKey, StoreCommitRequest};
use tameru_store::SqliteStore;
use tameru_wire::MAX_REQUEST_BYTES;
use tameru_workers::{Pool, PoolError};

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
        }
    }
}

pub fn router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/context/sessions/{session}/{op}", post(session_op))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BYTES))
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
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let principal = match authenticate(&st, &headers) {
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
    // Body must be a JSON object (empty body → empty params object).
    let params: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(v) if v.is_object() => v,
            _ => return err(StatusCode::BAD_REQUEST, "bad_request"),
        }
    };
    if let Some(obj) = params.as_object() {
        if obj.contains_key("op") || obj.contains_key("protocol") || obj.contains_key("id") {
            return err(StatusCode::BAD_REQUEST, "reserved_field");
        }
    }
    let frame = build_frame(&st, v4_op, &params, &principal, &session);
    let frame_bytes = match serde_json::to_vec(&frame) {
        Ok(b) => b,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    // Closed-schema gate before the worker sees a byte.
    if let Err(e) = tameru_wire::validate_frame(&frame_bytes) {
        return err(StatusCode::BAD_REQUEST, e.code());
    }
    let tenant = principal
        .tenant
        .clone()
        .unwrap_or_else(|| "default".to_string());
    let config = session_config(&st, &principal, &session);
    let reply = match st
        .pool
        .call_scoped(&tenant, &frame_bytes, Some(&session), Some(&config))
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
            mirror_commit(&st, &principal, &session, &reply_json);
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

/// Mint the v4 request frame: our id/op/protocol/correlation plus the
/// caller's params object fields (closed-schema enforced downstream).
fn build_frame(
    st: &ApiState,
    v4_op: &str,
    params: &Value,
    _principal: &Principal,
    _session: &str,
) -> Value {
    let mut frame = serde_json::Map::new();
    frame.insert(
        "id".to_string(),
        json!(format!("ctx-{}", st.seq.fetch_add(1, Ordering::Relaxed))),
    );
    frame.insert("op".to_string(), json!(v4_op));
    frame.insert("protocol".to_string(), json!(4));
    if let Some(obj) = params.as_object() {
        for (k, v) in obj {
            frame.insert(k.clone(), v.clone());
        }
    }
    if !frame.contains_key("correlation_id") {
        frame.insert(
            "correlation_id".to_string(),
            json!(format!("corr-{}", st.seq.fetch_add(1, Ordering::Relaxed))),
        );
    }
    Value::Object(frame)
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

// ------------------------------------------------- CAS commit mirroring

/// Mirror lineage branch/scope name for a session:
/// `svc-<sanitized>-<hash8>`. CAS genesis commits may only land on a
/// scope's own branch, so each session mirror gets its own
/// `(tenant, svc-*)` scope partition — the digest suffix keeps distinct
/// sessions from colliding after sanitization. Public so operators and
/// tests can locate mirror lineage.
pub fn mirror_branch_name(session: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(session.as_bytes());
    let suffix: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("svc-{}-{}", sanitize_branch(session), suffix)
}

/// Mirror one committed session decision into the CAS store. Best-effort
/// and content-free on failure: the engine session is authoritative;
/// this is the durable service-plane lineage (audit/recovery).
fn mirror_commit(st: &ApiState, p: &Principal, session: &str, reply: &Value) {
    let committed = reply.get("committed").and_then(|x| x.as_bool()) == Some(true);
    let revision = reply.get("revision").and_then(|x| x.as_i64()).unwrap_or(0);
    let state_digest = reply
        .get("state_digest")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if !committed || revision <= 0 || state_digest.len() != 64 {
        return;
    }
    // The mirror lives in its own `(tenant, svc-<session>)` scope: CAS
    // genesis commits only land on a scope's own branch, and isolating
    // the lineage means sessions never contend for parentage.
    let mirror_branch = mirror_branch_name(session);
    let mut auth = st.auth.auth_context(p);
    auth.branch = mirror_branch.clone();
    let scope = ScopeKey {
        tenant: p.tenant.clone(),
        branch: mirror_branch.clone(),
        session: session.to_string(),
    };
    let commit_id = format!("{}-{}", mirror_branch, revision);
    let idempotency_key = format!("{}-idem", commit_id);

    // Parent + lease, with one retry on stale_lease_epoch (another
    // mirror may have moved the lease).
    for attempt in 0..2 {
        let lease_epoch = match ensure_mirror_lease(st, &auth, &scope) {
            Some(e) => e,
            None => return,
        };
        // CAS head: (revision, state_digest); heads() adds the parent
        // checkpoint_id for readable lineage.
        let head_rev = match st.store.head_revisions(&auth, &scope) {
            Ok(h) => h.get(&mirror_branch).cloned(),
            Err(_) => return,
        };
        let parent_checkpoint_id = st
            .store
            .heads(&auth, &scope)
            .ok()
            .and_then(|h| h.get(&mirror_branch).map(|c| c.checkpoint_id.clone()));
        let (parent_revision, parent_digest) = head_rev
            .map(|(r, d)| (Some(r), Some(d)))
            .unwrap_or((None, None));
        let checkpoint = Checkpoint {
            checkpoint_id: format!("svc-{}-{}", sanitize_branch(session), revision)
                .chars()
                .take(120)
                .collect(),
            branch: mirror_branch.clone(),
            state_digest: state_digest.clone(),
            created_seq: revision,
            // CAS-referenced record count: engine session records live in
            // the worker's own store, so this checkpoint references zero.
            record_count: 0,
            parent: parent_checkpoint_id,
            authority_floor: None,
        };
        let payload_digest = checkpoint.payload_digest();
        let req = StoreCommitRequest {
            commit_id: commit_id.chars().take(120).collect(),
            idempotency_key: idempotency_key.chars().take(240).collect(),
            scope: scope.clone(),
            branch: mirror_branch.clone(),
            parent_revision,
            parent_digest,
            checkpoint,
            payload_digest,
            lease_epoch,
            policy_epoch: st.defaults.policy_epoch,
            referenced_blobs: Vec::new(),
            is_fork: false,
            fork_parent_branch: None,
            merged_branches: Vec::new(),
        };
        match st.store.commit(&auth, &req) {
            Ok(_) => return,
            Err(tameru_store::types::StoreError::Rejected(r))
                if r.reason == "stale_lease_epoch" && attempt == 0 =>
            {
                // Drop the cached lease and retry once with a fresh one.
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
