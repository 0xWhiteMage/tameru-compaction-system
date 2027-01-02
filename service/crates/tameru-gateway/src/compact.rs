//! OpenAI Chat Completions gateway-mode compaction.
//!
//! Wires `POST /v1/chat/completions` into the shared `tameru-context-api`
//! `ApiState` / `tameru-workers` / `ContextSession` runtime when the caller
//! supplies an explicit `X-Tameru-Session-Id` header.
//!
//! Design invariants (per `/architecture`, `/integration`, `/roadmap` P2):
//! - **Explicit identity**: session IDs are never inferred from message
//!   prefixes; omitting `X-Tameru-Session-Id` keeps the route byte-transparent.
//! - **Fail-closed security & concurrency**: authz failures (`403`), stale
//!   `X-Tameru-Revision` (`409`), malformed headers (`400`), and conflicting
//!   `X-Tameru-Idempotency-Key` reuse (`409`) never fall back to passthrough.
//! - **Fail-open functionality**: unparseable/unsupported Chat Completions
//!   payloads or worker/store outages forward the original request bytes
//!   unchanged with `X-Tameru-Status: fallback-passthrough`.
//! - **Provider fidelity**: `system`/`developer` prompts, `user` and
//!   `assistant` turns (including `tool_calls` and reasoning blocks),
//!   multimodal content arrays, the most recent tool output, and all
//!   top-level/provider-specific fields are preserved untouched.

use bytes::Bytes;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::StatusCode;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use tameru_auth::Principal;
use tameru_context_api::{valid_session_id, ApiState, GatewaySessionError, GatewayStepInput};

pub const HEADER_SESSION_ID: &str = "x-tameru-session-id";
pub const HEADER_REVISION: &str = "x-tameru-revision";
pub const HEADER_MODE: &str = "x-tameru-mode";
pub const HEADER_IDEMPOTENCY_KEY: &str = "x-tameru-idempotency-key";

pub const HEADER_STATUS: &str = "x-tameru-status";
pub const HEADER_RECEIPT_ID: &str = "x-tameru-receipt-id";
pub const HEADER_BYTES_BEFORE: &str = "x-tameru-bytes-before";
pub const HEADER_BYTES_AFTER: &str = "x-tameru-bytes-after";
pub const HEADER_MESSAGES_COMPACTED: &str = "x-tameru-messages-compacted";
pub const HEADER_FALLBACK_REASON: &str = "x-tameru-fallback-reason";
pub const HEADER_IDEMPOTENT_REPLAY: &str = "x-tameru-idempotent-replay";

/// Minimum character length for a `tool` message to be eligible for
/// deterministic lossy compaction (mirrors `tameru.transcript.prune.MIN_TOOL_CHARS`).
pub const MIN_TOOL_CHARS: usize = 800;

/// Number of most-recent `tool` messages preserved verbatim (mirrors
/// `tameru.transcript.prune.PROTECT_LAST_TOOL`).
pub const PROTECT_LAST_TOOL: usize = 1;

/// Maximum number of tool messages compacted in a single gateway request so
/// per-request latency stays bounded.
const MAX_COMPACT_CANDIDATES: usize = 16;

/// Maximum entries retained in the in-memory idempotency cache.
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 256;

/// Maximum outbound body size eligible for idempotency caching (1 MiB).
/// Larger payloads still succeed normally but are not retained in memory.
pub const MAX_IDEMPOTENCY_ENTRY_BYTES: usize = 1024 * 1024;

/// Hard total body-byte budget for the in-memory idempotency cache (16 MiB).
/// Oldest entries are evicted FIFO until the new entry fits within this cap.
pub const MAX_IDEMPOTENCY_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Parsed explicit Tameru control headers from an inbound gateway request.
#[derive(Debug, Clone)]
pub struct TameruRequestHeaders {
    pub session_id: Option<String>,
    pub expected_revision: Option<i64>,
    pub mode: GatewayMode,
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayMode {
    Compact,
    Passthrough,
}

/// Response metadata headers attached to the downstream HTTP response.
#[derive(Debug, Clone, Default)]
pub struct CompactionHeaders {
    pub status: &'static str,
    pub session_id: Option<String>,
    pub revision: Option<i64>,
    pub receipt_ids: Vec<String>,
    pub bytes_before: Option<usize>,
    pub bytes_after: Option<usize>,
    pub messages_compacted: Option<usize>,
    pub fallback_reason: Option<&'static str>,
    pub idempotent_replay: bool,
}

impl CompactionHeaders {
    pub fn passthrough(session_id: Option<String>) -> Self {
        Self {
            status: "passthrough",
            session_id,
            ..Self::default()
        }
    }

    pub fn fallback(session_id: String, reason: &'static str, body_len: usize) -> Self {
        Self {
            status: "fallback-passthrough",
            session_id: Some(session_id),
            bytes_before: Some(body_len),
            bytes_after: Some(body_len),
            fallback_reason: Some(reason),
            ..Self::default()
        }
    }

    pub fn apply(&self, out: &mut HeaderMap) {
        insert_header(out, HEADER_STATUS, self.status);
        if let Some(sid) = &self.session_id {
            insert_header(out, HEADER_SESSION_ID, sid);
        }
        if let Some(rev) = self.revision {
            insert_header(out, HEADER_REVISION, &rev.to_string());
        }
        if !self.receipt_ids.is_empty() {
            let joined = self.receipt_ids.join(",");
            insert_header(out, HEADER_RECEIPT_ID, &joined);
        }
        if let Some(before) = self.bytes_before {
            insert_header(out, HEADER_BYTES_BEFORE, &before.to_string());
        }
        if let Some(after) = self.bytes_after {
            insert_header(out, HEADER_BYTES_AFTER, &after.to_string());
        }
        if let Some(n) = self.messages_compacted {
            insert_header(out, HEADER_MESSAGES_COMPACTED, &n.to_string());
        }
        if let Some(reason) = self.fallback_reason {
            insert_header(out, HEADER_FALLBACK_REASON, reason);
        }
        if self.idempotent_replay {
            insert_header(out, HEADER_IDEMPOTENT_REPLAY, "true");
        }
    }
}

fn insert_header(out: &mut HeaderMap, name: &'static str, val: &str) {
    if let (Ok(hn), Ok(hv)) = (
        HeaderName::from_bytes(name.as_bytes()),
        HeaderValue::from_str(val),
    ) {
        out.insert(hn, hv);
    }
}

/// Fail-closed gateway error returned directly to the caller without calling
/// the upstream provider.
#[derive(Debug, Clone)]
pub struct GatewayReject {
    pub status: StatusCode,
    pub code: &'static str,
    pub actual_revision: Option<i64>,
}

/// Byte- and count-bounded in-memory idempotency cache for repeated gateway
/// requests.
pub struct IdempotencyCache {
    max_entries: usize,
    max_entry_bytes: usize,
    max_total_bytes: usize,
    inner: Mutex<IdempotencyInner>,
}

impl Default for IdempotencyCache {
    fn default() -> Self {
        Self::with_limits(
            MAX_IDEMPOTENCY_ENTRIES,
            MAX_IDEMPOTENCY_ENTRY_BYTES,
            MAX_IDEMPOTENCY_TOTAL_BYTES,
        )
    }
}

#[derive(Default)]
struct IdempotencyInner {
    map: HashMap<IdempotencyKey, CachedCompaction>,
    order: VecDeque<IdempotencyKey>,
    total_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct IdempotencyKey {
    principal: String,
    epoch: i64,
    tenant: Option<String>,
    branch: String,
    session_id: String,
    expected_revision: Option<i64>,
    key: String,
}

#[derive(Debug, Clone)]
struct CachedCompaction {
    input_sha256: String,
    body: Bytes,
    headers: CompactionHeaders,
}

impl IdempotencyCache {
    pub fn with_limits(max_entries: usize, max_entry_bytes: usize, max_total_bytes: usize) -> Self {
        Self {
            max_entries,
            max_entry_bytes,
            max_total_bytes,
            inner: Mutex::new(IdempotencyInner::default()),
        }
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn retained_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }

    fn contains_key(&self, key: &IdempotencyKey) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .contains_key(key)
    }

    fn get(
        &self,
        key: &IdempotencyKey,
        input_sha256: &str,
        expected_revision: Option<i64>,
        live_revision: i64,
    ) -> Result<Option<(Bytes, CompactionHeaders)>, GatewayReject> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.map.get(key) else {
            return Ok(None);
        };
        if entry.input_sha256 != input_sha256 {
            return Err(GatewayReject {
                status: StatusCode::CONFLICT,
                code: "idempotency_conflict",
                actual_revision: Some(live_revision),
            });
        }
        if let Some(exp) = expected_revision {
            if live_revision != exp && entry.headers.revision != Some(live_revision) {
                return Err(GatewayReject {
                    status: StatusCode::CONFLICT,
                    code: "stale_revision",
                    actual_revision: Some(live_revision),
                });
            }
        }
        let mut headers = entry.headers.clone();
        headers.idempotent_replay = true;
        Ok(Some((entry.body.clone(), headers)))
    }

    fn insert(
        &self,
        key: IdempotencyKey,
        input_sha256: String,
        body: Bytes,
        headers: CompactionHeaders,
    ) {
        let body_len = body.len();
        if self.max_entries == 0
            || body_len > self.max_entry_bytes
            || body_len > self.max_total_bytes
        {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.map.contains_key(&key) {
            return;
        }
        while guard.order.len() >= self.max_entries
            || guard.total_bytes.saturating_add(body_len) > self.max_total_bytes
        {
            let Some(oldest) = guard.order.pop_front() else {
                break;
            };
            if let Some(removed) = guard.map.remove(&oldest) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.body.len());
            }
        }
        guard.total_bytes = guard.total_bytes.saturating_add(body_len);
        guard.order.push_back(key.clone());
        guard.map.insert(
            key,
            CachedCompaction {
                input_sha256,
                body,
                headers,
            },
        );
    }
}

fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a str>, GatewayReject> {
    let mut all = headers.get_all(name).iter();
    let Some(first) = all.next() else {
        return Ok(None);
    };
    if all.next().is_some() {
        return Err(GatewayReject {
            status: StatusCode::BAD_REQUEST,
            code: "duplicate_header",
            actual_revision: None,
        });
    }
    let s = first.to_str().map_err(|_| GatewayReject {
        status: StatusCode::BAD_REQUEST,
        code: "bad_header",
        actual_revision: None,
    })?;
    Ok(Some(s.trim()))
}

/// Parse and validate explicit `X-Tameru-*` control headers.
pub fn parse_tameru_headers(headers: &HeaderMap) -> Result<TameruRequestHeaders, GatewayReject> {
    let session_id = match single_header(headers, HEADER_SESSION_ID)? {
        Some(s) => {
            if !valid_session_id(s) {
                return Err(GatewayReject {
                    status: StatusCode::BAD_REQUEST,
                    code: "bad_session",
                    actual_revision: None,
                });
            }
            Some(s.to_string())
        }
        None => None,
    };

    let expected_revision = match single_header(headers, HEADER_REVISION)? {
        Some(s) => {
            let rev = s.parse::<i64>().map_err(|_| GatewayReject {
                status: StatusCode::BAD_REQUEST,
                code: "bad_revision",
                actual_revision: None,
            })?;
            if rev < 0 {
                return Err(GatewayReject {
                    status: StatusCode::BAD_REQUEST,
                    code: "bad_revision",
                    actual_revision: None,
                });
            }
            Some(rev)
        }
        None => None,
    };

    let mode = match single_header(headers, HEADER_MODE)? {
        None | Some("") | Some("compact") => GatewayMode::Compact,
        Some("passthrough") => GatewayMode::Passthrough,
        Some(_) => {
            return Err(GatewayReject {
                status: StatusCode::BAD_REQUEST,
                code: "bad_mode",
                actual_revision: None,
            });
        }
    };

    let idempotency_key = match single_header(headers, HEADER_IDEMPOTENCY_KEY)? {
        None | Some("") => None,
        Some(k) => {
            if k.len() > 128 || k.chars().any(|c| c.is_control()) {
                return Err(GatewayReject {
                    status: StatusCode::BAD_REQUEST,
                    code: "bad_idempotency_key",
                    actual_revision: None,
                });
            }
            Some(k.to_string())
        }
    };

    Ok(TameruRequestHeaders {
        session_id,
        expected_revision,
        mode,
        idempotency_key,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn extract_latest_user_query(messages: &[Value]) -> String {
    for msg in messages.iter().rev() {
        if msg.get("role").and_then(Value::as_str) != Some("user") {
            continue;
        }
        match msg.get("content") {
            Some(Value::String(s)) => return s.clone(),
            Some(Value::Array(parts)) => {
                let mut joined = String::new();
                for part in parts {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        if !joined.is_empty() {
                            joined.push('\n');
                        }
                        joined.push_str(text);
                    }
                }
                if !joined.is_empty() {
                    return joined;
                }
            }
            _ => {}
        }
    }
    String::new()
}

fn full_preservation_requested(query: &str) -> bool {
    let lower = query.to_ascii_lowercase();
    const PHRASES: &[&str] = &[
        "verbatim",
        "exact output",
        "do not truncate",
        "don't truncate",
        "unabridged",
        "full raw",
        "without summarizing",
        "without truncating",
    ];
    PHRASES.iter().any(|p| lower.contains(p))
}

/// Select indices of `messages` eligible for deterministic lossy compaction:
/// - only `role == "tool"` messages with plain string `content`
/// - never the most recent `PROTECT_LAST_TOOL` tool messages
/// - only `content.len() >= MIN_TOOL_CHARS`
/// - capped at `MAX_COMPACT_CANDIDATES` oldest candidates
fn select_compact_candidates(messages: &[Value], query: &str) -> Vec<usize> {
    if full_preservation_requested(query) {
        return Vec::new();
    }
    let tool_indices: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter_map(|(i, m)| {
            if m.get("role").and_then(Value::as_str) == Some("tool") {
                Some(i)
            } else {
                None
            }
        })
        .collect();
    if tool_indices.len() <= PROTECT_LAST_TOOL {
        return Vec::new();
    }
    let eligible_end = tool_indices.len() - PROTECT_LAST_TOOL;
    tool_indices[..eligible_end]
        .iter()
        .copied()
        .filter(|&idx| {
            messages[idx]
                .get("content")
                .and_then(Value::as_str)
                .is_some_and(|s| s.len() >= MIN_TOOL_CHARS)
        })
        .take(MAX_COMPACT_CANDIDATES)
        .collect()
}

/// Run OpenAI Chat Completions gateway-mode compaction when enabled.
///
/// Returns `(body_to_forward, Some(response_headers))` when the caller opted
/// into Tameru session controls, `(raw_body, None)` when `X-Tameru-Session-Id`
/// is omitted (preserving byte- and header-transparent passthrough), or
/// `Err(GatewayReject)` for fail-closed authz / revision / idempotency errors.
pub async fn maybe_compact_chat_completions(
    context: Option<&ApiState>,
    idempotency: &IdempotencyCache,
    principal: &Principal,
    req_headers: &TameruRequestHeaders,
    raw_body: Bytes,
) -> Result<(Bytes, Option<CompactionHeaders>), GatewayReject> {
    let Some(session_id) = req_headers.session_id.as_deref() else {
        return Ok((raw_body, None));
    };
    if req_headers.mode == GatewayMode::Passthrough {
        return Ok((
            raw_body,
            Some(CompactionHeaders::passthrough(Some(session_id.to_string()))),
        ));
    }
    let Some(api) = context else {
        return Ok((
            raw_body.clone(),
            Some(CompactionHeaders::fallback(
                session_id.to_string(),
                "context_unconfigured",
                raw_body.len(),
            )),
        ));
    };

    let input_hash = sha256_hex(&raw_body);
    let corr_id = req_headers
        .idempotency_key
        .as_deref()
        .unwrap_or(&input_hash[..16]);

    let idem_key = req_headers
        .idempotency_key
        .as_ref()
        .map(|k| IdempotencyKey {
            principal: principal.name.clone(),
            epoch: principal.epoch,
            tenant: principal.tenant.clone(),
            branch: principal.branch.clone(),
            session_id: session_id.to_string(),
            expected_revision: req_headers.expected_revision,
            key: k.clone(),
        });
    if let Some(ref key) = idem_key {
        if idempotency.contains_key(key) {
            // Never return cached metadata or body without first verifying
            // current session read authorization and live revision fail-closed.
            let (live_rev, _) = match api
                .gateway_verify_session_access(principal, session_id, corr_id)
                .await
            {
                Ok(state) => state,
                Err(GatewaySessionError::Forbidden(code)) => {
                    return Err(GatewayReject {
                        status: StatusCode::FORBIDDEN,
                        code,
                        actual_revision: None,
                    });
                }
                Err(GatewaySessionError::BadRequest(code)) => {
                    return Err(GatewayReject {
                        status: StatusCode::BAD_REQUEST,
                        code,
                        actual_revision: None,
                    });
                }
                Err(GatewaySessionError::StaleRevision { actual, .. }) => {
                    return Err(GatewayReject {
                        status: StatusCode::CONFLICT,
                        code: "stale_revision",
                        actual_revision: Some(actual),
                    });
                }
                Err(GatewaySessionError::Functional(reason)) => {
                    tracing::warn!(
                        session = session_id,
                        reason,
                        "gateway replay authz check functional failure; failing open to passthrough"
                    );
                    return Ok((
                        raw_body.clone(),
                        Some(CompactionHeaders::fallback(
                            session_id.to_string(),
                            reason,
                            raw_body.len(),
                        )),
                    ));
                }
            };
            if let Some((cached_body, cached_headers)) =
                idempotency.get(key, &input_hash, req_headers.expected_revision, live_rev)?
            {
                return Ok((cached_body, Some(cached_headers)));
            }
        }
    }

    // Parse request JSON; unsupported/malformed bodies fail OPEN to raw
    // passthrough so the upstream provider returns its native error.
    let mut doc: Value = match serde_json::from_slice(&raw_body) {
        Ok(Value::Object(map)) => Value::Object(map),
        _ => {
            return Ok((
                raw_body.clone(),
                Some(CompactionHeaders::fallback(
                    session_id.to_string(),
                    "non_object_body",
                    raw_body.len(),
                )),
            ));
        }
    };
    let Some(messages) = doc.get("messages").and_then(Value::as_array) else {
        return Ok((
            raw_body.clone(),
            Some(CompactionHeaders::fallback(
                session_id.to_string(),
                "missing_messages",
                raw_body.len(),
            )),
        ));
    };

    let query = extract_latest_user_query(messages);
    let candidates = select_compact_candidates(messages, &query);
    let steps: Vec<GatewayStepInput> = candidates
        .iter()
        .filter_map(|&idx| {
            messages[idx]
                .get("content")
                .and_then(Value::as_str)
                .map(|s| GatewayStepInput {
                    original_input: s.to_string(),
                    query: query.clone(),
                })
        })
        .collect();

    let outcome = match api
        .gateway_compact_steps(
            principal,
            session_id,
            req_headers.expected_revision,
            &steps,
            corr_id,
        )
        .await
    {
        Ok(o) => o,
        Err(GatewaySessionError::Forbidden(code)) => {
            return Err(GatewayReject {
                status: StatusCode::FORBIDDEN,
                code,
                actual_revision: None,
            });
        }
        Err(GatewaySessionError::StaleRevision { actual, .. }) => {
            return Err(GatewayReject {
                status: StatusCode::CONFLICT,
                code: "stale_revision",
                actual_revision: Some(actual),
            });
        }
        Err(GatewaySessionError::BadRequest(code)) => {
            return Err(GatewayReject {
                status: StatusCode::BAD_REQUEST,
                code,
                actual_revision: None,
            });
        }
        Err(GatewaySessionError::Functional(reason)) => {
            tracing::warn!(
                session = session_id,
                reason,
                "gateway compaction functional failure; failing open to passthrough"
            );
            return Ok((
                raw_body.clone(),
                Some(CompactionHeaders::fallback(
                    session_id.to_string(),
                    reason,
                    raw_body.len(),
                )),
            ));
        }
    };

    let receipt_ids: Vec<String> = outcome
        .results
        .iter()
        .filter(|r| !r.receipt_id.is_empty())
        .map(|r| r.receipt_id.clone())
        .collect();

    let mut compacted_count = 0usize;
    if !candidates.is_empty() {
        if let Some(msg_arr) = doc.get_mut("messages").and_then(Value::as_array_mut) {
            for (&msg_idx, res) in candidates.iter().zip(outcome.results.iter()) {
                let Some(ref compacted) = res.compacted_text else {
                    continue;
                };
                if compacted.trim().is_empty() {
                    continue;
                }
                let orig_len = msg_arr[msg_idx]
                    .get("content")
                    .and_then(Value::as_str)
                    .map(str::len)
                    .unwrap_or(0);
                if compacted.len() < orig_len {
                    if let Some(obj) = msg_arr[msg_idx].as_object_mut() {
                        obj.insert("content".to_string(), Value::String(compacted.clone()));
                        compacted_count += 1;
                    }
                }
            }
        }
    }

    let bytes_before = raw_body.len();
    let (out_body, status) = if compacted_count > 0 {
        match serde_json::to_vec(&doc) {
            Ok(encoded) if encoded.len() < bytes_before => (Bytes::from(encoded), "compacted"),
            _ => {
                compacted_count = 0;
                (raw_body, "unchanged")
            }
        }
    } else {
        // Zero messages compacted → forward original bytes byte-identical.
        (raw_body, "unchanged")
    };

    let headers = CompactionHeaders {
        status,
        session_id: Some(session_id.to_string()),
        revision: Some(outcome.revision),
        receipt_ids,
        bytes_before: Some(bytes_before),
        bytes_after: Some(out_body.len()),
        messages_compacted: Some(compacted_count),
        fallback_reason: None,
        idempotent_replay: false,
    };

    if let Some(key) = idem_key {
        idempotency.insert(key, input_hash, out_body.clone(), headers.clone());
    }

    Ok((out_body, Some(headers)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(k: &str) -> IdempotencyKey {
        IdempotencyKey {
            principal: "alice".to_string(),
            epoch: 1,
            tenant: Some("t1".to_string()),
            branch: "main".to_string(),
            session_id: "sess-1".to_string(),
            expected_revision: None,
            key: k.to_string(),
        }
    }

    #[test]
    fn idempotency_cache_enforces_per_entry_and_total_byte_caps() {
        let cache = IdempotencyCache::default();

        // Single body above MAX_IDEMPOTENCY_ENTRY_BYTES is skipped rather than
        // bloating memory.
        let oversized = Bytes::from(vec![b'x'; MAX_IDEMPOTENCY_ENTRY_BYTES + 1]);
        cache.insert(
            test_key("oversized"),
            "h-over".to_string(),
            oversized,
            CompactionHeaders::default(),
        );
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.retained_bytes(), 0);

        // Many large (900 KiB) entries must evict FIFO so total retained bytes
        // never exceed MAX_IDEMPOTENCY_TOTAL_BYTES (16 MiB).
        let chunk_size = 900 * 1024;
        for i in 0..30 {
            let body = Bytes::from(vec![b'a'; chunk_size]);
            cache.insert(
                test_key(&format!("k-{i}")),
                format!("h-{i}"),
                body,
                CompactionHeaders::default(),
            );
            assert!(
                cache.retained_bytes() <= MAX_IDEMPOTENCY_TOTAL_BYTES,
                "retained bytes {} exceeded cap {} at iteration {i}",
                cache.retained_bytes(),
                MAX_IDEMPOTENCY_TOTAL_BYTES,
            );
        }
        assert!(cache.len() <= MAX_IDEMPOTENCY_TOTAL_BYTES / chunk_size);
        assert!(!cache.contains_key(&test_key("k-0")));
        assert!(cache.contains_key(&test_key("k-29")));
    }
}
