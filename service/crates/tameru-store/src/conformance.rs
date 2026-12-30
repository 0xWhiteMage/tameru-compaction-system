//! C12 conformance runner — replays the REAL `vectors.json` (byte-identical
//! copy of `tameru/storage/conformance/vectors.json` from the v2 engine)
//! against `SqliteStore`, mirroring `tests/test_storage_conformance.py`.
//!
//! Step notation: `"$name"`/`"$name.field"` refs, `"sha256:<text>"`
//! expansion, `expect` closed outcome vocabulary, harness ops
//! (`advance_clock`, `revoke_principal`, `inject_fault`, `restart`,
//! `corrupt_blob`).

use crate::store::{FailPoint, SqliteStore};
use crate::types::*;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tameru_wire::sha256_text;

const FULL_RIGHTS: &[&str] = &[
    "read",
    "write",
    "commit",
    "blob_write",
    "lease",
    "delete",
    "journal_compact",
    "retention_apply",
    "gc",
    "export",
    "import",
    "restore",
    "journal",
    "admin",
];

#[derive(Debug)]
pub struct VectorResult {
    pub id: String,
    pub profile: String,
    pub passed: bool,
    pub error: Option<String>,
}

struct Ctx {
    store: SqliteStore,
    clock: Arc<AtomicU64>, // f64 bits
    vars: BTreeMap<String, Value>,
    principals: BTreeMap<String, Value>,
}

fn clock_of(bits: &Arc<AtomicU64>) -> f64 {
    f64::from_bits(bits.load(Ordering::SeqCst))
}

fn set_clock(bits: &Arc<AtomicU64>, v: f64) {
    bits.store(v.to_bits(), Ordering::SeqCst);
}

fn store_clock(bits: Arc<AtomicU64>) -> crate::store::Clock {
    Arc::new(move || clock_of(&bits))
}

/// Run every vector against the durable store. Returns per-vector results.
pub fn run_all() -> Vec<VectorResult> {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("vectors.json");
    assert_eq!(
        doc["schema"], "tameru.storage-conformance/1",
        "vectors schema mismatch"
    );
    let mut out = Vec::new();
    for v in doc["vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap().to_string();
        let profiles: Vec<String> = v["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect();
        for profile in profiles {
            // The SQLite store is the durable_fenced implementation; run
            // every declared profile against it and report honestly —
            // volatile-only vectors exercise the same semantics.
            let r = run_vector(v, &profile, &id);
            out.push(r);
        }
    }
    out
}

fn run_vector(v: &Value, profile: &str, id: &str) -> VectorResult {
    let tmp = std::env::temp_dir().join(format!(
        "tameru-conf-{}-{}-{:?}",
        id,
        profile,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db = tmp.join("store.db");
    let clock = Arc::new(AtomicU64::new(0f64.to_bits()));
    let store =
        match SqliteStore::open_with(&db, store_clock(clock.clone()), 16 * 1024 * 1024, 8, 4) {
            Ok(s) => s,
            Err(e) => {
                return VectorResult {
                    id: id.into(),
                    profile: profile.into(),
                    passed: false,
                    error: Some(format!("open: {e:?}")),
                };
            }
        };
    // Vector-level store config overrides (bytes_quota, caps).
    let mut ctx = Ctx {
        store,
        clock,
        vars: BTreeMap::new(),
        principals: v
            .get("principals")
            .and_then(|p| p.as_object())
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default(),
    };
    if let Some(cfg) = v.get("store") {
        // Reopen with configured limits (quota/caps) — vectors that set
        // them are volatile-profile quota tests; apply anyway.
        let quota = cfg
            .get("bytes_quota")
            .and_then(|x| x.as_i64())
            .unwrap_or(16 * 1024 * 1024);
        let snaps = cfg
            .get("max_open_snapshots")
            .and_then(|x| x.as_i64())
            .unwrap_or(8);
        let exports = cfg
            .get("max_open_exports")
            .and_then(|x| x.as_i64())
            .unwrap_or(4);
        if quota != 16 * 1024 * 1024 || snaps != 8 || exports != 4 {
            ctx.store =
                SqliteStore::open_with(&db, store_clock(ctx.clock.clone()), quota, snaps, exports)
                    .expect("reopen");
        }
    }
    let mut error = None;
    'steps: for step in v["steps"].as_array().unwrap() {
        if let Err(e) = run_step(&mut ctx, step) {
            error = Some(e);
            break 'steps;
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    VectorResult {
        id: id.into(),
        profile: profile.into(),
        passed: error.is_none(),
        error,
    }
}

fn resolve(v: &Value, vars: &BTreeMap<String, Value>) -> Value {
    match v {
        Value::String(s) => {
            if let Some(rest) = s.strip_prefix('$') {
                let mut parts = rest.split('.');
                let name = parts.next().unwrap();
                let mut cur = vars.get(name).cloned().unwrap_or(Value::Null);
                for part in parts {
                    cur = if part.chars().all(|c| c.is_ascii_digit()) {
                        cur.get(part.parse::<usize>().unwrap_or(0))
                            .cloned()
                            .unwrap_or(Value::Null)
                    } else {
                        cur.get(part).cloned().unwrap_or(Value::Null)
                    };
                }
                cur
            } else if let Some(text) = s.strip_prefix("sha256:") {
                Value::String(sha256_text(text))
            } else {
                v.clone()
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(|i| resolve(i, vars)).collect()),
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, val) in m {
                out.insert(k.clone(), resolve(val, vars));
            }
            Value::Object(out)
        }
        _ => v.clone(),
    }
}

fn scope_of(d: &Value) -> ScopeKey {
    ScopeKey {
        tenant: d
            .get("tenant")
            .and_then(|t| t.as_str())
            .map(|s| s.to_string()),
        branch: d["branch"].as_str().unwrap().to_string(),
        session: d
            .get("session")
            .and_then(|s| s.as_str())
            .unwrap_or("default")
            .to_string(),
    }
}

fn auth_of(step: &Value, principals: &BTreeMap<String, Value>) -> AuthContext {
    let spec = step.get("auth").cloned().unwrap_or(json!("full"));
    let spec = if spec.is_string() {
        let name = spec.as_str().unwrap();
        principals.get(name).cloned().unwrap_or(json!({
            "principal": name, "rights": FULL_RIGHTS, "branch": "main",
        }))
    } else {
        spec
    };
    AuthContext {
        principal: spec["principal"].as_str().unwrap().to_string(),
        rights: spec
            .get("rights")
            .and_then(|r| r.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_else(|| FULL_RIGHTS.iter().map(|s| s.to_string()).collect()),
        branch: spec
            .get("branch")
            .and_then(|b| b.as_str())
            .unwrap_or("main")
            .to_string(),
        epoch: spec.get("epoch").and_then(|e| e.as_i64()).unwrap_or(1),
        tenant: spec
            .get("tenant")
            .and_then(|t| t.as_str())
            .map(|s| s.to_string()),
    }
}

fn bytes_of(v: &Value) -> Result<Vec<u8>, String> {
    match v {
        Value::String(s) => Ok(s.as_bytes().to_vec()),
        Value::Object(m) => {
            if let Some(h) = m.get("hex").and_then(|x| x.as_str()) {
                (0..h.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&h[i..i + 2], 16))
                    .collect::<Result<Vec<u8>, _>>()
                    .map_err(|e| e.to_string())
            } else if let Some(b) = m.get("b64").and_then(|x| x.as_str()) {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(b)
                    .map_err(|e| e.to_string())
            } else {
                Err("bad bytes literal".into())
            }
        }
        _ => Err("bad bytes literal".into()),
    }
}

fn commit_request(d: &Value) -> Result<StoreCommitRequest, StoreError> {
    let cp_d = {
        let mut m = d["checkpoint"]
            .as_object()
            .cloned()
            .ok_or_else(|| StoreError::Io("bad checkpoint".into()))?;
        m.entry("schema".to_string())
            .or_insert(Value::String("tameru.checkpoint/1".into()));
        Value::Object(m)
    };
    let checkpoint =
        Checkpoint::from_dict(&cp_d).map_err(|e| StoreError::Io(format!("checkpoint: {e}")))?;
    let payload = d
        .get("payload_digest_override")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| checkpoint.payload_digest());
    Ok(StoreCommitRequest {
        commit_id: d["commit_id"].as_str().unwrap_or("").to_string(),
        idempotency_key: d["idempotency_key"].as_str().unwrap_or("").to_string(),
        scope: scope_of(&d["scope"]),
        branch: d["branch"].as_str().unwrap_or("").to_string(),
        parent_revision: d.get("parent_revision").and_then(|x| x.as_i64()),
        parent_digest: d
            .get("parent_digest")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
        checkpoint,
        payload_digest: payload,
        lease_epoch: d["lease_epoch"].as_i64().unwrap_or(0),
        policy_epoch: d["policy_epoch"].as_i64().unwrap_or(0),
        referenced_blobs: d
            .get("referenced_blobs")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        is_fork: d.get("is_fork").and_then(|x| x.as_bool()).unwrap_or(false),
        fork_parent_branch: d
            .get("fork_parent_branch")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
        merged_branches: d
            .get("merged_branches")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        dead_refs: tombstone_vec(d.get("dead_refs"))?,
        live_refs: tombstone_vec(d.get("live_refs"))?,
    })
}

fn str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn bad_tombstone_refs() -> StoreError {
    StoreError::Rejected(Rejected::detail("malformed", "bad_tombstone_refs"))
}

/// Commit-carried tombstone fields are validated by the store as
/// non-empty strings (memory.py `bad_tombstone_refs`): a non-array field
/// or a non-string element is the same malformed rejection, never a
/// silently dropped marker.
fn tombstone_vec(v: Option<&Value>) -> Result<Vec<String>, StoreError> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    let Some(arr) = v.as_array() else {
        return Err(bad_tombstone_refs());
    };
    arr.iter()
        .map(|x| {
            x.as_str()
                .map(str::to_string)
                .ok_or_else(bad_tombstone_refs)
        })
        .collect()
}

/// Save an outcome as a JSON Value for `$name`/`$name.field` refs.
fn save_value(result: &OpResult<Outcome>, _op: &str) -> Value {
    match result {
        Ok(o) => o.to_json(),
        Err(StoreError::Rejected(r)) => json!({
            "__rejected": {"reason": r.reason, "detail": r.detail,
                           "missing_right": r.missing_right},
        }),
        Err(_) => Value::Null,
    }
}

/// Wrap port results in a uniform enum mirroring `X | Rejected`.
#[derive(Debug)]
enum Outcome {
    Checkpoint(Checkpoint),
    Committed(Committed),
    Blob(BlobRef),
    Bytes(Vec<u8>),
    Journal(JournalPage),
    Lease(Lease),
    Snapshot(SnapshotHandle),
    Heads(BTreeMap<String, Checkpoint>),
    Bool(bool),
    Int(i64),
    ExportId(String),
    ExportPage(ExportPage),
    Usage(Usage),
    GC(GCReport),
    Retention(RetentionPolicy),
    DeadRefs(BTreeSet<String>),
    Ok,
}

impl Outcome {
    fn to_json(&self) -> Value {
        match self {
            Outcome::Checkpoint(cp) => cp.to_dict(),
            Outcome::Committed(c) => json!({
                "commit_id": c.commit_id, "branch": c.branch,
                "revision": c.revision, "checkpoint": c.checkpoint.to_dict(),
                "journal_seq": c.journal_seq,
                "deduplicated": c.deduplicated,
            }),
            Outcome::Blob(b) => json!({
                "ref_id": b.ref_id, "scope_id": b.scope_id,
                "digest": b.digest, "size_bytes": b.size_bytes,
            }),
            Outcome::Bytes(b) => json!({"__bytes_b64": base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD, b)}),
            Outcome::Journal(p) => json!({
                "entries": p.entries.iter().map(|e| json!({
                    "seq": e.seq, "commit_id": e.commit_id,
                    "idempotency_key": e.idempotency_key, "branch": e.branch,
                    "revision": e.revision,
                    "checkpoint_digest": e.checkpoint_digest,
                    "principal": e.principal, "timestamp": e.timestamp,
                })).collect::<Vec<_>>(),
                "next_since": p.next_since,
            }),
            Outcome::Lease(l) => json!({
                "scope_id": l.scope_id, "holder": l.holder,
                "epoch": l.epoch, "expires_at": l.expires_at,
            }),
            Outcome::Snapshot(s) => json!({
                "snapshot_id": s.snapshot_id, "scope_id": s.scope_id,
                "revision": s.revision, "pinned_refs": s.pinned_refs,
                "closed": s.closed,
            }),
            Outcome::Heads(m) => {
                Value::Object(m.iter().map(|(k, v)| (k.clone(), v.to_dict())).collect())
            }
            Outcome::Bool(b) => json!(b),
            Outcome::Int(i) => json!(i),
            Outcome::ExportId(s) => json!(s),
            Outcome::ExportPage(p) => json!({
                "export_id": p.export_id, "revision": p.revision,
                "checkpoints": p.checkpoints.iter()
                    .map(|c| c.to_dict()).collect::<Vec<_>>(),
                "blob_refs": p.blob_refs.iter().map(|b| json!({
                    "ref_id": b.ref_id, "scope_id": b.scope_id,
                    "digest": b.digest, "size_bytes": b.size_bytes,
                })).collect::<Vec<_>>(),
                "next_cursor": p.next_cursor, "done": p.done,
            }),
            Outcome::Usage(u) => json!({
                "scope_id": u.scope_id, "bytes_used": u.bytes_used,
                "bytes_quota": u.bytes_quota, "blob_count": u.blob_count,
                "checkpoint_count": u.checkpoint_count,
                "open_snapshots": u.open_snapshots,
                "open_exports": u.open_exports,
            }),
            Outcome::GC(g) => json!({
                "reclaimed_blobs": g.reclaimed_blobs,
                "reclaimed_bytes": g.reclaimed_bytes,
                "retained_roots": g.retained_roots,
            }),
            Outcome::Retention(p) => json!({
                "default_ttl_seconds": p.default_ttl_seconds,
                "dedup_window_seconds": p.dedup_window_seconds,
                "dedup_window_revisions": p.dedup_window_revisions,
                "grace_window_seconds": p.grace_window_seconds,
                "policy_epoch": p.policy_epoch,
            }),
            Outcome::DeadRefs(s) => json!(s.iter().collect::<Vec<_>>()),
            Outcome::Ok => json!({"ok": true}),
        }
    }
}

fn expect_check(result: &OpResult<Outcome>, expect: &Value) -> Result<(), String> {
    let kind = expect["type"].as_str().unwrap_or("");
    if kind == "rejected" {
        let Err(StoreError::Rejected(r)) = result else {
            return Err(format!("expected Rejected, got {result:?}"));
        };
        if r.reason != expect["reason"].as_str().unwrap_or("") {
            return Err(format!(
                "reason {} != {} ({})",
                r.reason, expect["reason"], r.detail
            ));
        }
        if let Some(d) = expect.get("detail").and_then(|x| x.as_str()) {
            if r.detail != d {
                return Err(format!("detail {:?} != {:?}", r.detail, d));
            }
        }
        if let Some(mr) = expect.get("missing_right").and_then(|x| x.as_str()) {
            if r.missing_right != Some(mr) {
                return Err(format!("missing_right {:?} != {:?}", r.missing_right, mr));
            }
        }
        return Ok(());
    }
    let Ok(outcome) = result else {
        return Err(format!("unexpected error: {result:?}"));
    };
    match kind {
        "committed" => {
            let Outcome::Committed(c) = outcome else {
                return Err("not committed".into());
            };
            if let Some(r) = expect.get("revision").and_then(|x| x.as_i64()) {
                if c.revision != r {
                    return Err(format!("revision {} != {}", c.revision, r));
                }
            }
            if let Some(d) = expect.get("deduplicated").and_then(|x| x.as_bool()) {
                if c.deduplicated != d {
                    return Err(format!("deduplicated {} != {}", c.deduplicated, d));
                }
            }
            if let Some(s) = expect.get("journal_seq").and_then(|x| x.as_i64()) {
                if c.journal_seq != s {
                    return Err(format!("journal_seq {} != {}", c.journal_seq, s));
                }
            }
        }
        "blob" => {
            let Outcome::Blob(b) = outcome else {
                return Err("not blob".into());
            };
            if let Some(s) = expect.get("size_bytes").and_then(|x| x.as_i64()) {
                if b.size_bytes != s {
                    return Err(format!("size {} != {}", b.size_bytes, s));
                }
            }
            if let Some(r) = expect.get("ref_id").and_then(|x| x.as_str()) {
                if b.ref_id != r {
                    return Err(format!("ref_id {} != {}", b.ref_id, r));
                }
            }
        }
        "bytes" => {
            let Outcome::Bytes(b) = outcome else {
                return Err("not bytes".into());
            };
            let want = bytes_of(&expect["data"])?;
            if *b != want {
                return Err(format!("bytes {:?} != {:?}", b, want));
            }
        }
        "lease" => {
            let Outcome::Lease(l) = outcome else {
                return Err("not lease".into());
            };
            if let Some(e) = expect.get("epoch").and_then(|x| x.as_i64()) {
                if l.epoch != e {
                    return Err(format!("epoch {} != {}", l.epoch, e));
                }
            }
            if let Some(h) = expect.get("holder").and_then(|x| x.as_str()) {
                if l.holder != h {
                    return Err(format!("holder {} != {}", l.holder, h));
                }
            }
        }
        "checkpoint" => {
            let Outcome::Checkpoint(c) = outcome else {
                return Err("not checkpoint".into());
            };
            if let Some(d) = expect.get("state_digest").and_then(|x| x.as_str()) {
                if c.state_digest != d {
                    return Err(format!("digest {} != {}", c.state_digest, d));
                }
            }
            if let Some(i) = expect.get("checkpoint_id").and_then(|x| x.as_str()) {
                if c.checkpoint_id != i {
                    return Err(format!("id {} != {}", c.checkpoint_id, i));
                }
            }
        }
        "heads" => {
            let Outcome::Heads(m) = outcome else {
                return Err("not heads".into());
            };
            let want: Vec<&str> = expect["branches"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            let got: Vec<&str> = m.keys().map(|s| s.as_str()).collect();
            if got != want {
                return Err(format!("branches {:?} != {:?}", got, want));
            }
            if let Some(sd) = expect.get("state_digests").and_then(|x| x.as_object()) {
                for (b, d) in sd {
                    let dg = d.as_str().unwrap_or("");
                    match m.get(b) {
                        Some(cp) if cp.state_digest == dg => {}
                        _ => return Err(format!("head {b} digest mismatch")),
                    }
                }
            }
        }
        "journal_page" => {
            let Outcome::Journal(p) = outcome else {
                return Err("not journal_page".into());
            };
            if let Some(c) = expect.get("count").and_then(|x| x.as_i64()) {
                if p.entries.len() as i64 != c {
                    return Err(format!("count {} != {}", p.entries.len(), c));
                }
            }
            if let Some(n) = expect.get("next_since") {
                let want = if n.is_null() { None } else { n.as_i64() };
                if p.next_since != want {
                    return Err(format!("next_since {:?} != {:?}", p.next_since, want));
                }
            }
        }
        "snapshot_handle" => {
            if !matches!(outcome, Outcome::Snapshot(_)) {
                return Err("not snapshot_handle".into());
            }
        }
        "export_id" => match outcome {
            Outcome::ExportId(s) if !s.is_empty() => {}
            _ => return Err("not export_id".into()),
        },
        "export_page" => {
            let Outcome::ExportPage(p) = outcome else {
                return Err("not export_page".into());
            };
            if let Some(c) = expect.get("count").and_then(|x| x.as_i64()) {
                if p.checkpoints.len() as i64 != c {
                    return Err(format!("count {} != {}", p.checkpoints.len(), c));
                }
            }
            if let Some(d) = expect.get("done").and_then(|x| x.as_bool()) {
                if p.done != d {
                    return Err(format!("done {} != {}", p.done, d));
                }
            }
            if let Some(n) = expect.get("next_cursor") {
                let want = if n.is_null() { None } else { n.as_i64() };
                if p.next_cursor != want {
                    return Err(format!("next_cursor {:?} != {:?}", p.next_cursor, want));
                }
            }
        }
        "usage" => {
            let Outcome::Usage(u) = outcome else {
                return Err("not usage".into());
            };
            for f in [
                "bytes_used",
                "bytes_quota",
                "blob_count",
                "checkpoint_count",
                "open_snapshots",
                "open_exports",
            ] {
                if let Some(w) = expect.get(f).and_then(|x| x.as_i64()) {
                    let got = match f {
                        "bytes_used" => u.bytes_used,
                        "bytes_quota" => u.bytes_quota,
                        "blob_count" => u.blob_count,
                        "checkpoint_count" => u.checkpoint_count,
                        "open_snapshots" => u.open_snapshots,
                        _ => u.open_exports,
                    };
                    if got != w {
                        return Err(format!("{f} {got} != {w}"));
                    }
                }
            }
        }
        "gc_report" => {
            let Outcome::GC(g) = outcome else {
                return Err("not gc_report".into());
            };
            for f in ["reclaimed_blobs", "reclaimed_bytes", "retained_roots"] {
                if let Some(w) = expect.get(f).and_then(|x| x.as_i64()) {
                    let got = match f {
                        "reclaimed_blobs" => g.reclaimed_blobs,
                        "reclaimed_bytes" => g.reclaimed_bytes,
                        _ => g.retained_roots,
                    };
                    if got != w {
                        return Err(format!("{f} {got} != {w}"));
                    }
                }
            }
        }
        "retention" => {
            let Outcome::Retention(p) = outcome else {
                return Err("not retention".into());
            };
            if let Some(e) = expect.get("policy_epoch").and_then(|x| x.as_i64()) {
                if p.policy_epoch != e {
                    return Err(format!("epoch {} != {}", p.policy_epoch, e));
                }
            }
        }
        "dead_refs" => {
            let Outcome::DeadRefs(s) = outcome else {
                return Err("not dead_refs".into());
            };
            let want: BTreeSet<String> = expect["refs"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if *s != want {
                let got: Vec<&str> = s.iter().map(String::as_str).collect();
                let w: Vec<&str> = want.iter().map(String::as_str).collect();
                return Err(format!("dead refs {got:?} != {w:?}"));
            }
        }
        "bool" => {
            let Outcome::Bool(b) = outcome else {
                return Err("not bool".into());
            };
            if *b != expect["value"].as_bool().unwrap_or(false) {
                return Err(format!("bool {b} != {}", expect["value"]));
            }
        }
        "int" => {
            let Outcome::Int(i) = outcome else {
                return Err("not int".into());
            };
            if *i != expect["value"].as_i64().unwrap_or(0) {
                return Err(format!("int {i} != {}", expect["value"]));
            }
        }
        "ok" => {}
        other => return Err(format!("unknown expect type {other}")),
    }
    Ok(())
}

fn failpoint(s: &str) -> Option<FailPoint> {
    Some(match s {
        "before_journal" => FailPoint::BeforeJournal,
        "torn_journal" => FailPoint::TornJournal,
        "after_journal_before_checkpoint" => FailPoint::AfterJournalBeforeCheckpoint,
        "after_verify_before_commit" => FailPoint::AfterVerifyBeforeCommit,
        "corrupt_blob" => FailPoint::CorruptBlob,
        _ => return None,
    })
}

fn run_step(ctx: &mut Ctx, step: &Value) -> Result<(), String> {
    let resolved = resolve(step, &ctx.vars);
    let op = resolved["op"].as_str().unwrap_or("").to_string();
    let auth = auth_of(&resolved, &ctx.principals);
    let expect = resolved
        .get("expect")
        .cloned()
        .unwrap_or(json!({"type": "ok"}));
    let save = resolved
        .get("save")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());

    let result: OpResult<Outcome> = (|| {
        let r: OpResult<Outcome> = match op.as_str() {
            "put_blob" => {
                let pol = blob_policy_from_value(resolved.get("policy")).map_err(StoreError::Io)?;
                ctx.store
                    .put_blob(
                        &auth,
                        &scope_of(&resolved["scope"]),
                        &bytes_of(&resolved["data"]).map_err(StoreError::Io)?,
                        Some(&pol),
                    )
                    .map(Outcome::Blob)
            }
            "read_range" => ctx
                .store
                .read_range(
                    &auth,
                    resolved["ref"].as_str().unwrap_or(""),
                    resolved.get("start").and_then(|x| x.as_i64()).unwrap_or(0),
                    resolved.get("end").and_then(|x| x.as_i64()),
                    resolved.get("pin_parent_digest").and_then(|x| x.as_str()),
                )
                .map(Outcome::Bytes),
            "commit" => {
                let req = commit_request(&resolved["request"])?;
                ctx.store.commit(&auth, &req).map(Outcome::Committed)
            }
            "record_dead_refs" => ctx
                .store
                .record_dead_refs(
                    &auth,
                    &scope_of(&resolved["scope"]),
                    &str_vec(resolved.get("dead_refs")),
                    &str_vec(resolved.get("live_refs")),
                    resolved.get("revision").and_then(|x| x.as_i64()),
                )
                .map(Outcome::Bool),
            "scope_dead_refs" => ctx
                .store
                .scope_dead_refs(&auth, &scope_of(&resolved["scope"]))
                .map(Outcome::DeadRefs),
            "get_checkpoint" => ctx
                .store
                .get_checkpoint(
                    &auth,
                    &scope_of(&resolved["scope"]),
                    resolved.get("rev").and_then(|x| x.as_i64()),
                    resolved.get("pin_parent_digest").and_then(|x| x.as_str()),
                )
                .map(Outcome::Checkpoint),
            "journal" => ctx
                .store
                .journal(
                    &auth,
                    &scope_of(&resolved["scope"]),
                    resolved.get("since").and_then(|x| x.as_i64()).unwrap_or(0),
                    resolved
                        .get("page_limit")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(50),
                )
                .map(Outcome::Journal),
            "journal_compact" => ctx
                .store
                .journal_compact(
                    &auth,
                    &scope_of(&resolved["scope"]),
                    resolved["through_revision"].as_i64().unwrap_or(0),
                )
                .map(Outcome::Int),
            "acquire_lease" => ctx
                .store
                .acquire_lease(
                    &auth,
                    &scope_of(&resolved["scope"]),
                    resolved
                        .get("ttl_seconds")
                        .and_then(|x| x.as_f64())
                        .unwrap_or(30.0),
                )
                .map(Outcome::Lease),
            "renew_lease" => ctx
                .store
                .renew_lease(
                    &auth,
                    &scope_of(&resolved["scope"]),
                    resolved["epoch"].as_i64().unwrap_or(0),
                    resolved
                        .get("ttl_seconds")
                        .and_then(|x| x.as_f64())
                        .unwrap_or(30.0),
                )
                .map(Outcome::Lease),
            "release_lease" => ctx
                .store
                .release_lease(
                    &auth,
                    &scope_of(&resolved["scope"]),
                    resolved["epoch"].as_i64().unwrap_or(0),
                )
                .map(Outcome::Bool),
            "delete" => ctx
                .store
                .delete(&auth, resolved["ref"].as_str().unwrap_or(""))
                .map(Outcome::Bool),
            "gc" => {
                let live: BTreeSet<String> = resolved
                    .get("live_refs")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                ctx.store
                    .gc(&auth, &scope_of(&resolved["scope"]), &live)
                    .map(Outcome::GC)
            }
            "snapshot" => ctx
                .store
                .snapshot(&auth, &scope_of(&resolved["scope"]))
                .map(Outcome::Snapshot),
            "close_snapshot" => ctx
                .store
                .close_snapshot(&auth, resolved["snapshot_id"].as_str().unwrap_or(""))
                .map(Outcome::Bool),
            "heads" => ctx
                .store
                .heads(&auth, &scope_of(&resolved["scope"]))
                .map(Outcome::Heads),
            "usage" => ctx
                .store
                .usage(&auth, &scope_of(&resolved["scope"]))
                .map(Outcome::Usage),
            "begin_export" => ctx
                .store
                .begin_export(&auth, &scope_of(&resolved["scope"]))
                .map(Outcome::ExportId),
            "read_export_page" => ctx
                .store
                .read_export_page(
                    &auth,
                    resolved["export_id"].as_str().unwrap_or(""),
                    resolved.get("cursor").and_then(|x| x.as_i64()).unwrap_or(0),
                    resolved
                        .get("page_limit")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(50),
                )
                .map(Outcome::ExportPage),
            "close_export" => ctx
                .store
                .close_export(&auth, resolved["export_id"].as_str().unwrap_or(""))
                .map(Outcome::Bool),
            "apply_retention" => {
                let pol =
                    retention_policy_from_value(&resolved["policy"]).map_err(StoreError::Io)?;
                ctx.store
                    .apply_retention(&auth, &scope_of(&resolved["scope"]), &pol)
                    .map(Outcome::Retention)
            }
            "advance_clock" => {
                let secs = resolved["seconds"].as_f64().unwrap_or(0.0);
                set_clock(&ctx.clock, clock_of(&ctx.clock) + secs);
                Ok(Outcome::Ok)
            }
            "revoke_principal" => {
                ctx.store
                    .revoke_principal(resolved["principal"].as_str().unwrap_or(""));
                Ok(Outcome::Ok)
            }
            "inject_fault" => {
                if let Some(fp) = failpoint(resolved["at"].as_str().unwrap_or("")) {
                    ctx.store.inject_fault(fp);
                }
                Ok(Outcome::Ok)
            }
            "restart" => {
                ctx.store = ctx.store.restart()?;
                Ok(Outcome::Ok)
            }
            "corrupt_blob" => {
                ctx.store
                    .corrupt_blob_for_test(resolved["ref"].as_str().unwrap_or(""))?;
                Ok(Outcome::Ok)
            }
            other => return Err(StoreError::Io(format!("unknown op {other}"))),
        };
        r
    })();

    // The `expect.type == "crash"` path: the op must have returned Crash.
    if expect["type"].as_str() == Some("crash") {
        match result {
            Err(StoreError::Crash) => {
                if let Some(s) = save {
                    ctx.vars.insert(s, Value::Null);
                }
                return Ok(());
            }
            other => return Err(format!("expected crash, got {other:?}")),
        }
    }
    expect_check(&result, &expect)?;
    if let Some(s) = save {
        ctx.vars.insert(s, save_value(&result, &op));
    }
    Ok(())
}

const VECTORS_JSON: &str = include_str!("../tests/conformance/storage_vectors.json");
