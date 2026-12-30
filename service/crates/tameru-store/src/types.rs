//! StoragePort domain types mirroring `tameru/storage/port.py` and
//! `tameru/model/records.py` (Checkpoint, AuthContext).

use serde_json::{Map, Value};
use std::collections::BTreeSet;
use tameru_wire::{canonical_bytes, sha256_canonical};

/// Closed rights vocabulary (port.py STORAGE_RIGHTS).
pub const STORAGE_RIGHTS: &[&str] = &[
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

/// Closed reject vocabulary (port.py REJECT_REASONS).
pub const REJECT_REASONS: &[&str] = &[
    "stale_parent",
    "stale_lease_epoch",
    "stale_policy",
    "quota_exceeded",
    "unauthorised",
    "pinned",
    "malformed",
];

#[derive(Debug, Clone)]
pub struct Rejected {
    pub reason: &'static str,
    pub detail: String,
    pub missing_right: Option<&'static str>,
}

impl Rejected {
    pub fn new(reason: &'static str) -> Self {
        Self {
            reason,
            detail: String::new(),
            missing_right: None,
        }
    }
    pub fn detail(reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
            missing_right: None,
        }
    }
    pub fn missing(reason: &'static str, right: &'static str) -> Self {
        Self {
            reason,
            detail: String::new(),
            missing_right: Some(right),
        }
    }
}

/// `X | Rejected` port union: `Ok` is the success payload.
pub type OpResult<T> = Result<T, StoreError>;

#[derive(Debug)]
pub enum StoreError {
    Rejected(Rejected),
    /// Injected crash fault — the operation did not complete.
    Crash,
    Io(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Rejected(r) => write!(f, "rejected:{}:{}", r.reason, r.detail),
            StoreError::Crash => write!(f, "crash"),
            StoreError::Io(e) => write!(f, "io:{e}"),
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Io(e.to_string())
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Io(e.to_string())
    }
}

impl StoreError {
    pub fn rejected(self) -> Option<Rejected> {
        match self {
            StoreError::Rejected(r) => Some(r),
            _ => None,
        }
    }
}

pub fn rej<T>(r: Rejected) -> OpResult<T> {
    Err(StoreError::Rejected(r))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeKey {
    pub tenant: Option<String>,
    pub branch: String,
    pub session: String,
}

impl ScopeKey {
    /// Canonical opaque scope id for `(tenant, branch)` — session excluded
    /// (memory.py `_scope_id`).
    pub fn scope_id(&self) -> String {
        let v = Value::Array(vec![
            self.tenant
                .as_ref()
                .map(|t| Value::String(t.clone()))
                .unwrap_or(Value::Null),
            Value::String(self.branch.clone()),
        ]);
        String::from_utf8(canonical_bytes(&v)).unwrap()
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct BlobPolicy {
    pub ttl_seconds: Option<f64>,
    pub pinned: bool,
    pub legal_hold: bool,
    pub retention_class: String,
    pub source_key: Option<String>,
}

impl BlobPolicy {
    pub fn effective(&self) -> BlobPolicy {
        let mut p = self.clone();
        if p.retention_class.is_empty() {
            p.retention_class = "default".to_string();
        }
        p
    }
    /// Any non-default retention class is a retention pin.
    pub fn retention_pinned(&self) -> bool {
        !matches!(self.retention_class.as_str(), "" | "default")
    }
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "ttl_seconds": self.ttl_seconds,
            "pinned": self.pinned,
            "legal_hold": self.legal_hold,
            "retention_class": self.retention_class,
            "source_key": self.source_key,
        })
    }
    pub fn from_json(v: &Value) -> BlobPolicy {
        BlobPolicy {
            ttl_seconds: v.get("ttl_seconds").and_then(|x| x.as_f64()),
            pinned: v.get("pinned").and_then(|x| x.as_bool()).unwrap_or(false),
            legal_hold: v
                .get("legal_hold")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            retention_class: v
                .get("retention_class")
                .and_then(|x| x.as_str())
                .unwrap_or("default")
                .to_string(),
            source_key: v
                .get("source_key")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RetentionPolicy {
    pub default_ttl_seconds: Option<f64>,
    pub dedup_window_seconds: f64,
    pub dedup_window_revisions: i64,
    pub grace_window_seconds: f64,
    pub policy_epoch: i64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            default_ttl_seconds: None,
            dedup_window_seconds: 3600.0,
            dedup_window_revisions: 16,
            grace_window_seconds: 60.0,
            policy_epoch: 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub principal: String,
    pub rights: BTreeSet<String>,
    pub branch: String,
    pub epoch: i64,
    pub tenant: Option<String>,
}

impl AuthContext {
    pub fn permits(&self, right: &str) -> bool {
        self.rights.contains(right)
    }
    /// First unknown right string in sorted order, if any — makes the
    /// whole context `malformed` (memory.py `_check_caller`).
    pub fn first_unknown_right(&self) -> Option<String> {
        self.rights
            .iter()
            .find(|r| !STORAGE_RIGHTS.contains(&r.as_str()))
            .cloned()
    }
}

/// `tameru.checkpoint/1` record (records.py Checkpoint).
#[derive(Debug, Clone, PartialEq)]
pub struct Checkpoint {
    pub checkpoint_id: String,
    pub branch: String,
    pub state_digest: String,
    pub created_seq: i64,
    pub record_count: i64,
    pub parent: Option<String>,
    pub authority_floor: Option<String>,
}

impl Checkpoint {
    /// `to_dict` — always emits `schema`, optional `parent` /
    /// `authority_floor` only when set.
    pub fn to_dict(&self) -> Value {
        let mut m = Map::new();
        m.insert("schema".into(), Value::String("tameru.checkpoint/1".into()));
        m.insert(
            "checkpoint_id".into(),
            Value::String(self.checkpoint_id.clone()),
        );
        m.insert("branch".into(), Value::String(self.branch.clone()));
        m.insert(
            "state_digest".into(),
            Value::String(self.state_digest.clone()),
        );
        m.insert("created_seq".into(), Value::from(self.created_seq));
        m.insert("record_count".into(), Value::from(self.record_count));
        if let Some(p) = &self.parent {
            m.insert("parent".into(), Value::String(p.clone()));
        }
        if let Some(a) = &self.authority_floor {
            m.insert("authority_floor".into(), Value::String(a.clone()));
        }
        Value::Object(m)
    }

    /// `from_dict` — validates the checkpoint/1 shape (schema required,
    /// five core fields present with sane types).
    pub fn from_dict(v: &Value) -> Result<Checkpoint, String> {
        let obj = v.as_object().ok_or("not_object")?;
        if obj.get("schema").and_then(|s| s.as_str()) != Some("tameru.checkpoint/1") {
            return Err("bad_schema".into());
        }
        let s = |k: &str| obj.get(k).and_then(|x| x.as_str()).map(|s| s.to_string());
        let i = |k: &str| obj.get(k).and_then(|x| x.as_i64());
        let checkpoint_id = s("checkpoint_id").ok_or("bad_checkpoint_id")?;
        let branch = s("branch").ok_or("bad_branch")?;
        let state_digest = s("state_digest").ok_or("bad_state_digest")?;
        let created_seq = i("created_seq").ok_or("bad_created_seq")?;
        let record_count = i("record_count").ok_or("bad_record_count")?;
        if created_seq < 0 || record_count < 0 {
            return Err("bad_count".into());
        }
        Ok(Checkpoint {
            checkpoint_id,
            branch,
            state_digest,
            created_seq,
            record_count,
            parent: s("parent"),
            authority_floor: s("authority_floor"),
        })
    }

    /// Canonical digest binding (`sha256_canonical(to_dict())`).
    pub fn payload_digest(&self) -> String {
        sha256_canonical(&self.to_dict())
    }
}

#[derive(Debug, Clone)]
pub struct StoreCommitRequest {
    pub commit_id: String,
    pub idempotency_key: String,
    pub scope: ScopeKey,
    pub branch: String,
    pub parent_revision: Option<i64>,
    pub parent_digest: Option<String>,
    pub checkpoint: Checkpoint,
    pub payload_digest: String,
    pub lease_epoch: i64,
    pub policy_epoch: i64,
    pub referenced_blobs: Vec<String>,
    pub is_fork: bool,
    pub fork_parent_branch: Option<String>,
    pub merged_branches: Vec<String>,
    /// Payload refs whose scope tombstone markers move with this commit
    /// (memory.py `StoreCommitRequest.dead_refs`/`live_refs`): applied at
    /// the commit's own revision inside the commit transaction and
    /// persisted with it, so a restart keeps the markers.
    pub dead_refs: Vec<String>,
    pub live_refs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Committed {
    pub commit_id: String,
    pub branch: String,
    pub revision: i64,
    pub checkpoint: Checkpoint,
    pub journal_seq: i64,
    pub deduplicated: bool,
}

#[derive(Debug, Clone)]
pub struct BlobRef {
    pub ref_id: String,
    pub scope_id: String,
    pub digest: String,
    pub size_bytes: i64,
}

#[derive(Debug, Clone)]
pub struct JournalEntry {
    pub seq: i64,
    pub commit_id: String,
    pub idempotency_key: String,
    pub branch: String,
    pub revision: i64,
    pub checkpoint_digest: String,
    pub principal: String,
    pub timestamp: f64,
}

#[derive(Debug, Clone)]
pub struct JournalPage {
    pub entries: Vec<JournalEntry>,
    pub next_since: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Lease {
    pub scope_id: String,
    pub holder: String,
    pub epoch: i64,
    pub expires_at: f64,
}

#[derive(Debug, Clone)]
pub struct SnapshotHandle {
    pub snapshot_id: String,
    pub scope_id: String,
    pub revision: i64,
    pub pinned_refs: Vec<String>,
    pub closed: bool,
}

#[derive(Debug, Clone)]
pub struct ExportPage {
    pub export_id: String,
    pub revision: i64,
    pub checkpoints: Vec<Checkpoint>,
    pub blob_refs: Vec<BlobRef>,
    pub next_cursor: Option<i64>,
    pub done: bool,
}

#[derive(Debug, Clone)]
pub struct Usage {
    pub scope_id: String,
    pub bytes_used: i64,
    pub bytes_quota: i64,
    pub blob_count: i64,
    pub checkpoint_count: i64,
    pub open_snapshots: i64,
    pub open_exports: i64,
}

#[derive(Debug, Clone)]
pub struct GCReport {
    pub reclaimed_blobs: i64,
    pub reclaimed_bytes: i64,
    pub retained_roots: i64,
}

/// `sha256:<hex>` helper used by conformance vectors.
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// `_retention_pinned` equivalent lives on BlobPolicy.
pub fn blob_policy_from_value(v: Option<&Value>) -> Result<BlobPolicy, String> {
    match v {
        None | Some(Value::Null) => Ok(BlobPolicy::default()),
        Some(obj) => {
            let o = obj.as_object().ok_or("bad_policy")?;
            let f = |k: &str| o.get(k);
            Ok(BlobPolicy {
                ttl_seconds: f("ttl_seconds")
                    .map(|x| x.as_f64().ok_or("bad_ttl").map_err(|e: &str| e.to_string()))
                    .transpose()?,
                pinned: f("pinned").and_then(|x| x.as_bool()).unwrap_or(false),
                legal_hold: f("legal_hold").and_then(|x| x.as_bool()).unwrap_or(false),
                retention_class: f("retention_class")
                    .and_then(|x| x.as_str())
                    .unwrap_or("default")
                    .to_string(),
                source_key: f("source_key")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string()),
            })
        }
    }
}

pub fn retention_policy_from_value(v: &Value) -> Result<RetentionPolicy, String> {
    let o = v.as_object().ok_or("bad_policy")?;
    let f = |k: &str| o.get(k);
    let num = |k: &str| -> Result<Option<f64>, String> {
        match f(k) {
            None | Some(Value::Null) => Ok(None),
            Some(x) => x.as_f64().map(Some).ok_or_else(|| "bad_number".to_string()),
        }
    };
    let int = |k: &str, default: i64| -> Result<i64, String> {
        match f(k) {
            None => Ok(default),
            Some(x) => x.as_i64().ok_or_else(|| "bad_int".to_string()),
        }
    };
    Ok(RetentionPolicy {
        default_ttl_seconds: num("default_ttl_seconds")?,
        dedup_window_seconds: num("dedup_window_seconds")?.unwrap_or(3600.0),
        dedup_window_revisions: int("dedup_window_revisions", 16)?,
        grace_window_seconds: num("grace_window_seconds")?.unwrap_or(60.0),
        policy_epoch: int("policy_epoch", 1)?,
    })
}
