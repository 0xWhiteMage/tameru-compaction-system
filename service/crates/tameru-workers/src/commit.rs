//! Fail-closed `CommitRequest` service re-check.
//!
//! A commit only reaches `SqliteStore::commit` after EVERY gate passes:
//! structural validity, payload-digest recompute (mutation), a consumed
//! `verify_prepare` correlation (uncorrelated), tenant/scope binding,
//! worker-side digest re-verification, current `policy_digest`, and only
//! then the store's own CAS/lease/policy checks. Any failure means ZERO
//! commit — callers verify via `heads()`/journal counts.

use crate::pool::{Pool, PoolError, PrepareOutcome};
use serde_json::Value;
use std::sync::Arc;
use tameru_store::types::{is_hex64, Checkpoint, ScopeKey, StoreCommitRequest};
use tameru_store::{SqliteStore, StoreError};
use tameru_wire::sha256_canonical;

/// Wire-level CommitRequest as carried inside `verify_prepare` /
/// `commit_request`. `raw` is the untouched JSON object embedded in the
/// worker verify call; the typed fields drive the service re-checks.
#[derive(Debug, Clone)]
pub struct CommitRequestWire {
    pub raw: Value,
    pub commit_id: String,
    pub idempotency_key: String,
    pub scope_tenant: Option<String>,
    pub scope_branch: String,
    pub scope_session: String,
    pub branch: String,
    pub parent_revision: Option<i64>,
    pub parent_digest: Option<String>,
    pub checkpoint: Value,
    pub payload_digest: String,
    pub lease_epoch: i64,
    pub policy_epoch: i64,
    pub referenced_blobs: Vec<String>,
    pub policy_digest: Option<String>,
    pub receipt_digest: Option<String>,
    pub correlation_id: String,
}

#[derive(Debug)]
pub enum CommitReject {
    Malformed(String),
    MutatedDigest,
    Uncorrelated,
    WrongScope,
    StalePolicy,
    BadReceiptDigest,
    BadCheckpoint(String),
    WorkerRejected(String),
    Pool(PoolError),
    StoreRejected(String),
    Store(String),
}

impl std::fmt::Display for CommitReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed:{m}"),
            Self::MutatedDigest => write!(f, "mutated_digest"),
            Self::Uncorrelated => write!(f, "uncorrelated"),
            Self::WrongScope => write!(f, "wrong_scope"),
            Self::StalePolicy => write!(f, "stale_policy"),
            Self::BadReceiptDigest => write!(f, "bad_receipt_digest"),
            Self::BadCheckpoint(m) => write!(f, "bad_checkpoint:{m}"),
            Self::WorkerRejected(m) => write!(f, "worker_rejected:{m}"),
            Self::Pool(e) => write!(f, "pool:{e}"),
            Self::StoreRejected(r) => write!(f, "store_rejected:{r}"),
            Self::Store(m) => write!(f, "store:{m}"),
        }
    }
}

impl std::error::Error for CommitReject {}

impl From<PoolError> for CommitReject {
    fn from(e: PoolError) -> Self {
        Self::Pool(e)
    }
}

fn req_str<'a>(obj: &'a Value, key: &str) -> Result<&'a str, CommitReject> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CommitReject::Malformed(format!("missing/empty {key}")))
}

fn req_i64(obj: &Value, key: &str) -> Result<i64, CommitReject> {
    obj.get(key)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| CommitReject::Malformed(format!("missing/bad {key}")))
}

fn req_opt_i64(obj: &Value, key: &str) -> Result<Option<i64>, CommitReject> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| CommitReject::Malformed(format!("bad {key}"))),
    }
}

fn req_hex64(obj: &Value, key: &str, required: bool) -> Result<Option<String>, CommitReject> {
    match obj.get(key) {
        None | Some(Value::Null) => {
            if required {
                Err(CommitReject::Malformed(format!("missing {key}")))
            } else {
                Ok(None)
            }
        }
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| CommitReject::Malformed(format!("bad {key}")))?;
            if !is_hex64(s) {
                return Err(CommitReject::Malformed(format!("bad {key}")));
            }
            Ok(Some(s.to_string()))
        }
    }
}

impl CommitRequestWire {
    /// Strict structural parse of the `commit_request` object.
    pub fn parse(raw: Value) -> Result<Self, CommitReject> {
        let obj = raw
            .as_object()
            .ok_or_else(|| CommitReject::Malformed("not_object".into()))?;
        let scope = obj
            .get("scope")
            .and_then(|v| v.as_object())
            .ok_or_else(|| CommitReject::Malformed("missing scope".into()))?;
        let scope_tenant = match scope.get("tenant") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| CommitReject::Malformed("bad scope.tenant".into()))?
                    .to_string(),
            ),
        };
        let scope_branch = scope
            .get("branch")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CommitReject::Malformed("missing scope.branch".into()))?
            .to_string();
        let scope_session = scope
            .get("session")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CommitReject::Malformed("missing scope.session".into()))?
            .to_string();
        let checkpoint = obj
            .get("checkpoint")
            .cloned()
            .ok_or_else(|| CommitReject::Malformed("missing checkpoint".into()))?;
        let referenced_blobs = match obj.get("referenced_blobs") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(|s| s.to_string())
                        .ok_or_else(|| CommitReject::Malformed("bad referenced_blobs".into()))
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(CommitReject::Malformed("bad referenced_blobs".into())),
        };
        let payload_digest = req_hex64(&raw, "payload_digest", true)?.unwrap();
        let parent_digest = req_hex64(&raw, "parent_digest", false)?;
        let receipt_digest = req_hex64(&raw, "receipt_digest", false)?;
        let policy_digest = req_hex64(&raw, "policy_digest", false)?;
        let correlation_id = req_str(&raw, "correlation_id")?.to_string();
        let commit_id = req_str(&raw, "commit_id")?.to_string();
        let idempotency_key = req_str(&raw, "idempotency_key")?.to_string();
        let branch = req_str(&raw, "branch")?.to_string();
        let parent_revision = req_opt_i64(&raw, "parent_revision")?;
        let lease_epoch = req_i64(&raw, "lease_epoch")?;
        let policy_epoch = req_i64(&raw, "policy_epoch")?;
        // Epoch/revision bounds: lease epochs start at 1, policy epochs
        // and parent revisions are non-negative — negatives would alias
        // store-side comparisons.
        if lease_epoch < 1 {
            return Err(CommitReject::Malformed("bad lease_epoch".into()));
        }
        if policy_epoch < 0 {
            return Err(CommitReject::Malformed("bad policy_epoch".into()));
        }
        if parent_revision.is_some_and(|r| r < 0) {
            return Err(CommitReject::Malformed("bad parent_revision".into()));
        }
        // referenced_blobs is a bounded list of hex digests — an
        // unbounded or malformed list would fan out into store lookups.
        if referenced_blobs.len() > 4096 || referenced_blobs.iter().any(|s| !is_hex64(s)) {
            return Err(CommitReject::Malformed("bad referenced_blobs".into()));
        }
        // The request's own branch must match the scope branch it claims.
        if branch != scope_branch {
            return Err(CommitReject::Malformed("branch != scope.branch".into()));
        }
        Ok(Self {
            raw,
            commit_id,
            idempotency_key,
            scope_tenant,
            scope_branch,
            scope_session,
            branch,
            parent_revision,
            parent_digest,
            checkpoint,
            payload_digest,
            lease_epoch,
            policy_epoch,
            referenced_blobs,
            policy_digest,
            receipt_digest,
            correlation_id,
        })
    }
}

/// Run the full fail-closed gate then the store CAS commit.
pub async fn commit_request(
    pool: &Arc<Pool>,
    store: &SqliteStore,
    auth: &tameru_store::types::AuthContext,
    tenant: &str,
    req: CommitRequestWire,
) -> Result<tameru_store::types::Committed, CommitReject> {
    // 1. Payload digest must bind the checkpoint bytes — a mutated
    //    checkpoint or digest never reaches the worker or the store.
    let computed = sha256_canonical(&req.checkpoint);
    if computed != req.payload_digest {
        return Err(CommitReject::MutatedDigest);
    }
    // 2. Tenant binding: the request scope must name THIS tenant —
    //    checked BEFORE consuming the prepare so a cross-tenant probe
    //    cannot burn another tenant's single-use correlation.
    if req.scope_tenant.as_deref() != Some(tenant) {
        return Err(CommitReject::WrongScope);
    }
    // 3. Correlation must name a live verify_prepare (single-use,
    //    tenant-scoped).
    if !pool.consume_prepare(tenant, &req.correlation_id) {
        return Err(CommitReject::Uncorrelated);
    }
    // 4. Checkpoint shape (tameru.checkpoint/1).
    let checkpoint = Checkpoint::from_dict(&req.checkpoint).map_err(CommitReject::BadCheckpoint)?;
    // 5. Worker-side re-verification of the same commit_request (does NOT
    //    re-arm the pending gate — record_pending=false).
    let outcome: PrepareOutcome = pool
        .prepare_ex(tenant, &req.raw, &req.correlation_id, false)
        .await?;
    if !outcome.valid {
        return Err(CommitReject::WorkerRejected(
            outcome.reason.unwrap_or_else(|| "invalid".into()),
        ));
    }
    // 6. Service-level policy gate: an echoed policy_digest must match the
    //    scope's CURRENT fingerprint (covers policy rollback — the epoch
    //    inside the fingerprint always moves forward).
    let scope_key = ScopeKey {
        tenant: Some(tenant.to_string()),
        branch: req.scope_branch.clone(),
        session: req.scope_session.clone(),
    };
    if let Some(pd) = &req.policy_digest {
        let current = store
            .policy_fingerprint(&scope_key)
            .map_err(|e| CommitReject::Store(e.to_string()))?;
        if *pd != current {
            return Err(CommitReject::StalePolicy);
        }
    }
    // 7. receipt_digest, when present, is a digest — already hex-checked.
    // 8. CAS commit — the store re-checks parent/lease/policy/dedup.
    let sreq = StoreCommitRequest {
        commit_id: req.commit_id,
        idempotency_key: req.idempotency_key,
        scope: scope_key,
        branch: req.branch,
        parent_revision: req.parent_revision,
        parent_digest: req.parent_digest,
        checkpoint,
        payload_digest: req.payload_digest,
        lease_epoch: req.lease_epoch,
        policy_epoch: req.policy_epoch,
        referenced_blobs: req.referenced_blobs,
        is_fork: false,
        fork_parent_branch: None,
        merged_branches: Vec::new(),
        dead_refs: Vec::new(),
        live_refs: Vec::new(),
    };
    match store.commit(auth, &sreq) {
        Ok(c) => Ok(c),
        Err(StoreError::Rejected(r)) => Err(CommitReject::StoreRejected(r.reason.to_string())),
        Err(e) => Err(CommitReject::Store(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid_request() -> Value {
        json!({
            "commit_id": "c1",
            "idempotency_key": "k1",
            "correlation_id": "corr-1",
            "scope": {"tenant": "t1", "branch": "main", "session": "s1"},
            "branch": "main",
            "checkpoint": {"checkpoint_id": "cp1"},
            "payload_digest": "ab".repeat(32),
            "lease_epoch": 3,
            "policy_epoch": 1,
            "referenced_blobs": ["cd".repeat(32)],
        })
    }

    fn parse_with(
        patch: impl FnOnce(&mut serde_json::Map<String, Value>),
    ) -> Result<CommitRequestWire, CommitReject> {
        let mut v = valid_request();
        patch(v.as_object_mut().unwrap());
        CommitRequestWire::parse(v)
    }

    #[test]
    fn parse_accepts_valid_request() {
        let w = CommitRequestWire::parse(valid_request()).unwrap();
        assert_eq!(w.scope_tenant.as_deref(), Some("t1"));
        assert_eq!(w.scope_branch, "main");
        assert_eq!(w.lease_epoch, 3);
        assert_eq!(w.referenced_blobs.len(), 1);
    }

    #[test]
    fn parse_rejects_bad_epochs_and_revision() {
        // lease_epoch starts at 1; policy_epoch/parent_revision >= 0.
        for bad in [0i64, -1, -99] {
            let r = parse_with(|o| {
                o.insert("lease_epoch".into(), json!(bad));
            });
            assert!(
                matches!(r, Err(CommitReject::Malformed(_))),
                "lease_epoch {bad}"
            );
        }
        for bad in [-1i64, -7] {
            let r = parse_with(|o| {
                o.insert("policy_epoch".into(), json!(bad));
            });
            assert!(
                matches!(r, Err(CommitReject::Malformed(_))),
                "policy_epoch {bad}"
            );
        }
        for bad in [-1i64, -42] {
            let r = parse_with(|o| {
                o.insert("parent_revision".into(), json!(bad));
            });
            assert!(
                matches!(r, Err(CommitReject::Malformed(_))),
                "parent_revision {bad}"
            );
        }
        // Boundary values still parse.
        assert!(parse_with(|o| {
            o.insert("lease_epoch".into(), json!(1));
            o.insert("policy_epoch".into(), json!(0));
            o.insert("parent_revision".into(), json!(0));
        })
        .is_ok());
    }

    #[test]
    fn parse_rejects_bad_referenced_blobs() {
        // Non-hex64 entries.
        for bad in [
            "zz".repeat(32),
            "AB".repeat(32),
            "short".to_string(),
            "cd".repeat(31),
        ] {
            let r = parse_with(|o| {
                o.insert("referenced_blobs".into(), json!([bad]));
            });
            assert!(matches!(r, Err(CommitReject::Malformed(_))), "ref {bad}");
        }
        // Over the 4096-entry cap.
        let huge = vec!["cd".repeat(32); 4097];
        let r = parse_with(|o| {
            o.insert("referenced_blobs".into(), json!(huge));
        });
        assert!(matches!(r, Err(CommitReject::Malformed(_))));
        // Exactly at the cap parses.
        let at_cap = vec!["cd".repeat(32); 4096];
        assert!(parse_with(|o| {
            o.insert("referenced_blobs".into(), json!(at_cap));
        })
        .is_ok());
    }

    #[test]
    fn parse_rejects_branch_scope_mismatch() {
        let r = parse_with(|o| {
            o.insert("branch".into(), json!("dev"));
        });
        assert!(matches!(r, Err(CommitReject::Malformed(_))));
        // scope.branch itself is still required.
        let r = parse_with(|o| {
            o.get_mut("scope")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove("branch");
        });
        assert!(matches!(r, Err(CommitReject::Malformed(_))));
    }
}
