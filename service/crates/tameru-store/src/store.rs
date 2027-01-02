//! `SqliteStore` — durable_fenced `StoragePort` on SQLite WAL.
//!
//! Mirrors `tameru/storage/memory.py` semantics exactly: authorisation
//! before dedup, idempotency resolved before parent/lease/policy checks,
//! monotonic lease epochs and policy epochs, content-addressed blobs with
//! per-4KiB-block SHA-256 verified on read, journal + CAS commit records
//! in one transaction (WAL gives the same crash atomicity the vectors
//! assert), injectable clock, fault injection for crash vectors.

use crate::types::*;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tameru_wire::{canonical_bytes, sha256_bytes, sha256_canonical};

const BLOCK: usize = 4096;
const PAGE_CAP: i64 = 500;

pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailPoint {
    BeforeJournal,
    TornJournal,
    AfterJournalBeforeCheckpoint,
    AfterVerifyBeforeCommit,
    CorruptBlob,
}

pub struct SqliteStore {
    conn: Mutex<Connection>,
    path: String,
    clock: Clock,
    bytes_quota: i64,
    max_open_snapshots: i64,
    max_open_exports: i64,
    revoked: Mutex<BTreeSet<String>>,
    min_auth_epoch: Mutex<BTreeMap<String, i64>>,
    fail_next_at: Mutex<Option<FailPoint>>,
}

fn default_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    })
}

const SCHEMA: &str = r#"
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS scopes(
  scope_id TEXT PRIMARY KEY,
  tenant TEXT, branch TEXT,
  policy_ttl REAL, policy_dedup_s REAL, policy_dedup_r INTEGER,
  policy_grace REAL, policy_epoch INTEGER NOT NULL DEFAULT 1,
  journal_seq INTEGER NOT NULL DEFAULT 0,
  lease_holder TEXT, lease_epoch INTEGER, lease_expires REAL,
  lease_counter INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS commits(
  scope_id TEXT NOT NULL, branch TEXT NOT NULL, revision INTEGER NOT NULL,
  commit_id TEXT NOT NULL, parent_revision INTEGER, parent_digest TEXT,
  checkpoint TEXT NOT NULL, state_digest TEXT NOT NULL,
  referenced_blobs TEXT NOT NULL, merged_branches TEXT NOT NULL,
  fork_parent_branch TEXT, is_fork INTEGER NOT NULL,
  journal_seq INTEGER NOT NULL, timestamp REAL NOT NULL,
  PRIMARY KEY(scope_id, branch, revision)
);
CREATE INDEX IF NOT EXISTS commits_digest
  ON commits(scope_id, state_digest);
CREATE TABLE IF NOT EXISTS branch_heads(
  scope_id TEXT NOT NULL, branch TEXT NOT NULL, revision INTEGER NOT NULL,
  PRIMARY KEY(scope_id, branch)
);
CREATE TABLE IF NOT EXISTS journal(
  scope_id TEXT NOT NULL, seq INTEGER NOT NULL,
  commit_id TEXT NOT NULL, idem TEXT NOT NULL, branch TEXT NOT NULL,
  revision INTEGER NOT NULL, cp_digest TEXT NOT NULL,
  principal TEXT NOT NULL, timestamp REAL NOT NULL,
  PRIMARY KEY(scope_id, seq)
);
CREATE TABLE IF NOT EXISTS dedup(
  scope_id TEXT NOT NULL, session TEXT NOT NULL, branch TEXT NOT NULL,
  idem TEXT NOT NULL, committed TEXT NOT NULL,
  created_at REAL NOT NULL, journal_seq INTEGER NOT NULL,
  revision INTEGER NOT NULL, branch_head TEXT NOT NULL,
  PRIMARY KEY(scope_id, session, branch, idem)
);
CREATE TABLE IF NOT EXISTS blobs(
  ref_id TEXT PRIMARY KEY, scope_id TEXT NOT NULL, tenant TEXT, branch TEXT NOT NULL,
  digest TEXT NOT NULL, size_bytes INTEGER NOT NULL, data BLOB NOT NULL,
  block_digests TEXT NOT NULL, policy TEXT NOT NULL,
  created_at REAL NOT NULL, grace_until REAL NOT NULL, expires_at REAL,
  source_key TEXT, tombstoned INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS blobs_scope ON blobs(scope_id);
CREATE TABLE IF NOT EXISTS source_keys(
  scope_id TEXT NOT NULL, source_key TEXT NOT NULL,
  digest TEXT NOT NULL, ref_id TEXT NOT NULL,
  PRIMARY KEY(scope_id, source_key)
);
-- Commit-reference back index keyed by commit identity (branch, revision),
-- not state_digest — memory.py `blob_backrefs`. Rows survive blob GC so a
-- restored blob (same deterministic ref_id) inherits retention protection.
CREATE TABLE IF NOT EXISTS commit_refs(
  scope_id TEXT NOT NULL, ref_id TEXT NOT NULL,
  branch TEXT NOT NULL, revision INTEGER NOT NULL,
  PRIMARY KEY(scope_id, ref_id, branch, revision)
);
CREATE INDEX IF NOT EXISTS commit_refs_ref ON commit_refs(ref_id);
CREATE TABLE IF NOT EXISTS snapshots(
  snapshot_id TEXT PRIMARY KEY, scope_id TEXT NOT NULL,
  tenant TEXT, branch TEXT NOT NULL, revision INTEGER NOT NULL,
  pinned_refs TEXT NOT NULL, closed INTEGER NOT NULL DEFAULT 0,
  opener TEXT
);
CREATE TABLE IF NOT EXISTS exports(
  export_id TEXT PRIMARY KEY, scope_id TEXT NOT NULL,
  tenant TEXT, branch TEXT NOT NULL, revision INTEGER NOT NULL,
  entries TEXT NOT NULL, pinned_refs TEXT NOT NULL,
  closed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS handle_counters(
  name TEXT PRIMARY KEY, value INTEGER NOT NULL
);
-- Scope tombstone epochs (memory.py `_ScopeState.dead_ref_epoch`/
-- `live_ref_epoch`): per (scope, ref) max-ordered epochs where dead wins
-- ties. Commit-carried markers land here inside the commit transaction,
-- so they are durable with the commit and replay-free on reopen.
CREATE TABLE IF NOT EXISTS ref_epochs(
  scope_id TEXT NOT NULL, ref_id TEXT NOT NULL,
  dead_epoch INTEGER, live_epoch INTEGER,
  PRIMARY KEY(scope_id, ref_id)
);
"#;

// Row mirrors keep every selected column even when a code path reads only
// some fields — the unused ones document the schema, not dead state.
#[allow(dead_code)]
#[derive(Clone)]
struct ScopeRow {
    scope_id: String,
    tenant: Option<String>,
    branch: String,
    policy: RetentionPolicy,
    journal_seq: i64,
    lease_holder: Option<String>,
    lease_epoch: Option<i64>,
    lease_expires: Option<f64>,
    lease_counter: i64,
}

#[allow(dead_code)]
#[derive(Clone)]
struct BlobRow {
    ref_id: String,
    scope_id: String,
    tenant: Option<String>,
    branch: String,
    digest: String,
    size_bytes: i64,
    data: Vec<u8>,
    block_digests: Vec<String>,
    policy: BlobPolicy,
    created_at: f64,
    grace_until: f64,
    expires_at: Option<f64>,
    source_key: Option<String>,
    tombstoned: bool,
}

#[allow(dead_code)]
#[derive(Clone)]
struct DedupRow {
    committed: String,
    created_at: f64,
    journal_seq: i64,
    revision: i64,
    fingerprint: Option<String>,
}

#[allow(dead_code)]
#[derive(Clone)]
struct CommitRow {
    commit_id: String,
    branch: String,
    revision: i64,
    parent_revision: Option<i64>,
    parent_digest: Option<String>,
    checkpoint: Checkpoint,
    referenced_blobs: Vec<String>,
    merged_branches: Vec<String>,
    fork_parent_branch: Option<String>,
    is_fork: bool,
    journal_seq: i64,
    timestamp: f64,
}

impl SqliteStore {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_with(path, default_clock(), 16 * 1024 * 1024, 8, 4)
    }

    pub fn open_with(
        path: &Path,
        clock: Clock,
        bytes_quota: i64,
        max_open_snapshots: i64,
        max_open_exports: i64,
    ) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Self::migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: path.to_string_lossy().to_string(),
            clock,
            bytes_quota,
            max_open_snapshots,
            max_open_exports,
            revoked: Mutex::new(BTreeSet::new()),
            min_auth_epoch: Mutex::new(BTreeMap::new()),
            fail_next_at: Mutex::new(None),
        })
    }

    /// In-memory store for tests/benchmarks that never touch disk.
    pub fn open_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Self::migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: ":memory:".into(),
            clock: default_clock(),
            bytes_quota: 16 * 1024 * 1024,
            max_open_snapshots: 8,
            max_open_exports: 4,
            revoked: Mutex::new(BTreeSet::new()),
            min_auth_epoch: Mutex::new(BTreeMap::new()),
            fail_next_at: Mutex::new(None),
        })
    }

    /// `restart` — close and reopen the same DB file (WAL recovery),
    /// carrying host-side state exactly like SimulatedDurableStore.restart.
    pub fn restart(&self) -> Result<SqliteStore, StoreError> {
        let conn = Connection::open(Path::new(&self.path))?;
        conn.execute_batch(SCHEMA)?;
        Self::migrate(&conn)?;
        Ok(SqliteStore {
            conn: Mutex::new(conn),
            path: self.path.clone(),
            clock: self.clock.clone(),
            bytes_quota: self.bytes_quota,
            max_open_snapshots: self.max_open_snapshots,
            max_open_exports: self.max_open_exports,
            revoked: Mutex::new(self.revoked.lock().unwrap().clone()),
            min_auth_epoch: Mutex::new(self.min_auth_epoch.lock().unwrap().clone()),
            fail_next_at: Mutex::new(None),
        })
    }

    /// Idempotent schema migrations for DBs written by older builds:
    /// `dedup.fingerprint` (idempotency request fingerprint) and the
    /// legacy `blob_refs(ref_id, state_digest)` back index, folded into
    /// `commit_refs` keyed by commit identity. The backfill reads each
    /// commit's own `referenced_blobs` — joining on `state_digest`
    /// multiplied rows whenever sessions shared a digest (e.g. genesis
    /// state) — and drops `blob_refs` so later opens skip it entirely.
    fn migrate(conn: &Connection) -> Result<(), StoreError> {
        let has_fingerprint = conn
            .prepare("PRAGMA table_info(dedup)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|n| n == "fingerprint");
        if !has_fingerprint {
            conn.execute("ALTER TABLE dedup ADD COLUMN fingerprint TEXT", [])?;
        }
        let has_legacy: bool = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type='table' AND name='blob_refs'",
            [],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if has_legacy {
            conn.execute_batch("BEGIN IMMEDIATE")?;
            let backfill = (|| -> Result<(), StoreError> {
                let mut stmt = conn
                    .prepare("SELECT scope_id, branch, revision, referenced_blobs FROM commits")?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?;
                let mut ins = conn.prepare(
                    "INSERT OR IGNORE INTO commit_refs(scope_id, ref_id, branch, revision)
                     VALUES(?1, ?2, ?3, ?4)",
                )?;
                for row in rows {
                    let (scope_id, branch, revision, blobs_json) = row?;
                    let blobs: Vec<String> = serde_json::from_str(&blobs_json)?;
                    for ref_id in blobs {
                        ins.execute(params![scope_id, ref_id, branch, revision])?;
                    }
                }
                conn.execute("DROP TABLE blob_refs", [])?;
                Ok(())
            })();
            match backfill {
                Ok(()) => conn.execute_batch("COMMIT")?,
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(e);
                }
            }
        }
        // `snapshots.opener` (the read-right close contract, Python #235):
        // NULL on pre-existing rows means "writer-only", matching the
        // Python store's legacy behaviour.
        let snap_cols: Vec<String> = conn
            .prepare("PRAGMA table_info(snapshots)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        if !snap_cols.iter().any(|n| n == "opener") {
            conn.execute("ALTER TABLE snapshots ADD COLUMN opener TEXT", [])?;
        }
        // The handle-id sequence is durable: one shared counter for
        // snapshot and export ids so a reopen can never re-issue an id a
        // previous process lifetime already used. Seeded ONCE from the
        // highest numeric suffix across both tables — scope ids may
        // contain colons, so the suffix is whatever follows the LAST
        // colon; afterwards the row exists and no scan ever runs again.
        let seeded: bool = conn.query_row(
            "SELECT COUNT(*) FROM handle_counters WHERE name='next'",
            [],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if !seeded {
            let mut max_seq: i64 = 0;
            let mut stmt = conn.prepare(
                "SELECT snapshot_id AS hid FROM snapshots
                 UNION ALL SELECT export_id AS hid FROM exports",
            )?;
            for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
                let id = row?;
                if let Some((_, suffix)) = id.rsplit_once(':') {
                    if let Ok(n) = suffix.parse::<i64>() {
                        max_seq = max_seq.max(n);
                    }
                }
            }
            conn.execute(
                "INSERT OR IGNORE INTO handle_counters(name, value)
                 VALUES('next', ?1)",
                params![max_seq],
            )?;
        }
        Ok(())
    }

    /// Atomic next handle sequence — one SQLite statement shared by
    /// snapshot and export ids; survives reopen because it lives in the
    /// database, not the process.
    fn next_handle_seq(conn: &Connection) -> Result<i64, StoreError> {
        let seq: i64 = conn.query_row(
            "INSERT INTO handle_counters(name, value) VALUES('next', 1)
             ON CONFLICT(name) DO UPDATE SET value = value + 1
             RETURNING value",
            [],
            |r| r.get(0),
        )?;
        Ok(seq)
    }

    // -------------------------------------------------------- test hooks

    pub fn revoke_principal(&self, principal: &str) {
        self.revoked.lock().unwrap().insert(principal.to_string());
    }

    pub fn revoke_epoch(&self, scope_id: &str, min_epoch: i64) {
        let mut m = self.min_auth_epoch.lock().unwrap();
        let e = m.entry(scope_id.to_string()).or_insert(0);
        *e = (*e).max(min_epoch);
    }

    pub fn inject_fault(&self, at: FailPoint) {
        *self.fail_next_at.lock().unwrap() = Some(at);
    }

    /// Test hook mirroring the vector runner's `corrupt_blob` op: flip the
    /// first stored payload byte directly (block digests stay intact, so
    /// the next read_range reports `corrupted_blob`).
    pub fn corrupt_blob_for_test(&self, ref_id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let data: Vec<u8> = conn.query_row(
            "SELECT data FROM blobs WHERE ref_id=?1",
            params![ref_id],
            |r| r.get(0),
        )?;
        if data.is_empty() {
            return Ok(());
        }
        let mut flipped = data.clone();
        flipped[0] ^= 0xFF;
        conn.execute(
            "UPDATE blobs SET data=?2 WHERE ref_id=?1",
            params![ref_id, flipped],
        )?;
        Ok(())
    }

    /// Take (and clear) the pending fault point.
    fn take_fault(&self) -> Option<FailPoint> {
        self.fail_next_at.lock().unwrap().take()
    }

    /// Peek without consuming — faults are kind-gated like the Python
    /// `_durable_write`: a `corrupt_blob` fault stays pending through
    /// journal/commit writes until a blob frame arrives.
    fn peek_fault(&self) -> Option<FailPoint> {
        *self.fail_next_at.lock().unwrap()
    }

    fn now(&self) -> f64 {
        (self.clock)()
    }

    // -------------------------------------------------------- scope I/O

    fn ensure_scope(conn: &Connection, key: &ScopeKey) -> Result<ScopeRow, StoreError> {
        let scope_id = key.scope_id();
        let existing = Self::scope_row(conn, &scope_id)?;
        if let Some(s) = existing {
            return Ok(s);
        }
        let p = RetentionPolicy::default();
        conn.execute(
            "INSERT INTO scopes(scope_id, tenant, branch, policy_ttl,
                                policy_dedup_s, policy_dedup_r, policy_grace,
                                policy_epoch)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                scope_id,
                key.tenant,
                key.branch,
                p.default_ttl_seconds,
                p.dedup_window_seconds,
                p.dedup_window_revisions,
                p.grace_window_seconds,
                p.policy_epoch
            ],
        )?;
        Ok(ScopeRow {
            scope_id,
            tenant: key.tenant.clone(),
            branch: key.branch.clone(),
            policy: RetentionPolicy::default(),
            journal_seq: 0,
            lease_holder: None,
            lease_epoch: None,
            lease_expires: None,
            lease_counter: 0,
        })
    }

    fn scope_row(conn: &Connection, scope_id: &str) -> Result<Option<ScopeRow>, StoreError> {
        let row = conn
            .query_row(
                "SELECT tenant, branch, policy_ttl, policy_dedup_s, policy_dedup_r,
                    policy_grace, policy_epoch, journal_seq,
                    lease_holder, lease_epoch, lease_expires, lease_counter
             FROM scopes WHERE scope_id=?1",
                params![scope_id],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<f64>>(2)?,
                        r.get::<_, f64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, f64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<i64>>(9)?,
                        r.get::<_, Option<f64>>(10)?,
                        r.get::<_, i64>(11)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.map(|t| ScopeRow {
            scope_id: scope_id.to_string(),
            tenant: t.0,
            branch: t.1,
            policy: RetentionPolicy {
                default_ttl_seconds: t.2,
                dedup_window_seconds: t.3,
                dedup_window_revisions: t.4,
                grace_window_seconds: t.5,
                policy_epoch: t.6,
            },
            journal_seq: t.7,
            lease_holder: t.8,
            lease_epoch: t.9,
            lease_expires: t.10,
            lease_counter: t.11,
        }))
    }

    // ----------------------------------------------------------- auth

    fn check_caller(&self, auth: &AuthContext) -> Result<(), Rejected> {
        if let Some(u) = auth.first_unknown_right() {
            return Err(Rejected::detail("malformed", format!("unknown_right:{u}")));
        }
        if auth.principal.is_empty() {
            return Err(Rejected::detail("malformed", "empty_principal"));
        }
        if self.revoked.lock().unwrap().contains(&auth.principal) {
            return Err(Rejected::new("unauthorised"));
        }
        Ok(())
    }

    fn check_auth(
        &self,
        auth: &AuthContext,
        scope: &ScopeRow,
        right: Option<&'static str>,
    ) -> Result<(), Rejected> {
        self.check_caller(auth)?;
        let min_epoch = self
            .min_auth_epoch
            .lock()
            .unwrap()
            .get(&scope.scope_id)
            .copied()
            .unwrap_or(0);
        if auth.epoch < min_epoch {
            return Err(Rejected::new("unauthorised"));
        }
        if auth.tenant != scope.tenant || auth.branch != scope.branch {
            return Err(Rejected::new("unauthorised"));
        }
        if let Some(r) = right {
            if !auth.permits(r) {
                return Err(Rejected::missing("unauthorised", r));
            }
        }
        Ok(())
    }

    /// Same gates as `check_auth` but keyed off the request's `ScopeKey`
    /// — runs BEFORE `ensure_scope` so an unauthorized caller can never
    /// allocate a `scopes` row. The post-`ensure_scope` `check_auth`
    /// still runs afterwards (defense in depth).
    fn check_auth_key(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        right: Option<&'static str>,
    ) -> Result<(), Rejected> {
        self.check_caller(auth)?;
        let min_epoch = self
            .min_auth_epoch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&scope_key.scope_id())
            .copied()
            .unwrap_or(0);
        if auth.epoch < min_epoch {
            return Err(Rejected::new("unauthorised"));
        }
        if auth.tenant != scope_key.tenant || auth.branch != scope_key.branch {
            return Err(Rejected::new("unauthorised"));
        }
        if let Some(r) = right {
            if !auth.permits(r) {
                return Err(Rejected::missing("unauthorised", r));
            }
        }
        Ok(())
    }

    // ----------------------------------------------------------- blobs

    fn blob_row(conn: &Connection, ref_id: &str) -> Result<Option<BlobRow>, StoreError> {
        let row = conn
            .query_row(
                "SELECT ref_id, scope_id, tenant, branch, digest, size_bytes, data,
                    block_digests, policy, created_at, grace_until, expires_at,
                    source_key, tombstoned
             FROM blobs WHERE ref_id=?1",
                params![ref_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, f64>(9)?,
                        r.get::<_, f64>(10)?,
                        r.get::<_, Option<f64>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, i64>(13)?,
                    ))
                },
            )
            .optional()?;
        let Some(t) = row else { return Ok(None) };
        let block_digests: Vec<String> = serde_json::from_str(&t.7)?;
        let policy_v: Value = serde_json::from_str(&t.8)?;
        Ok(Some(BlobRow {
            ref_id: t.0,
            scope_id: t.1,
            tenant: t.2,
            branch: t.3,
            digest: t.4,
            size_bytes: t.5,
            data: t.6,
            block_digests,
            policy: BlobPolicy::from_json(&policy_v),
            created_at: t.9,
            grace_until: t.10,
            expires_at: t.11,
            source_key: t.12,
            tombstoned: t.13 != 0,
        }))
    }

    fn scope_blobs(conn: &Connection, scope_id: &str) -> Result<Vec<BlobRow>, StoreError> {
        let mut stmt = conn.prepare("SELECT ref_id FROM blobs WHERE scope_id=?1")?;
        let ids: Vec<String> = stmt
            .query_map(params![scope_id], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(b) = Self::blob_row(conn, &id)? {
                out.push(b);
            }
        }
        Ok(out)
    }

    /// memory.py `_referenced_in_retention`: a live commit backref keyed by
    /// `(branch, revision)` retains the blob while `now - commit.timestamp`
    /// is within `default_ttl_seconds` (`None` = retained forever).
    fn referenced_in_retention(
        conn: &Connection,
        scope: &ScopeRow,
        rec: &BlobRow,
        now: f64,
    ) -> Result<bool, StoreError> {
        let ttl = scope.policy.default_ttl_seconds;
        let mut stmt = conn.prepare(
            "SELECT c.timestamp FROM commit_refs r
             JOIN commits c ON c.scope_id=r.scope_id AND c.branch=r.branch
                          AND c.revision=r.revision
             WHERE r.scope_id=?1 AND r.ref_id=?2",
        )?;
        let rows = stmt.query_map(params![scope.scope_id, rec.ref_id], |r| r.get::<_, f64>(0))?;
        for ts in rows {
            let ts = ts?;
            if ttl.is_none() || now - ts <= ttl.unwrap() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn handle_pinned(
        conn: &Connection,
        scope: &ScopeRow,
        ref_id: &str,
    ) -> Result<bool, StoreError> {
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM snapshots
             WHERE scope_id=?1 AND closed=0 AND pinned_refs LIKE ?2",
            params![scope.scope_id, format!("%\"{ref_id}\"%")],
            |r| r.get(0),
        )?;
        if n > 0 {
            return Ok(true);
        }
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM exports
             WHERE scope_id=?1 AND closed=0 AND pinned_refs LIKE ?2",
            params![scope.scope_id, format!("%\"{ref_id}\"%")],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    fn blob_collectable(
        &self,
        conn: &Connection,
        scope: &ScopeRow,
        rec: &BlobRow,
        now: f64,
        live_refs: &BTreeSet<String>,
    ) -> Result<bool, StoreError> {
        if rec.policy.legal_hold || rec.policy.pinned {
            return Ok(false);
        }
        if rec.policy.retention_pinned() {
            return Ok(false);
        }
        if live_refs.contains(&rec.ref_id) {
            return Ok(false);
        }
        if Self::handle_pinned(conn, scope, &rec.ref_id)? {
            return Ok(false);
        }
        if rec.tombstoned {
            return Ok(true);
        }
        if Self::referenced_in_retention(conn, scope, rec, now)? {
            if let Some(exp) = rec.expires_at {
                if now >= exp {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        if now < rec.grace_until {
            return Ok(false);
        }
        Ok(true)
    }

    // ---------------------------------------------------------- commit

    fn validate_commit(req: &StoreCommitRequest) -> Result<(), Rejected> {
        if req.commit_id.is_empty() || req.commit_id.len() > 128 {
            return Err(Rejected::detail("malformed", "bad_commit_id"));
        }
        if req.idempotency_key.is_empty() || req.idempotency_key.len() > 256 {
            return Err(Rejected::detail("malformed", "bad_idempotency_key"));
        }
        if req.branch.is_empty() || req.branch.len() > 128 {
            return Err(Rejected::detail("malformed", "bad_branch"));
        }
        if req.scope.branch.is_empty() || req.scope.session.is_empty() {
            return Err(Rejected::detail("malformed", "bad_scope"));
        }
        if let Some(p) = req.parent_revision {
            if p < 0 {
                return Err(Rejected::detail("malformed", "bad_parent_revision"));
            }
        }
        if let Some(d) = &req.parent_digest {
            if !is_hex64(d) {
                return Err(Rejected::detail("malformed", "bad_parent_digest"));
            }
        }
        if !is_hex64(&req.payload_digest) {
            return Err(Rejected::detail("malformed", "bad_payload_digest"));
        }
        if req.lease_epoch < 0 || req.policy_epoch < 0 {
            return Err(Rejected::detail("malformed", "bad_epoch"));
        }
        if req.is_fork {
            if req.fork_parent_branch.is_none() {
                return Err(Rejected::detail("malformed", "fork_parent_required"));
            }
            if !req.merged_branches.is_empty() {
                return Err(Rejected::detail("malformed", "fork_cannot_merge"));
            }
        } else if req.fork_parent_branch.is_some() {
            return Err(Rejected::detail("malformed", "fork_parent_without_fork"));
        }
        if req.dead_refs.iter().any(|r| r.is_empty()) || req.live_refs.iter().any(|r| r.is_empty())
        {
            return Err(Rejected::detail("malformed", "bad_tombstone_refs"));
        }
        // Checkpoint canonical round-trip + payload digest binding.
        let cp_dict = req.checkpoint.to_dict();
        if Checkpoint::from_dict(&cp_dict).is_err() {
            return Err(Rejected::detail("malformed", "bad_checkpoint:roundtrip"));
        }
        if req.checkpoint.payload_digest() != req.payload_digest {
            return Err(Rejected::detail("malformed", "payload_digest_mismatch"));
        }
        if req.checkpoint.branch != req.branch {
            return Err(Rejected::detail("malformed", "checkpoint_branch_mismatch"));
        }
        Ok(())
    }

    fn head_of(
        conn: &Connection,
        scope_id: &str,
        branch: &str,
    ) -> Result<Option<CommitRow>, StoreError> {
        let row = conn
            .query_row(
                "SELECT c.commit_id, c.branch, c.revision, c.parent_revision,
                    c.parent_digest, c.checkpoint, c.referenced_blobs,
                    c.merged_branches, c.fork_parent_branch, c.is_fork,
                    c.journal_seq, c.timestamp
             FROM branch_heads h JOIN commits c
               ON c.scope_id=h.scope_id AND c.branch=h.branch
              AND c.revision=h.revision
             WHERE h.scope_id=?1 AND h.branch=?2",
                params![scope_id, branch],
                Self::commit_row_from,
            )
            .optional()?;
        Ok(row)
    }

    fn check_parent(
        conn: &Connection,
        scope: &ScopeRow,
        req: &StoreCommitRequest,
    ) -> Result<(), Rejected> {
        if req.is_fork {
            let fork_parent = req.fork_parent_branch.as_deref().unwrap();
            let parent_head = Self::head_of(conn, &scope.scope_id, fork_parent)
                .map_err(|e| Rejected::detail("malformed", e.to_string()))?;
            let Some(ph) = parent_head else {
                return Err(Rejected::detail("stale_parent", "fork_parent_missing"));
            };
            if Self::head_of(conn, &scope.scope_id, &req.branch)
                .map_err(|e| Rejected::detail("malformed", e.to_string()))?
                .is_some()
            {
                return Err(Rejected::detail("stale_parent", "fork_target_exists"));
            }
            if req.parent_revision != Some(ph.revision)
                || req.parent_digest.as_deref() != Some(ph.checkpoint.state_digest.as_str())
            {
                return Err(Rejected::new("stale_parent"));
            }
            return Ok(());
        }
        let head = Self::head_of(conn, &scope.scope_id, &req.branch)
            .map_err(|e| Rejected::detail("malformed", e.to_string()))?;
        match head {
            None => {
                if req.branch != scope.branch {
                    return Err(Rejected::detail("stale_parent", "unknown_branch"));
                }
                if req.parent_revision.is_some() || req.parent_digest.is_some() {
                    return Err(Rejected::new("stale_parent"));
                }
                Ok(())
            }
            Some(h) => {
                if req.parent_revision != Some(h.revision)
                    || req.parent_digest.as_deref() != Some(h.checkpoint.state_digest.as_str())
                {
                    return Err(Rejected::new("stale_parent"));
                }
                Ok(())
            }
        }
    }

    fn commit_row_from(r: &rusqlite::Row) -> rusqlite::Result<CommitRow> {
        let cp_json: String = r.get(5)?;
        let cp_v: Value = serde_json::from_str(&cp_json).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
        })?;
        let checkpoint = Checkpoint::from_dict(&cp_v).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        })?;
        let refs: Vec<String> = serde_json::from_str(&r.get::<_, String>(6)?).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(e))
        })?;
        let merged: Vec<String> = serde_json::from_str(&r.get::<_, String>(7)?).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
        })?;
        Ok(CommitRow {
            commit_id: r.get(0)?,
            branch: r.get(1)?,
            revision: r.get(2)?,
            parent_revision: r.get(3)?,
            parent_digest: r.get(4)?,
            checkpoint,
            referenced_blobs: refs,
            merged_branches: merged,
            fork_parent_branch: r.get(8)?,
            is_fork: r.get::<_, i64>(9)? != 0,
            journal_seq: r.get(10)?,
            timestamp: r.get(11)?,
        })
    }

    fn commit_at(&self, auth: &AuthContext, req: &StoreCommitRequest) -> OpResult<Committed> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, &req.scope, Some("commit"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, &req.scope)?;
        self.check_auth(auth, &scope, Some("commit"))
            .map_err(StoreError::Rejected)?;
        Self::validate_commit(req).map_err(StoreError::Rejected)?;
        let now = self.now();
        // Idempotency request fingerprint (memory.py `commit`): binds the
        // key to the exact request shape — a replay with any different
        // field is `idempotency_conflict`, not a silent dedup hit.
        // `dead_refs`/`live_refs` are frozensets in Python: sorted+deduped.
        let mut dead_sorted = req.dead_refs.clone();
        dead_sorted.sort();
        dead_sorted.dedup();
        let mut live_sorted = req.live_refs.clone();
        live_sorted.sort();
        live_sorted.dedup();
        let mut fingerprint_payload = vec![
            Value::String(req.commit_id.clone()),
            req.parent_revision.map(Value::from).unwrap_or(Value::Null),
            req.parent_digest
                .as_ref()
                .map(|s| Value::String(s.clone()))
                .unwrap_or(Value::Null),
            Value::String(req.payload_digest.clone()),
            Value::Array(
                req.referenced_blobs
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
            Value::Bool(req.is_fork),
            req.fork_parent_branch
                .as_ref()
                .map(|s| Value::String(s.clone()))
                .unwrap_or(Value::Null),
            Value::Array(
                req.merged_branches
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        ];
        // Tombstone deltas join the fingerprint only when present: an
        // empty pair keeps the pre-tombstone payload byte-identical, so a
        // dedup row written before these fields existed still replays the
        // original commit after upgrade instead of conflicting
        // (memory.py `commit`). Keep the exact pre-tombstone projection too:
        // normal trusted ingests now always carry non-empty `live_refs`, so
        // matching an older eight-field row needs that explicit projection.
        let legacy_fingerprint = sha256_canonical(&Value::Array(fingerprint_payload.clone()));
        if !dead_sorted.is_empty() || !live_sorted.is_empty() {
            fingerprint_payload.push(Value::Array(
                dead_sorted
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ));
            fingerprint_payload.push(Value::Array(
                live_sorted
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ));
        }
        let fingerprint = sha256_canonical(&Value::Array(fingerprint_payload));
        // Idempotency BEFORE parent/lease/policy (memory.py order).
        if let Some(prior) = Self::dedup_lookup(&conn, &scope, req)? {
            let expired = self.dedup_expired(&scope, prior.created_at, prior.journal_seq, now);
            if !expired {
                let has_deltas = !dead_sorted.is_empty() || !live_sorted.is_empty();
                match prior.fingerprint.as_deref() {
                    Some(fp) if fp == fingerprint => {}
                    Some(fp) if fp == legacy_fingerprint => {
                        // Pre-tombstone row: its eight-field core request is
                        // verified, and any carried deltas are applied at the
                        // stored commit's revision inside one transaction so
                        // the replay cannot acknowledge tombstones it never
                        // recorded. Bind the row to the full tombstone-aware
                        // fingerprint in that same transaction so a later
                        // retry with different deltas conflicts like any
                        // tombstone-aware row.
                        if has_deltas {
                            let tx = conn.unchecked_transaction()?;
                            Self::apply_ref_epochs_tx(
                                &tx,
                                &scope.scope_id,
                                prior.revision,
                                &dead_sorted,
                                &live_sorted,
                            )?;
                            tx.execute(
                                "UPDATE dedup SET fingerprint=?1
                                 WHERE scope_id=?2 AND session=?3
                                   AND branch=?4 AND idem=?5",
                                params![
                                    fingerprint,
                                    scope.scope_id,
                                    req.scope.session,
                                    req.branch,
                                    req.idempotency_key
                                ],
                            )?;
                            tx.commit()?;
                        }
                    }
                    Some(_) => {
                        return rej(Rejected::detail("malformed", "idempotency_conflict"));
                    }
                    None => {
                        // NULL fingerprint = pre-migration row: cannot verify
                        // the request, so empty-delta replay stays available
                        // (fail-open on legacy data only) but tombstone deltas
                        // fail closed instead of being silently dropped.
                        if has_deltas {
                            return rej(Rejected::detail("malformed", "idempotency_conflict"));
                        }
                    }
                }
                let mut c: Committed = serde_json::from_str(&prior.committed)
                    .map_err(|e| StoreError::Io(e.to_string()))?;
                c.deduplicated = true;
                return Ok(c);
            }
        }
        // Lease fencing.
        let lease_ok = scope.lease_epoch.is_some()
            && scope.lease_expires.map(|e| e > now).unwrap_or(false)
            && scope.lease_epoch == Some(req.lease_epoch);
        if !lease_ok {
            return rej(Rejected::new("stale_lease_epoch"));
        }
        if req.policy_epoch != scope.policy.policy_epoch {
            return rej(Rejected::new("stale_policy"));
        }
        Self::check_parent(&conn, &scope, req).map_err(StoreError::Rejected)?;
        // referenced blobs must exist in-scope and not be tombstoned.
        for r in &req.referenced_blobs {
            match Self::blob_row(&conn, r)? {
                Some(b) if b.scope_id == scope.scope_id && !b.tombstoned => {}
                _ => return rej(Rejected::detail("malformed", "unknown_blob_ref")),
            }
        }
        // Crash faults are kind-gated exactly like SimulatedDurableStore's
        // `_durable_write`: journal-write faults fire at the journal frame,
        // commit-write faults at the commit frame, blob faults at blob
        // writes. Replay parity: a crash anywhere in the commit path leaves
        // no applied state, so rollback is observationally identical.
        if self.peek_fault() == Some(FailPoint::BeforeJournal) {
            self.take_fault();
            return Err(StoreError::Crash);
        }
        let head = Self::head_of(&conn, &scope.scope_id, &req.branch)?;
        let revision = head.as_ref().map(|h| h.revision + 1).unwrap_or(1);
        let seq = scope.journal_seq + 1;
        let checkpoint_json = canonical_bytes(&req.checkpoint.to_dict());
        let checkpoint_str = String::from_utf8(checkpoint_json.clone())
            .map_err(|e| StoreError::Io(e.to_string()))?;
        let state_digest = req.checkpoint.state_digest.clone();
        let committed = Committed {
            commit_id: req.commit_id.clone(),
            branch: req.branch.clone(),
            revision,
            checkpoint: req.checkpoint.clone(),
            journal_seq: seq,
            deduplicated: false,
        };
        let committed_json = serde_json::to_string(&committed_for_dedup(&committed))
            .map_err(|e| StoreError::Io(e.to_string()))?;

        // Durability order: journal frame durable before commit ack.
        let tx = conn.unchecked_transaction()?;
        // journal row first — torn_journal / after_journal_before_checkpoint
        // roll back here, discarding even the journal row (replay parity:
        // journal frames alone never restore state).
        tx.execute(
            "INSERT INTO journal(scope_id, seq, commit_id, idem, branch,
                                 revision, cp_digest, principal, timestamp)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                scope.scope_id,
                seq,
                req.commit_id,
                req.idempotency_key,
                req.branch,
                revision,
                state_digest,
                auth.principal,
                now
            ],
        )?;
        if self.peek_fault() == Some(FailPoint::TornJournal) {
            self.take_fault();
            drop(tx); // rollback — torn journal frame is never durable
            return Err(StoreError::Crash);
        }
        if matches!(
            self.peek_fault(),
            Some(FailPoint::AfterJournalBeforeCheckpoint)
                | Some(FailPoint::AfterVerifyBeforeCommit)
        ) {
            self.take_fault();
            drop(tx); // rollback — journal durable but commit frame lost
            return Err(StoreError::Crash);
        }
        tx.execute(
            "INSERT INTO commits(scope_id, branch, revision, commit_id,
                                 parent_revision, parent_digest, checkpoint,
                                 state_digest, referenced_blobs, merged_branches,
                                 fork_parent_branch, is_fork, journal_seq,
                                 timestamp)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                scope.scope_id,
                req.branch,
                revision,
                req.commit_id,
                req.parent_revision,
                req.parent_digest,
                checkpoint_str,
                state_digest,
                serde_json::to_string(&req.referenced_blobs)?,
                serde_json::to_string(&req.merged_branches)?,
                req.fork_parent_branch,
                req.is_fork as i64,
                seq,
                now,
            ],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO branch_heads(scope_id, branch, revision)
             VALUES(?1,?2,?3)",
            params![scope.scope_id, req.branch, revision],
        )?;
        tx.execute(
            "UPDATE scopes SET journal_seq=?2 WHERE scope_id=?1",
            params![scope.scope_id, seq],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO dedup(scope_id, session, branch, idem,
                                          committed, created_at,
                                          journal_seq, revision, branch_head,
                                          fingerprint)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                scope.scope_id,
                req.scope.session,
                req.branch,
                req.idempotency_key,
                committed_json,
                now,
                seq,
                revision,
                req.branch,
                fingerprint
            ],
        )?;
        for r in &req.referenced_blobs {
            tx.execute(
                "INSERT OR IGNORE INTO commit_refs(scope_id, ref_id, branch, revision)
                 VALUES(?1,?2,?3,?4)",
                params![scope.scope_id, r, req.branch, revision],
            )?;
        }
        // Commit-carried tombstone epochs land in the same mutation
        // block as the commit they belong to, tagged at this commit's
        // revision — a failed commit leaves no partial publication
        // (memory.py `_apply_ref_epochs(scope, revision, ...)`).
        Self::apply_ref_epochs_tx(
            &tx,
            &scope.scope_id,
            revision,
            &req.dead_refs,
            &req.live_refs,
        )?;
        tx.commit()?;
        Ok(committed)
    }

    fn dedup_lookup(
        conn: &Connection,
        scope: &ScopeRow,
        req: &StoreCommitRequest,
    ) -> Result<Option<DedupRow>, StoreError> {
        let row = conn
            .query_row(
                "SELECT committed, created_at, journal_seq, fingerprint, revision FROM dedup
             WHERE scope_id=?1 AND session=?2 AND branch=?3 AND idem=?4",
                params![
                    scope.scope_id,
                    req.scope.session,
                    req.branch,
                    req.idempotency_key
                ],
                |r| {
                    Ok(DedupRow {
                        committed: r.get(0)?,
                        created_at: r.get(1)?,
                        journal_seq: r.get(2)?,
                        fingerprint: r.get(3)?,
                        revision: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    fn dedup_expired(&self, scope: &ScopeRow, created_at: f64, prior_jseq: i64, now: f64) -> bool {
        // Both windows must have passed (memory.py `_dedup_expired`).
        if now - created_at <= scope.policy.dedup_window_seconds {
            return false;
        }
        scope.journal_seq - prior_jseq > scope.policy.dedup_window_revisions
    }

    // ---------------------------------------------------------- public API

    pub fn get_checkpoint(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        rev: Option<i64>,
        pin_parent_digest: Option<&str>,
    ) -> OpResult<Checkpoint> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("read"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("read"))
            .map_err(StoreError::Rejected)?;
        let head = Self::head_of(&conn, &scope.scope_id, &scope.branch)?;
        let checkpoint = match rev {
            None => {
                let Some(h) = &head else {
                    return rej(Rejected::detail("malformed", "unknown_branch"));
                };
                h.checkpoint.clone()
            }
            Some(r) => {
                if r < 1 {
                    return rej(Rejected::detail("malformed", "bad_revision"));
                }
                let row = conn
                    .query_row(
                        "SELECT checkpoint FROM commits
                     WHERE scope_id=?1 AND branch=?2 AND revision=?3",
                        params![scope.scope_id, scope.branch, r],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?;
                let Some(js) = row else {
                    return rej(Rejected::detail("malformed", "unknown_revision"));
                };
                let v: Value =
                    serde_json::from_str(&js).map_err(|e| StoreError::Io(e.to_string()))?;
                Checkpoint::from_dict(&v).map_err(StoreError::Io)?
            }
        };
        if let Some(pin) = pin_parent_digest {
            let head_digest = head.as_ref().map(|h| h.checkpoint.state_digest.as_str());
            if head_digest != Some(pin) {
                return rej(Rejected::new("stale_parent"));
            }
        }
        Ok(checkpoint)
    }

    pub fn commit(&self, auth: &AuthContext, req: &StoreCommitRequest) -> OpResult<Committed> {
        self.commit_at(auth, req)
    }

    pub fn put_blob(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        data: &[u8],
        policy: Option<&BlobPolicy>,
    ) -> OpResult<BlobRef> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("blob_write"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("blob_write"))
            .map_err(StoreError::Rejected)?;
        let pol = policy.cloned().unwrap_or_default().effective();
        if let Some(t) = pol.ttl_seconds {
            if t < 0.0 || !t.is_finite() {
                return rej(Rejected::detail("malformed", "bad_ttl"));
            }
        }
        if pol.retention_class.is_empty() {
            return rej(Rejected::detail("malformed", "bad_retention_class"));
        }
        if pol.source_key.as_deref() == Some("") {
            return rej(Rejected::detail("malformed", "bad_source_key"));
        }
        let now = self.now();
        let digest = sha256_bytes(data);
        let scope_id_json = Value::Array(vec![
            Value::String(scope.scope_id.clone()),
            Value::String(digest.clone()),
        ]);
        let ref_id = sha256_bytes(
            &b"tameru-blob-v1:"[..]
                .iter()
                .chain(canonical_bytes(&scope_id_json).iter())
                .copied()
                .collect::<Vec<u8>>(),
        );
        let existing = Self::blob_row(&conn, &ref_id)?;
        // memory.py put_blob: source-key binding runs against the
        // content-derived ref BEFORE any tombstone/dedup decision.
        if let Some(sk) = &pol.source_key {
            let seen: Option<(String, String)> = conn
                .query_row(
                    "SELECT digest, ref_id FROM source_keys
                 WHERE scope_id=?1 AND source_key=?2",
                    params![scope.scope_id, sk],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((seen_digest, _seen_ref)) = seen {
                if seen_digest != digest {
                    return rej(Rejected::detail("malformed", "source_key_conflict"));
                }
                if let Some(e) = &existing {
                    // A deletion tombstone is not upgraded away: retries
                    // against deleted content refuse until GC collects it.
                    if e.tombstoned {
                        return rej(Rejected::detail("malformed", "tombstoned"));
                    }
                    return Self::reuse_dedup_hit(&conn, &scope, e, &pol);
                }
                // The index entry outlived its blob (GC) — fall through
                // and let the fresh write below re-bind the source key.
            }
        }
        if let Some(e) = &existing {
            if e.tombstoned {
                return rej(Rejected::detail("malformed", "tombstoned"));
            }
            return Self::reuse_dedup_hit(&conn, &scope, e, &pol);
        }
        // Quota: candidates are SIMULATED first and deleted only once the
        // incoming write is known to fit — a rejected write changes
        // nothing (no phantom eviction). commit_refs/source_keys rows
        // intentionally survive blob deletion (memory.py keeps the scope
        // backrefs and source-key index for restored content).
        let mut projected = Self::scope_bytes(&conn, &scope.scope_id)? + data.len() as i64
            - existing.as_ref().map(|e| e.size_bytes).unwrap_or(0);
        let mut evicted: Vec<String> = Vec::new();
        while projected > self.bytes_quota {
            let candidate = {
                let blobs = Self::scope_blobs(&conn, &scope.scope_id)?;
                let excl: BTreeSet<String> = evicted.iter().cloned().collect();
                let mut best: Option<BlobRow> = None;
                for b in blobs {
                    if excl.contains(&b.ref_id) {
                        continue;
                    }
                    if self.blob_collectable(&conn, &scope, &b, now, &BTreeSet::new())? {
                        let better = match &best {
                            None => true,
                            Some(c) => {
                                (b.grace_until, b.created_at) < (c.grace_until, c.created_at)
                            }
                        };
                        if better {
                            best = Some(b);
                        }
                    }
                }
                best
            };
            let Some(c) = candidate else { break };
            evicted.push(c.ref_id.clone());
            projected -= c.size_bytes;
        }
        if projected > self.bytes_quota {
            return rej(Rejected::new("quota_exceeded"));
        }
        if !evicted.is_empty() {
            for r in &evicted {
                conn.execute("DELETE FROM blobs WHERE ref_id=?1", params![r])?;
            }
        }
        let expires_at = pol.ttl_seconds.map(|t| now + t);
        let block_digests: Vec<String> = if data.is_empty() {
            vec![sha256_bytes(b"")]
        } else {
            data.chunks(BLOCK).map(sha256_bytes).collect()
        };
        let grace_until = now + scope.policy.grace_window_seconds;
        let policy_json = serde_json::to_string(&pol.to_json())?;
        let bd_json = serde_json::to_string(&block_digests)?;
        // Fault: corrupt_blob flips the stored payload silently.
        let mut stored = data.to_vec();
        if self.take_fault() == Some(FailPoint::CorruptBlob) && !stored.is_empty() {
            stored[0] ^= 0xFF;
        }
        conn.execute(
            "INSERT OR REPLACE INTO blobs(ref_id, scope_id, tenant, branch,
                digest, size_bytes, data, block_digests, policy, created_at,
                grace_until, expires_at, source_key, tombstoned)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,0)",
            params![
                ref_id,
                scope.scope_id,
                scope.tenant,
                scope.branch,
                digest,
                data.len() as i64,
                stored,
                bd_json,
                policy_json,
                now,
                grace_until,
                expires_at,
                pol.source_key
            ],
        )?;
        if let Some(sk) = &pol.source_key {
            conn.execute(
                "INSERT OR REPLACE INTO source_keys(scope_id, source_key,
                                                   digest, ref_id)
                 VALUES(?1,?2,?3,?4)",
                params![scope.scope_id, sk, digest, ref_id],
            )?;
        }
        Ok(BlobRef {
            ref_id,
            scope_id: scope.scope_id.clone(),
            digest,
            size_bytes: data.len() as i64,
        })
    }

    fn scope_bytes(conn: &Connection, scope_id: &str) -> Result<i64, StoreError> {
        let n: i64 = conn.query_row(
            "SELECT COALESCE(SUM(size_bytes),0) FROM blobs WHERE scope_id=?1",
            params![scope_id],
            |r| r.get(0),
        )?;
        Ok(n)
    }

    /// memory.py `_merge_dedup_policy`: strongest-wins reconciliation on
    /// dedup reuse — `pinned`/`legal_hold` OR together, a non-default
    /// `retention_class` upgrades `default`, `ttl_seconds` keeps the
    /// longer retention (`None` beats any finite value). Two different
    /// non-default classes cannot be ordered → `None` (reject).
    fn merge_dedup_policy(stored: &BlobPolicy, requested: &BlobPolicy) -> Option<BlobPolicy> {
        let stored_class = stored.retention_pinned();
        let requested_class = requested.retention_pinned();
        if stored_class && requested_class && stored.retention_class != requested.retention_class {
            return None;
        }
        let ttl = match (stored.ttl_seconds, requested.ttl_seconds) {
            (None, _) | (_, None) => None,
            (Some(a), Some(b)) => Some(a.max(b)),
        };
        Some(BlobPolicy {
            ttl_seconds: ttl,
            pinned: stored.pinned || requested.pinned,
            legal_hold: stored.legal_hold || requested.legal_hold,
            retention_class: if stored_class {
                stored.retention_class.clone()
            } else {
                requested.retention_class.clone()
            },
            // dataclasses.replace keeps the stored source_key.
            source_key: stored.source_key.clone(),
        })
    }

    /// memory.py `_reuse_dedup_hit`: dedup hit on live content — merge
    /// protection strongest-wins, bind any newly accepted source key, and
    /// re-derive `expires_at` from creation so a longer/absent TTL
    /// extends protection and a weaker request never shortens it.
    fn reuse_dedup_hit(
        conn: &Connection,
        scope: &ScopeRow,
        rec: &BlobRow,
        pol: &BlobPolicy,
    ) -> Result<BlobRef, StoreError> {
        let Some(merged) = Self::merge_dedup_policy(&rec.policy, pol) else {
            return rej(Rejected::detail("malformed", "retention_class_conflict"));
        };
        let mut changed = merged != rec.policy;
        if let Some(sk) = &pol.source_key {
            let bound: bool = conn.query_row(
                "SELECT COUNT(*) FROM source_keys
                 WHERE scope_id=?1 AND source_key=?2 AND ref_id=?3",
                params![scope.scope_id, sk, rec.ref_id],
                |r| r.get::<_, i64>(0),
            )? > 0;
            if !bound {
                conn.execute(
                    "INSERT OR REPLACE INTO source_keys(scope_id, source_key,
                                                       digest, ref_id)
                     VALUES(?1,?2,?3,?4)",
                    params![scope.scope_id, sk, rec.digest, rec.ref_id],
                )?;
                changed = true;
            }
        }
        let new_expiry = merged.ttl_seconds.map(|t| rec.created_at + t);
        if new_expiry != rec.expires_at {
            changed = true;
        }
        if changed {
            conn.execute(
                "UPDATE blobs SET policy=?2, expires_at=?3 WHERE ref_id=?1",
                params![
                    rec.ref_id,
                    serde_json::to_string(&merged.to_json())?,
                    new_expiry
                ],
            )?;
        }
        Ok(BlobRef {
            ref_id: rec.ref_id.clone(),
            scope_id: rec.scope_id.clone(),
            digest: rec.digest.clone(),
            size_bytes: rec.size_bytes,
        })
    }

    pub fn read_range(
        &self,
        auth: &AuthContext,
        ref_id: &str,
        start: i64,
        end: Option<i64>,
        pin_parent_digest: Option<&str>,
    ) -> OpResult<Vec<u8>> {
        let conn = self.conn.lock().unwrap();
        self.check_caller(auth).map_err(StoreError::Rejected)?;
        let Some(rec) = Self::blob_row(&conn, ref_id)? else {
            return rej(Rejected::detail("malformed", "unknown_ref"));
        };
        let real_scope = Self::scope_row(&conn, &rec.scope_id)?
            .ok_or_else(|| StoreError::Io("scope vanished".into()))?;
        self.check_auth(auth, &real_scope, Some("read"))
            .map_err(StoreError::Rejected)?;
        if rec.tombstoned {
            return rej(Rejected::detail("malformed", "tombstoned"));
        }
        // Corruption guard: the stored bytes must match the recorded
        // size before any range math or slicing — a tampered row
        // reports corrupted_blob, never panics.
        if rec.data.len() != rec.size_bytes as usize {
            return rej(Rejected::detail("malformed", "corrupted_blob"));
        }
        if start < 0 || start > rec.size_bytes {
            return rej(Rejected::detail("malformed", "bad_range"));
        }
        if let Some(e) = end {
            if e <= start || e > rec.size_bytes {
                return rej(Rejected::detail("malformed", "bad_range"));
            }
        }
        if let Some(pin) = pin_parent_digest {
            let head = Self::head_of(&conn, &rec.scope_id, &rec.branch)?;
            match head {
                Some(h) if h.checkpoint.state_digest == pin => {}
                _ => return rej(Rejected::new("stale_parent")),
            }
        }
        let stop = end.unwrap_or(rec.size_bytes);
        if stop > start {
            let first = (start as usize) / BLOCK;
            let last = ((stop - 1) as usize) / BLOCK;
            if last >= rec.block_digests.len() {
                return rej(Rejected::detail("malformed", "corrupted_blob"));
            }
            for i in first..=last {
                let lo = i * BLOCK;
                let hi = (lo + BLOCK).min(rec.data.len());
                if sha256_bytes(&rec.data[lo..hi]) != rec.block_digests[i] {
                    return rej(Rejected::detail("malformed", "corrupted_blob"));
                }
            }
        }
        Ok(rec.data[start as usize..stop as usize].to_vec())
    }

    pub fn delete(&self, auth: &AuthContext, ref_id: &str) -> OpResult<bool> {
        let conn = self.conn.lock().unwrap();
        self.check_caller(auth).map_err(StoreError::Rejected)?;
        let Some(rec) = Self::blob_row(&conn, ref_id)? else {
            return rej(Rejected::detail("malformed", "unknown_ref"));
        };
        let scope = Self::scope_row(&conn, &rec.scope_id)?
            .ok_or_else(|| StoreError::Io("scope vanished".into()))?;
        self.check_auth(auth, &scope, Some("delete"))
            .map_err(StoreError::Rejected)?;
        if rec.tombstoned {
            return Ok(true);
        }
        let now = self.now();
        let pinned = rec.policy.pinned
            || rec.policy.legal_hold
            || rec.policy.retention_pinned()
            || Self::referenced_in_retention(&conn, &scope, &rec, now)?
            || Self::handle_pinned(&conn, &scope, ref_id)?;
        if pinned {
            return rej(Rejected::new("pinned"));
        }
        conn.execute(
            "UPDATE blobs SET tombstoned=1 WHERE ref_id=?1",
            params![ref_id],
        )?;
        Ok(true)
    }

    // ------------------------------------------------- tombstone epochs

    /// Highest epoch any ref marker currently holds for the scope —
    /// memory.py's `tombstone_epoch` counter is exactly this maximum
    /// (every applied epoch that advances it is written to at least one
    /// ref), floored at 0 for the pre-marker empty case.
    fn max_ref_epoch(conn: &Connection, scope_id: &str) -> Result<i64, StoreError> {
        let v: Option<i64> = conn.query_row(
            "SELECT MAX(epoch) FROM (
               SELECT dead_epoch AS epoch FROM ref_epochs
                WHERE scope_id=?1 AND dead_epoch IS NOT NULL
               UNION ALL
               SELECT live_epoch FROM ref_epochs
                WHERE scope_id=?1 AND live_epoch IS NOT NULL
             )",
            params![scope_id],
            |r| r.get(0),
        )?;
        Ok(v.unwrap_or(0).max(0))
    }

    /// Max-ordered scope tombstone epochs shared by `record_dead_refs`,
    /// commit-carried tombstones (memory.py `_apply_ref_epochs`): dead
    /// wins ties and any ref present in both sets; each side only moves
    /// forward, so a stale retry can never overwrite a newer withdrawal
    /// or reauthorization.
    fn apply_ref_epochs_tx(
        tx: &rusqlite::Transaction<'_>,
        scope_id: &str,
        epoch: i64,
        dead_refs: &[String],
        live_refs: &[String],
    ) -> Result<(), StoreError> {
        if dead_refs.is_empty() && live_refs.is_empty() {
            return Ok(());
        }
        let dead_set: BTreeSet<&str> = dead_refs.iter().map(String::as_str).collect();
        for r in dead_refs {
            tx.execute(
                "INSERT INTO ref_epochs(scope_id, ref_id, dead_epoch, live_epoch)
                 VALUES(?1,?2,?3,NULL)
                 ON CONFLICT(scope_id, ref_id) DO UPDATE SET dead_epoch=?3
                 WHERE ?3 >= COALESCE(ref_epochs.dead_epoch, -1)",
                params![scope_id, r, epoch],
            )?;
        }
        for r in live_refs {
            if dead_set.contains(r.as_str()) {
                continue;
            }
            tx.execute(
                "INSERT INTO ref_epochs(scope_id, ref_id, dead_epoch, live_epoch)
                 VALUES(?1,?2,NULL,?3)
                 ON CONFLICT(scope_id, ref_id) DO UPDATE SET live_epoch=?3
                 WHERE ?3 >= COALESCE(ref_epochs.live_epoch, -1)",
                params![scope_id, r, epoch],
            )?;
        }
        Ok(())
    }

    /// Record newly dead or explicitly reauthorized payload refs in scope
    /// (memory.py `record_dead_refs`): `revision` updates use
    /// `max(existing, revision)` ordering; `None` takes the next scope
    /// epoch. Ties stay blocked (fail closed).
    pub fn record_dead_refs(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        dead_refs: &[String],
        live_refs: &[String],
        revision: Option<i64>,
    ) -> OpResult<bool> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("commit"))
            .map_err(StoreError::Rejected)?;
        if dead_refs.is_empty() && live_refs.is_empty() {
            return Ok(true);
        }
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("commit"))
            .map_err(StoreError::Rejected)?;
        let epoch = match revision {
            Some(r) => r,
            None => Self::max_ref_epoch(&conn, &scope.scope_id)? + 1,
        };
        let tx = conn.unchecked_transaction()?;
        Self::apply_ref_epochs_tx(&tx, &scope.scope_id, epoch, dead_refs, live_refs)?;
        tx.commit()?;
        Ok(true)
    }

    /// Payload refs whose latest scope tombstone is not superseded by a
    /// later trusted reauthorization (memory.py `scope_dead_refs`).
    pub fn scope_dead_refs(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
    ) -> OpResult<BTreeSet<String>> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("restore"))
            .map_err(StoreError::Rejected)?;
        // Read-only probe like `scope_exists`: never allocates a scopes
        // row for a scope that has no markers (memory.py `_scopes.get`).
        let scope_id = scope_key.scope_id();
        let mut stmt = conn.prepare(
            "SELECT ref_id FROM ref_epochs
             WHERE scope_id=?1 AND dead_epoch IS NOT NULL
               AND dead_epoch >= COALESCE(live_epoch, 0)",
        )?;
        let rows = stmt
            .query_map(params![scope_id], |r| r.get::<_, String>(0))?
            .collect::<Result<BTreeSet<_>, _>>()?;
        Ok(rows)
    }

    // ---------------------------------------------------------- journal

    pub fn journal(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        since: i64,
        page_limit: i64,
    ) -> OpResult<JournalPage> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("journal"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("journal"))
            .map_err(StoreError::Rejected)?;
        if since < 0 || page_limit <= 0 {
            return rej(Rejected::detail("malformed", "bad_page"));
        }
        let limit = page_limit.min(PAGE_CAP);
        let mut stmt = conn.prepare(
            "SELECT seq, commit_id, idem, branch, revision, cp_digest,
                    principal, timestamp
             FROM journal WHERE scope_id=?1 AND seq>?2 ORDER BY seq",
        )?;
        let rows: Vec<JournalEntry> = stmt
            .query_map(params![scope.scope_id, since], |r| {
                Ok(JournalEntry {
                    seq: r.get(0)?,
                    commit_id: r.get(1)?,
                    idempotency_key: r.get(2)?,
                    branch: r.get(3)?,
                    revision: r.get(4)?,
                    checkpoint_digest: r.get(5)?,
                    principal: r.get(6)?,
                    timestamp: r.get(7)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        let has_more = rows.len() as i64 > limit;
        let page: Vec<JournalEntry> = rows.into_iter().take(limit as usize).collect();
        let next_since = if has_more {
            page.last().map(|e| e.seq)
        } else {
            None
        };
        Ok(JournalPage {
            entries: page,
            next_since,
        })
    }

    pub fn journal_compact(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        through_revision: i64,
    ) -> OpResult<i64> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("journal_compact"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("journal_compact"))
            .map_err(StoreError::Rejected)?;
        if through_revision < 0 {
            return rej(Rejected::detail("malformed", "bad_revision"));
        }
        let before: i64 = conn.query_row(
            "SELECT COUNT(*) FROM journal WHERE scope_id=?1",
            params![scope.scope_id],
            |r| r.get(0),
        )?;
        conn.execute(
            "DELETE FROM journal WHERE scope_id=?1 AND branch=?2
             AND revision<=?3",
            params![scope.scope_id, scope.branch, through_revision],
        )?;
        let after: i64 = conn.query_row(
            "SELECT COUNT(*) FROM journal WHERE scope_id=?1",
            params![scope.scope_id],
            |r| r.get(0),
        )?;
        let removed = before - after;
        self.purge_expired_dedup(&conn, &scope)?;
        Ok(removed)
    }

    fn purge_expired_dedup(&self, conn: &Connection, scope: &ScopeRow) -> Result<(), StoreError> {
        let now = self.now();
        let rows: Vec<(String, String, String, String, f64, i64)> = {
            let mut stmt = conn.prepare(
                "SELECT session, branch, idem, committed, created_at,
                        journal_seq FROM dedup WHERE scope_id=?1",
            )?;
            let collected = stmt
                .query_map(params![scope.scope_id], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        };
        for (session, branch, idem, _committed, created_at, jseq) in rows {
            if now - created_at > scope.policy.dedup_window_seconds
                && scope.journal_seq - jseq > scope.policy.dedup_window_revisions
            {
                conn.execute(
                    "DELETE FROM dedup WHERE scope_id=?1 AND session=?2
                     AND branch=?3 AND idem=?4",
                    params![scope.scope_id, session, branch, idem],
                )?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------ coordination

    pub fn acquire_lease(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        ttl_seconds: f64,
    ) -> OpResult<Lease> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("lease"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("lease"))
            .map_err(StoreError::Rejected)?;
        if ttl_seconds <= 0.0 || !ttl_seconds.is_finite() {
            return rej(Rejected::detail("malformed", "bad_ttl"));
        }
        let now = self.now();
        let epoch = scope.lease_counter + 1;
        let expires = now + ttl_seconds;
        conn.execute(
            "UPDATE scopes SET lease_holder=?2, lease_epoch=?3,
                    lease_expires=?4, lease_counter=?5
             WHERE scope_id=?1",
            params![scope.scope_id, auth.principal, epoch, expires, epoch],
        )?;
        Ok(Lease {
            scope_id: scope.scope_id,
            holder: auth.principal.clone(),
            epoch,
            expires_at: expires,
        })
    }

    pub fn renew_lease(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        epoch: i64,
        ttl_seconds: f64,
    ) -> OpResult<Lease> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("lease"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("lease"))
            .map_err(StoreError::Rejected)?;
        if ttl_seconds <= 0.0 || !ttl_seconds.is_finite() {
            return rej(Rejected::detail("malformed", "bad_ttl"));
        }
        let now = self.now();
        if scope.lease_epoch != Some(epoch) {
            return rej(Rejected::new("stale_lease_epoch"));
        }
        if now >= scope.lease_expires.unwrap_or(f64::NEG_INFINITY) {
            // Renewal after expiry issues a NEW monotonic epoch.
            let new_epoch = scope.lease_counter + 1;
            let expires = now + ttl_seconds;
            conn.execute(
                "UPDATE scopes SET lease_holder=?2, lease_epoch=?3,
                        lease_expires=?4, lease_counter=?5
                 WHERE scope_id=?1",
                params![
                    scope.scope_id,
                    auth.principal,
                    new_epoch,
                    expires,
                    new_epoch
                ],
            )?;
            return Ok(Lease {
                scope_id: scope.scope_id,
                holder: auth.principal.clone(),
                epoch: new_epoch,
                expires_at: expires,
            });
        }
        let expires = now + ttl_seconds;
        conn.execute(
            "UPDATE scopes SET lease_holder=?2, lease_expires=?3
             WHERE scope_id=?1",
            params![scope.scope_id, auth.principal, expires],
        )?;
        Ok(Lease {
            scope_id: scope.scope_id,
            holder: auth.principal.clone(),
            epoch,
            expires_at: expires,
        })
    }

    pub fn release_lease(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        epoch: i64,
    ) -> OpResult<bool> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("lease"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("lease"))
            .map_err(StoreError::Rejected)?;
        if scope.lease_epoch != Some(epoch) {
            return rej(Rejected::new("stale_lease_epoch"));
        }
        conn.execute(
            "UPDATE scopes SET lease_holder=NULL, lease_epoch=NULL,
                    lease_expires=NULL WHERE scope_id=?1",
            params![scope.scope_id],
        )?;
        Ok(true)
    }

    // -------------------------------------------------------- snapshots

    fn open_count(conn: &Connection, kind: &str, scope_id: &str) -> Result<i64, StoreError> {
        let table = if kind == "snapshot" {
            "snapshots"
        } else {
            "exports"
        };
        let n: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM {table}
                      WHERE scope_id=?1 AND closed=0"
            ),
            params![scope_id],
            |r| r.get(0),
        )?;
        Ok(n)
    }

    fn live_blob_refs(
        &self,
        conn: &Connection,
        scope: &ScopeRow,
        now: f64,
    ) -> Result<BTreeSet<String>, StoreError> {
        let blobs = Self::scope_blobs(conn, &scope.scope_id)?;
        let mut out = BTreeSet::new();
        for b in blobs {
            if !b.tombstoned && Self::referenced_in_retention(conn, scope, &b, now)? {
                out.insert(b.ref_id);
            }
        }
        Ok(out)
    }

    pub fn snapshot(&self, auth: &AuthContext, scope_key: &ScopeKey) -> OpResult<SnapshotHandle> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("read"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("read"))
            .map_err(StoreError::Rejected)?;
        if Self::open_count(&conn, "snapshot", &scope.scope_id)? >= self.max_open_snapshots {
            return rej(Rejected::new("quota_exceeded"));
        }
        let now = self.now();
        let pinned = self.live_blob_refs(&conn, &scope, now)?;
        let seq = Self::next_handle_seq(&conn)?;
        let snap_id = format!("snap:{}:{}", scope.scope_id, seq);
        conn.execute(
            "INSERT INTO snapshots(snapshot_id, scope_id, tenant, branch,
                                   revision, pinned_refs, closed, opener)
             VALUES(?1,?2,?3,?4,?5,?6,0,?7)",
            params![
                snap_id,
                scope.scope_id,
                scope.tenant,
                scope.branch,
                scope.journal_seq,
                serde_json::to_string(&pinned.iter().collect::<Vec<_>>())?,
                auth.principal
            ],
        )?;
        Ok(SnapshotHandle {
            snapshot_id: snap_id,
            scope_id: scope.scope_id,
            revision: scope.journal_seq,
            pinned_refs: pinned.into_iter().collect(),
            closed: false,
        })
    }

    pub fn close_snapshot(&self, auth: &AuthContext, snapshot_id: &str) -> OpResult<bool> {
        let conn = self.conn.lock().unwrap();
        self.check_caller(auth).map_err(StoreError::Rejected)?;
        let row = conn
            .query_row(
                "SELECT scope_id, tenant, branch, closed, opener
                 FROM snapshots WHERE snapshot_id=?1",
                params![snapshot_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, Option<String>>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((sid, tenant, branch, closed, opener)) = row else {
            return rej(Rejected::detail("malformed", "unknown_snapshot"));
        };
        let scope = ScopeRow {
            scope_id: sid,
            tenant,
            branch,
            policy: RetentionPolicy::default(),
            journal_seq: 0,
            lease_holder: None,
            lease_epoch: None,
            lease_expires: None,
            lease_counter: 0,
        };
        // Closing unpins evidence — a mutation. ``write`` closes any
        // handle; the opener's own ``read`` right closes only the
        // snapshot it opened (NULL opener = pre-#235 row = writer only),
        // so an abandoned read snapshot cannot pin quota forever.
        // check_auth keeps the revocation/epoch/scope fences either way.
        let right = if !auth.permits("write")
            && opener.as_deref() == Some(auth.principal.as_str())
            && auth.permits("read")
        {
            "read"
        } else {
            "write"
        };
        self.check_auth(auth, &scope, Some(right))
            .map_err(StoreError::Rejected)?;
        if closed != 0 {
            return Ok(false);
        }
        conn.execute(
            "UPDATE snapshots SET closed=1 WHERE snapshot_id=?1",
            params![snapshot_id],
        )?;
        Ok(true)
    }

    // ------------------------------------------------------------ heads

    /// Read-only scope probe: `true` when the scope row exists. NEVER
    /// allocates — unlike `heads`/`put_blob`/`commit`, which run
    /// `ensure_scope` — so read paths can check existence without
    /// leaving permanent scope rows for nonexistent sessions.
    pub fn scope_exists(&self, scope_key: &ScopeKey) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let scope_id = scope_key.scope_id();
        let found = conn
            .query_row(
                "SELECT 1 FROM scopes WHERE scope_id=?1 LIMIT 1",
                params![scope_id],
                |_| Ok(()),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn heads(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
    ) -> OpResult<BTreeMap<String, Checkpoint>> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("read"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("read"))
            .map_err(StoreError::Rejected)?;
        let mut stmt = conn.prepare(
            "SELECT h.branch, c.checkpoint FROM branch_heads h
             JOIN commits c ON c.scope_id=h.scope_id AND c.branch=h.branch
               AND c.revision=h.revision
             WHERE h.scope_id=?1 ORDER BY h.branch",
        )?;
        let rows = stmt
            .query_map(params![scope.scope_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = BTreeMap::new();
        for (branch, js) in rows {
            let v: Value = serde_json::from_str(&js).map_err(|e| StoreError::Io(e.to_string()))?;
            out.insert(branch, Checkpoint::from_dict(&v).map_err(StoreError::Io)?);
        }
        Ok(out)
    }

    /// `(revision, state_digest)` per branch head — the CAS parent tuple a
    /// commit must echo. Spike benchmark helper (StoragePort `heads`
    /// returns Checkpoints only, which lack the store-assigned revision).
    pub fn head_revisions(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
    ) -> OpResult<BTreeMap<String, (i64, String)>> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("read"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("read"))
            .map_err(StoreError::Rejected)?;
        let mut stmt = conn.prepare(
            "SELECT h.branch, h.revision, c.checkpoint FROM branch_heads h
             JOIN commits c ON c.scope_id=h.scope_id AND c.branch=h.branch
               AND c.revision=h.revision
             WHERE h.scope_id=?1 ORDER BY h.branch",
        )?;
        let rows = stmt
            .query_map(params![scope.scope_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = BTreeMap::new();
        for (branch, revision, js) in rows {
            let v: Value = serde_json::from_str(&js).map_err(|e| StoreError::Io(e.to_string()))?;
            let cp = Checkpoint::from_dict(&v).map_err(StoreError::Io)?;
            out.insert(branch, (revision, cp.state_digest));
        }
        Ok(out)
    }

    // ------------------------------------------------------------ usage

    pub fn usage(&self, auth: &AuthContext, scope_key: &ScopeKey) -> OpResult<Usage> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("read"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("read"))
            .map_err(StoreError::Rejected)?;
        let blobs = Self::scope_blobs(&conn, &scope.scope_id)?;
        let bytes_used: i64 = blobs.iter().map(|b| b.size_bytes).sum();
        let blob_count = blobs.len() as i64;
        let checkpoint_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM commits WHERE scope_id=?1",
            params![scope.scope_id],
            |r| r.get(0),
        )?;
        let open_snapshots = Self::open_count(&conn, "snapshot", &scope.scope_id)?;
        let open_exports = Self::open_count(&conn, "export", &scope.scope_id)?;
        Ok(Usage {
            scope_id: scope.scope_id.clone(),
            bytes_used,
            bytes_quota: self.bytes_quota,
            blob_count,
            checkpoint_count,
            open_snapshots,
            open_exports,
        })
    }

    // ------------------------------------------------------------ export

    pub fn begin_export(&self, auth: &AuthContext, scope_key: &ScopeKey) -> OpResult<String> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("export"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("export"))
            .map_err(StoreError::Rejected)?;
        if Self::open_count(&conn, "export", &scope.scope_id)? >= self.max_open_exports {
            return rej(Rejected::new("quota_exceeded"));
        }
        let now = self.now();
        // Walk each branch tip back through parent_revision within the same
        // branch, honouring retention TTL (memory.py begin_export).
        let heads = Self::all_heads(&conn, &scope.scope_id)?;
        let mut seen: BTreeSet<(String, i64)> = BTreeSet::new();
        let mut ordered: Vec<CommitRow> = Vec::new();
        for head in heads.values() {
            let mut rev = Some(head.revision);
            while let Some(r) = rev {
                if r < 1 {
                    break;
                }
                let key = (head.branch.clone(), r);
                if !seen.insert(key.clone()) {
                    break;
                }
                let rec = Self::commit_at_rev(&conn, &scope.scope_id, &head.branch, r)?;
                let Some(rec) = rec else { break };
                if let Some(ttl) = scope.policy.default_ttl_seconds {
                    if now - rec.timestamp > ttl {
                        break;
                    }
                }
                rev = rec.parent_revision;
                ordered.push(rec);
            }
        }
        ordered.sort_by_key(|r| r.journal_seq);
        let mut entries = Vec::with_capacity(ordered.len());
        let mut pinned = BTreeSet::new();
        for rec in &ordered {
            let live: Vec<String> = rec
                .referenced_blobs
                .iter()
                .filter(|r| {
                    Self::blob_row(&conn, r)
                        .ok()
                        .flatten()
                        .map(|b| !b.tombstoned)
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            for r in &live {
                pinned.insert(r.clone());
            }
            entries.push((rec.checkpoint.clone(), live));
        }
        let seq = Self::next_handle_seq(&conn)?;
        let export_id = format!("exp:{}:{}", scope.scope_id, seq);
        let entries_json = serde_json::to_string(
            &entries
                .iter()
                .map(|(cp, refs)| {
                    serde_json::json!({
                        "checkpoint": cp.to_dict(), "refs": refs,
                    })
                })
                .collect::<Vec<_>>(),
        )?;
        conn.execute(
            "INSERT INTO exports(export_id, scope_id, tenant, branch,
                                 revision, entries, pinned_refs, closed)
             VALUES(?1,?2,?3,?4,?5,?6,?7,0)",
            params![
                export_id,
                scope.scope_id,
                scope.tenant,
                scope.branch,
                scope.journal_seq,
                entries_json,
                serde_json::to_string(&pinned.iter().collect::<Vec<_>>())?
            ],
        )?;
        Ok(export_id)
    }

    fn all_heads(
        conn: &Connection,
        scope_id: &str,
    ) -> Result<BTreeMap<String, CommitRow>, StoreError> {
        let mut stmt = conn.prepare(
            "SELECT c.commit_id, c.branch, c.revision, c.parent_revision,
                    c.parent_digest, c.checkpoint, c.referenced_blobs,
                    c.merged_branches, c.fork_parent_branch, c.is_fork,
                    c.journal_seq, c.timestamp
             FROM branch_heads h JOIN commits c
               ON c.scope_id=h.scope_id AND c.branch=h.branch
              AND c.revision=h.revision
             WHERE h.scope_id=?1",
        )?;
        let mut out = BTreeMap::new();
        let iter = stmt.query_map(params![scope_id], Self::commit_row_from)?;
        for row in iter {
            let rec = row?;
            out.insert(rec.branch.clone(), rec);
        }
        Ok(out)
    }

    fn commit_at_rev(
        conn: &Connection,
        scope_id: &str,
        branch: &str,
        revision: i64,
    ) -> Result<Option<CommitRow>, StoreError> {
        let row = conn
            .query_row(
                "SELECT commit_id, branch, revision, parent_revision,
                    parent_digest, checkpoint, referenced_blobs,
                    merged_branches, fork_parent_branch, is_fork,
                    journal_seq, timestamp
             FROM commits WHERE scope_id=?1 AND branch=?2 AND revision=?3",
                params![scope_id, branch, revision],
                Self::commit_row_from,
            )
            .optional()?;
        Ok(row)
    }

    pub fn read_export_page(
        &self,
        auth: &AuthContext,
        export_id: &str,
        cursor: i64,
        page_limit: i64,
    ) -> OpResult<ExportPage> {
        let conn = self.conn.lock().unwrap();
        self.check_caller(auth).map_err(StoreError::Rejected)?;
        let row = conn
            .query_row(
                "SELECT scope_id, tenant, branch, revision, entries,
                    closed FROM exports WHERE export_id=?1",
                params![export_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((sid, tenant, branch, revision, entries_json, closed)) = row else {
            return rej(Rejected::detail("malformed", "unknown_export"));
        };
        let scope = ScopeRow {
            scope_id: sid,
            tenant,
            branch,
            policy: RetentionPolicy::default(),
            journal_seq: 0,
            lease_holder: None,
            lease_epoch: None,
            lease_expires: None,
            lease_counter: 0,
        };
        self.check_auth(auth, &scope, Some("export"))
            .map_err(StoreError::Rejected)?;
        if closed != 0 {
            return rej(Rejected::detail("malformed", "export_closed"));
        }
        if cursor < 0 || page_limit <= 0 {
            return rej(Rejected::detail("malformed", "bad_page"));
        }
        let limit = page_limit.min(PAGE_CAP) as usize;
        let entries_v: Value =
            serde_json::from_str(&entries_json).map_err(|e| StoreError::Io(e.to_string()))?;
        let arr = entries_v
            .as_array()
            .ok_or_else(|| StoreError::Io("bad entries".into()))?;
        let start = cursor as usize;
        let end = (start + limit).min(arr.len());
        let page = if start < arr.len() {
            &arr[start..end]
        } else {
            &[][..]
        };
        let mut checkpoints = Vec::new();
        let mut blob_refs = Vec::new();
        for e in page {
            let cp_v = &e["checkpoint"];
            checkpoints.push(Checkpoint::from_dict(cp_v).map_err(StoreError::Io)?);
            if let Some(refs) = e["refs"].as_array() {
                for r in refs {
                    if let Some(rs) = r.as_str() {
                        if let Some(b) = Self::blob_row(&conn, rs)? {
                            blob_refs.push(BlobRef {
                                ref_id: b.ref_id,
                                scope_id: b.scope_id,
                                digest: b.digest,
                                size_bytes: b.size_bytes,
                            });
                        }
                    }
                }
            }
        }
        let next_cursor = if start + page.len() < arr.len() {
            Some((start + page.len()) as i64)
        } else {
            None
        };
        Ok(ExportPage {
            export_id: export_id.to_string(),
            revision,
            checkpoints,
            blob_refs,
            next_cursor,
            done: next_cursor.is_none(),
        })
    }

    pub fn close_export(&self, auth: &AuthContext, export_id: &str) -> OpResult<bool> {
        let conn = self.conn.lock().unwrap();
        self.check_caller(auth).map_err(StoreError::Rejected)?;
        let row = conn
            .query_row(
                "SELECT scope_id, tenant, branch, closed FROM exports
             WHERE export_id=?1",
                params![export_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((sid, tenant, branch, closed)) = row else {
            return rej(Rejected::detail("malformed", "unknown_export"));
        };
        let scope = ScopeRow {
            scope_id: sid,
            tenant,
            branch,
            policy: RetentionPolicy::default(),
            journal_seq: 0,
            lease_holder: None,
            lease_epoch: None,
            lease_expires: None,
            lease_counter: 0,
        };
        self.check_auth(auth, &scope, Some("export"))
            .map_err(StoreError::Rejected)?;
        if closed != 0 {
            return Ok(false);
        }
        conn.execute(
            "UPDATE exports SET closed=1 WHERE export_id=?1",
            params![export_id],
        )?;
        Ok(true)
    }

    // ------------------------------------------------- retention / gc

    pub fn apply_retention(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        policy: &RetentionPolicy,
    ) -> OpResult<RetentionPolicy> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("retention_apply"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("retention_apply"))
            .map_err(StoreError::Rejected)?;
        if let Some(t) = policy.default_ttl_seconds {
            if t < 0.0 || !t.is_finite() {
                return rej(Rejected::detail("malformed", "bad_ttl"));
            }
        }
        if policy.dedup_window_seconds < 0.0
            || !policy.dedup_window_seconds.is_finite()
            || policy.dedup_window_revisions < 0
            || policy.grace_window_seconds < 0.0
            || !policy.grace_window_seconds.is_finite()
            || policy.policy_epoch < 1
        {
            return rej(Rejected::detail("malformed", "bad_policy"));
        }
        if policy.policy_epoch <= scope.policy.policy_epoch {
            return rej(Rejected::new("stale_policy"));
        }
        conn.execute(
            "UPDATE scopes SET policy_ttl=?2, policy_dedup_s=?3,
                    policy_dedup_r=?4, policy_grace=?5, policy_epoch=?6
             WHERE scope_id=?1",
            params![
                scope.scope_id,
                policy.default_ttl_seconds,
                policy.dedup_window_seconds,
                policy.dedup_window_revisions,
                policy.grace_window_seconds,
                policy.policy_epoch
            ],
        )?;
        Ok(policy.clone())
    }

    /// Canonical digest of the scope's *current* retention policy (epoch
    /// included) — the value a service-layer CommitRequest must echo in
    /// `policy_digest`. Read-only: does not create the scope; an absent
    /// scope fingerprints the default policy.
    pub fn policy_fingerprint(&self, scope_key: &ScopeKey) -> Result<String, StoreError> {
        let conn = self.conn.lock().unwrap();
        let scope_id = scope_key.scope_id();
        let policy = match Self::scope_row(&conn, &scope_id)? {
            Some(s) => s.policy,
            None => RetentionPolicy::default(),
        };
        let v = serde_json::json!({
            "default_ttl_seconds": policy.default_ttl_seconds,
            "dedup_window_seconds": policy.dedup_window_seconds,
            "dedup_window_revisions": policy.dedup_window_revisions,
            "grace_window_seconds": policy.grace_window_seconds,
            "policy_epoch": policy.policy_epoch,
        });
        Ok(sha256_canonical(&v))
    }

    pub fn gc(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        live_refs: &BTreeSet<String>,
    ) -> OpResult<GCReport> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("gc"))
            .map_err(StoreError::Rejected)?;
        let scope = Self::ensure_scope(&conn, scope_key)?;
        self.check_auth(auth, &scope, Some("gc"))
            .map_err(StoreError::Rejected)?;
        let now = self.now();
        let blobs = Self::scope_blobs(&conn, &scope.scope_id)?;
        let mut reclaimed = 0i64;
        let mut reclaimed_bytes = 0i64;
        let mut retained = 0i64;
        for b in blobs {
            if self.blob_collectable(&conn, &scope, &b, now, live_refs)? {
                reclaimed += 1;
                reclaimed_bytes += b.size_bytes;
                // commit_refs + source_keys rows survive: memory.py keeps
                // the scope backrefs/index so a restored blob inherits
                // commit retention and source-key binding immediately.
                conn.execute("DELETE FROM blobs WHERE ref_id=?1", params![b.ref_id])?;
            } else {
                retained += 1;
            }
        }
        Ok(GCReport {
            reclaimed_blobs: reclaimed,
            reclaimed_bytes,
            retained_roots: retained,
        })
    }
}

/// Dedup stores Committed WITHOUT deduplicated flag semantics — the flag
/// is set on replay. Serialise the success fields only.
fn committed_for_dedup(c: &Committed) -> serde_json::Value {
    serde_json::json!({
        "commit_id": c.commit_id,
        "branch": c.branch,
        "revision": c.revision,
        "checkpoint": c.checkpoint.to_dict(),
        "journal_seq": c.journal_seq,
        "deduplicated": false,
    })
}

// Serde for Committed is manual via the JSON shapes above; provide
// Deserialize through a helper impl in conformance (kept out of types to
// avoid serde derive noise on domain types).
impl<'de> serde::Deserialize<'de> for Committed {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let v = Value::deserialize(d)?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string());
        let checkpoint_v = v
            .get("checkpoint")
            .cloned()
            .ok_or_else(|| serde::de::Error::custom("missing checkpoint"))?;
        let checkpoint = Checkpoint::from_dict(&checkpoint_v).map_err(serde::de::Error::custom)?;
        Ok(Committed {
            commit_id: s("commit_id").unwrap_or_default(),
            branch: s("branch").unwrap_or_default(),
            revision: v.get("revision").and_then(|x| x.as_i64()).unwrap_or(0),
            checkpoint,
            journal_seq: v.get("journal_seq").and_then(|x| x.as_i64()).unwrap_or(0),
            deduplicated: v
                .get("deduplicated")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
        })
    }
}

impl serde::Serialize for Committed {
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        committed_for_dedup(self).serialize(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(rights: &[&str]) -> AuthContext {
        AuthContext {
            principal: "p1".to_string(),
            rights: rights.iter().map(|s| s.to_string()).collect(),
            branch: "main".to_string(),
            epoch: 1,
            tenant: Some("t1".to_string()),
        }
    }

    fn full_auth() -> AuthContext {
        auth(&[
            "read",
            "commit",
            "blob_write",
            "lease",
            "journal",
            "journal_compact",
            "export",
            "retention_apply",
            "gc",
            "delete",
        ])
    }

    fn scope() -> ScopeKey {
        ScopeKey {
            tenant: Some("t1".to_string()),
            branch: "main".to_string(),
            session: "s1".to_string(),
        }
    }

    fn is_rejected_missing_read(e: StoreError) -> bool {
        matches!(e, StoreError::Rejected(ref r) if r.missing_right == Some("read"))
    }

    /// BUG-033: read paths now require the `read` right — an auth holding
    /// every OTHER right still cannot read.
    #[test]
    fn read_paths_require_read_right() {
        let store = SqliteStore::open_memory().unwrap();
        let no_read = auth(&["commit", "blob_write", "lease"]);
        assert!(is_rejected_missing_read(
            store.heads(&no_read, &scope()).unwrap_err()
        ));
        assert!(is_rejected_missing_read(
            store.head_revisions(&no_read, &scope()).unwrap_err()
        ));
        assert!(is_rejected_missing_read(
            store.usage(&no_read, &scope()).unwrap_err()
        ));
        assert!(is_rejected_missing_read(
            store.snapshot(&no_read, &scope()).unwrap_err()
        ));
        assert!(is_rejected_missing_read(
            store
                .get_checkpoint(&no_read, &scope(), None, None)
                .unwrap_err()
        ));
        // A real blob makes read_range reach the auth gate too.
        let a = full_auth();
        let blob = store
            .put_blob(&a, &scope(), b"payload", None)
            .expect("put_blob");
        assert!(is_rejected_missing_read(
            store
                .read_range(&no_read, &blob.ref_id, 0, None, None)
                .unwrap_err()
        ));
        // Sanity: the same calls succeed WITH the read right.
        assert!(store.heads(&a, &scope()).is_ok());
        assert!(store.usage(&a, &scope()).is_ok());
        assert!(store.read_range(&a, &blob.ref_id, 0, None, None).is_ok());
    }

    /// BUG-035: auth is checked BEFORE ensure_scope — a rejected caller
    /// must not leave a `scopes` row behind.
    #[test]
    fn unauthorized_scope_never_allocates() {
        let store = SqliteStore::open_memory().unwrap();
        let mut foreign = full_auth();
        foreign.tenant = Some("other-tenant".to_string());
        for res in [
            store.heads(&foreign, &scope()).map(|_| ()),
            store.usage(&foreign, &scope()).map(|_| ()),
            store.snapshot(&foreign, &scope()).map(|_| ()),
            store.acquire_lease(&foreign, &scope(), 60.0).map(|_| ()),
            store.put_blob(&foreign, &scope(), b"x", None).map(|_| ()),
        ] {
            assert!(matches!(res, Err(StoreError::Rejected(_))));
        }
        assert!(!store.scope_exists(&scope()).unwrap());
    }

    /// BUG-034: NaN/infinite TTLs and policy windows are malformed, not
    /// silently accepted (NaN slipped past `<= 0.0` comparisons).
    #[test]
    fn non_finite_values_rejected() {
        let store = SqliteStore::open_memory().unwrap();
        let a = full_auth();
        let s = scope();
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(
                store.acquire_lease(&a, &s, bad),
                Err(StoreError::Rejected(ref r)) if r.detail == "bad_ttl"
            ));
            assert!(matches!(
                store.renew_lease(&a, &s, 1, bad),
                Err(StoreError::Rejected(ref r)) if r.detail == "bad_ttl"
            ));
            assert!(matches!(
                store.put_blob(
                    &a,
                    &s,
                    b"x",
                    Some(&BlobPolicy {
                        ttl_seconds: Some(bad),
                        ..BlobPolicy::default()
                    })
                ),
                Err(StoreError::Rejected(ref r)) if r.detail == "bad_ttl"
            ));
        }
        // Retention policy windows: NaN must fail bad_policy/bad_ttl.
        let p = RetentionPolicy {
            dedup_window_seconds: f64::NAN,
            ..RetentionPolicy::default()
        };
        assert!(matches!(
            store.apply_retention(&a, &s, &p),
            Err(StoreError::Rejected(ref r)) if r.detail == "bad_policy"
        ));
        let p = RetentionPolicy {
            default_ttl_seconds: Some(f64::INFINITY),
            ..RetentionPolicy::default()
        };
        assert!(matches!(
            store.apply_retention(&a, &s, &p),
            Err(StoreError::Rejected(ref r)) if r.detail == "bad_ttl"
        ));
        let p = RetentionPolicy {
            grace_window_seconds: f64::NAN,
            policy_epoch: 2,
            ..RetentionPolicy::default()
        };
        assert!(matches!(
            store.apply_retention(&a, &s, &p),
            Err(StoreError::Rejected(ref r)) if r.detail == "bad_policy"
        ));
    }

    /// BUG-034: structural corruption (size/digest-count mismatch)
    /// reports `corrupted_blob` — never panics on slice/index.
    #[test]
    fn corrupted_blob_reports_not_panics() {
        let store = SqliteStore::open_memory().unwrap();
        let a = full_auth();
        let s = scope();
        let blob = store.put_blob(&a, &s, b"hello world", None).unwrap();
        // Byte flip → digest mismatch (pre-existing corrupted_blob path).
        store.corrupt_blob_for_test(&blob.ref_id).unwrap();
        match store.read_range(&a, &blob.ref_id, 0, None, None) {
            Err(StoreError::Rejected(r)) => assert_eq!(r.detail, "corrupted_blob"),
            other => panic!("expected corrupted_blob, got {other:?}"),
        }
        // size_bytes larger than the stored payload → guard trips
        // BEFORE the final slice would panic.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE blobs SET size_bytes=999, data=?2 WHERE ref_id=?1",
                params![blob.ref_id, b"hello world".to_vec()],
            )
            .unwrap();
        }
        match store.read_range(&a, &blob.ref_id, 0, None, None) {
            Err(StoreError::Rejected(r)) => assert_eq!(r.detail, "corrupted_blob"),
            other => panic!("expected corrupted_blob, got {other:?}"),
        }
        // Truncated block_digests list → index guard trips.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE blobs SET size_bytes=11, block_digests='[]' WHERE ref_id=?1",
                params![blob.ref_id],
            )
            .unwrap();
        }
        match store.read_range(&a, &blob.ref_id, 0, None, None) {
            Err(StoreError::Rejected(r)) => assert_eq!(r.detail, "corrupted_blob"),
            other => panic!("expected corrupted_blob, got {other:?}"),
        }
    }

    /// Legacy `blob_refs` migration must backfill `commit_refs` from each
    /// commit's OWN `referenced_blobs` — not join on `state_digest`, which
    /// multiplies rows whenever scopes share a digest (e.g. two empty
    /// sessions at genesis) — and must drop `blob_refs` so the migration
    /// never runs twice.
    #[test]
    fn migrate_backfills_commit_refs_from_referenced_blobs() {
        let path = std::env::temp_dir().join(format!(
            "tameru-store-migrate-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA).unwrap();
            conn.execute_batch(
                "CREATE TABLE blob_refs(
                   ref_id TEXT NOT NULL, state_digest TEXT NOT NULL,
                   PRIMARY KEY(ref_id, state_digest))",
            )
            .unwrap();
            // Two scopes sharing one state_digest (genesis): each commit
            // references only its own blob.
            for (scope_id, branch, commit_id, blobs) in [
                ("scope-a", "main", "c-a", "[\"blob-a\"]"),
                ("scope-b", "dev", "c-b", "[\"blob-b\"]"),
            ] {
                conn.execute(
                    "INSERT INTO commits(scope_id, branch, revision, commit_id,
                                         checkpoint, state_digest, referenced_blobs,
                                         merged_branches, is_fork, journal_seq,
                                         timestamp)
                     VALUES(?1, ?2, 1, ?3, '{}', 'genesis-digest', ?4, '[]', 0, 1, 1.0)",
                    params![scope_id, branch, commit_id, blobs],
                )
                .unwrap();
            }
            for blob in ["blob-a", "blob-b"] {
                conn.execute(
                    "INSERT INTO blob_refs(ref_id, state_digest)
                     VALUES(?1, 'genesis-digest')",
                    params![blob],
                )
                .unwrap();
            }
        }

        let store = SqliteStore::open(&path).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            let refs: Vec<(String, String, String, i64)> = conn
                .prepare(
                    "SELECT scope_id, ref_id, branch, revision FROM commit_refs
                     ORDER BY scope_id, ref_id",
                )
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            // Exactly the two per-commit rows — NOT the four cross-scope
            // rows a state_digest join would produce.
            assert_eq!(
                refs,
                vec![
                    (
                        "scope-a".to_string(),
                        "blob-a".to_string(),
                        "main".to_string(),
                        1
                    ),
                    (
                        "scope-b".to_string(),
                        "blob-b".to_string(),
                        "dev".to_string(),
                        1
                    ),
                ]
            );
            let legacy: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master
                     WHERE type='table' AND name='blob_refs'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(legacy, 0, "legacy blob_refs must be dropped");
        }
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    fn temp_db(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "tameru-store-{tag}-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn principal_auth(principal: &str, rights: &[&str]) -> AuthContext {
        AuthContext {
            principal: principal.to_string(),
            rights: rights.iter().map(|s| s.to_string()).collect(),
            branch: "main".to_string(),
            epoch: 1,
            tenant: Some("t1".to_string()),
        }
    }

    /// Handle ids come from a durable counter, not a process-local
    /// sequence: ids minted before a reopen must never be re-issued by
    /// the next process lifetime (the old `handle_seq` reset to 0 and
    /// `snap:`/`exp:` collided with rows already in the tables).
    #[test]
    fn handle_ids_stay_unique_across_reopen() {
        let path = temp_db("handles");
        let a = full_auth();
        let s = scope();
        let (snap1, exp1) = {
            let store = SqliteStore::open(&path).unwrap();
            let snap = store.snapshot(&a, &s).unwrap();
            let exp = store.begin_export(&a, &s).unwrap();
            (snap.snapshot_id, exp)
        };
        let (snap2, exp2) = {
            let store = SqliteStore::open(&path).unwrap();
            // the pre-restart opener closes its own snapshot with its
            // read right alone; a repeated close reports already-closed.
            let reader = principal_auth("p1", &["read"]);
            assert!(store.close_snapshot(&reader, &snap1).unwrap());
            assert!(!store.close_snapshot(&reader, &snap1).unwrap());
            let snap = store.snapshot(&a, &s).unwrap();
            let exp = store.begin_export(&a, &s).unwrap();
            (snap.snapshot_id, exp)
        };
        let ids = [&snap1, &exp1, &snap2, &exp2];
        let unique: BTreeSet<&str> = ids.iter().map(|s| s.as_str()).collect();
        assert_eq!(unique.len(), 4, "handle ids repeated: {ids:?}");
        assert_ne!(snap1, snap2);
        assert_ne!(exp1, exp2);
        let _ = std::fs::remove_file(&path);
    }

    /// The #235 close contract: the opener's own ``read`` right closes
    /// its snapshot, a DIFFERENT read-only principal cannot, and any
    /// ``write`` holder can — including on a legacy NULL-opener row,
    /// which only a writer may close.
    #[test]
    fn snapshot_close_owner_reader_writer_and_legacy() {
        let store = SqliteStore::open_memory().unwrap();
        let s = scope();
        let opener = principal_auth("reader", &["read"]);
        let other_reader = principal_auth("other", &["read"]);
        let writer = principal_auth("writer", &["write"]);

        let snap = store.snapshot(&opener, &s).unwrap();
        // a read-only non-opener is refused — missing the write right
        match store.close_snapshot(&other_reader, &snap.snapshot_id) {
            Err(StoreError::Rejected(r)) => {
                assert_eq!(r.reason, "unauthorised");
                assert_eq!(r.missing_right, Some("write"));
            }
            other => panic!("wrong reader must be denied, got {other:?}"),
        }
        // the opener closes its own snapshot with read alone
        assert!(store.close_snapshot(&opener, &snap.snapshot_id).unwrap());
        // idempotent: already closed reports false, not an error
        assert!(!store.close_snapshot(&opener, &snap.snapshot_id).unwrap());

        // a writer closes any handle — opener or not
        let snap2 = store.snapshot(&opener, &s).unwrap();
        assert!(store.close_snapshot(&writer, &snap2.snapshot_id).unwrap());

        // legacy row: opener NULL (pre-#235 schema data) — writer only
        let legacy_id = format!("snap:{}:legacy", s.scope_id());
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO snapshots(snapshot_id, scope_id, tenant, branch,
                                       revision, pinned_refs, closed, opener)
                 VALUES(?1,?2,?3,?4,0,'[]',0,NULL)",
                params![legacy_id, s.scope_id(), Some("t1".to_string()), "main"],
            )
            .unwrap();
        }
        match store.close_snapshot(&opener, &legacy_id) {
            Err(StoreError::Rejected(r)) => {
                assert_eq!(r.reason, "unauthorised");
                assert_eq!(r.missing_right, Some("write"));
            }
            other => panic!("NULL-opener row must refuse a reader, got {other:?}"),
        }
        assert!(store.close_snapshot(&writer, &legacy_id).unwrap());
    }

    /// A database written before `opener`/`handle_counters` existed:
    /// migrate adds the column (NULL = writer-only legacy rows) and seeds
    /// the durable counter ABOVE the highest existing numeric suffix —
    /// scope ids may contain colons, so only the part after the LAST
    /// colon is the sequence.
    #[test]
    fn migrate_adds_opener_and_seeds_handle_counter() {
        let path = temp_db("legacy-schema");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE dedup(
                   scope_id TEXT NOT NULL, session TEXT NOT NULL,
                   branch TEXT NOT NULL, idem TEXT NOT NULL,
                   committed TEXT NOT NULL, created_at REAL NOT NULL,
                   journal_seq INTEGER NOT NULL, revision INTEGER NOT NULL,
                   branch_head TEXT NOT NULL,
                   PRIMARY KEY(scope_id, session, branch, idem));
                 CREATE TABLE snapshots(
                   snapshot_id TEXT PRIMARY KEY, scope_id TEXT NOT NULL,
                   tenant TEXT, branch TEXT NOT NULL,
                   revision INTEGER NOT NULL,
                   pinned_refs TEXT NOT NULL,
                   closed INTEGER NOT NULL DEFAULT 0);
                 CREATE TABLE exports(
                   export_id TEXT PRIMARY KEY, scope_id TEXT NOT NULL,
                   tenant TEXT, branch TEXT NOT NULL,
                   revision INTEGER NOT NULL, entries TEXT NOT NULL,
                   pinned_refs TEXT NOT NULL,
                   closed INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO snapshots(snapshot_id, scope_id, tenant, branch,
                                       revision, pinned_refs)
                   VALUES('snap:old:41','old','t1','main',1,'[]');
                 INSERT INTO exports(export_id, scope_id, tenant, branch,
                                     revision, entries, pinned_refs)
                   VALUES('exp:old:57','old','t1','main',1,'[]','[]');",
            )
            .unwrap();
        }
        let store = SqliteStore::open(&path).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            let cols: Vec<String> = conn
                .prepare("PRAGMA table_info(snapshots)")
                .unwrap()
                .query_map([], |r| r.get::<_, String>(1))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(cols.iter().any(|c| c == "opener"));
            // the pre-existing rows read back with NULL opener —
            // writer-only, exactly like the Python legacy contract.
            let opener: Option<String> = conn
                .query_row(
                    "SELECT opener FROM snapshots WHERE snapshot_id='snap:old:41'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(opener, None);
            let seeded: i64 = conn
                .query_row(
                    "SELECT value FROM handle_counters WHERE name='next'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(seeded, 57, "counter seeds at max existing suffix");
        }
        // new handles continue ABOVE every legacy id — no PK collision.
        let a = full_auth();
        let s = scope();
        let snap = store.snapshot(&a, &s).unwrap();
        let exp = store.begin_export(&a, &s).unwrap();
        for id in [&snap.snapshot_id, &exp] {
            let suffix = id.rsplit_once(':').unwrap().1;
            assert!(
                suffix.parse::<i64>().unwrap() > 57,
                "{id} must exceed every legacy handle suffix"
            );
        }
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    /// Scope tombstone epochs (memory.py `record_dead_refs`/`scope_dead_refs`
    /// and commit-carried `dead_refs`/`live_refs`): one max-ordered,
    /// dead-wins-tie namespace per scope, durable across `restart`,
    /// isolated between scopes, gated by auth before any allocation.
    #[test]
    fn tombstone_epochs_order_restart_and_isolate() {
        let path =
            std::env::temp_dir().join(format!("tameru-tombstone-epochs-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let a = auth(&["commit", "restore"]);
        let s_a = scope();
        // scope_id covers (tenant, branch) only — a sibling session in
        // the same scope shares the markers; a different branch is a
        // different scope entirely.
        let s_b = ScopeKey {
            session: "s2".to_string(),
            ..scope()
        };
        let other_auth = AuthContext {
            branch: "other".to_string(),
            ..auth(&["commit", "restore"])
        };
        let other = ScopeKey {
            branch: "other".to_string(),
            session: "s3".to_string(),
            ..scope()
        };
        let bset =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| s.to_string()).collect() };
        let dead_set =
            |items: &[&str]| -> BTreeSet<String> { items.iter().map(|s| s.to_string()).collect() };

        let store = SqliteStore::open(&path).unwrap();
        // Auth gates run before any scope allocation (BUG-035 convention).
        assert!(store.scope_dead_refs(&auth(&["commit"]), &s_a).is_err());
        assert!(store
            .record_dead_refs(&auth(&["restore"]), &s_a, &bset(&["r"]), &[], None)
            .is_err());
        assert!(!store.scope_exists(&s_a).unwrap());
        // An empty call is a no-op that allocates nothing.
        assert!(store
            .record_dead_refs(&other_auth, &other, &[], &[], None)
            .unwrap());
        assert!(!store.scope_exists(&other).unwrap());

        // Withdrawal; equal-revision reauth stays dead; newer reauth wins;
        // stale retry cannot move an epoch back; unversioned call advances.
        store
            .record_dead_refs(&a, &s_a, &bset(&["dead", "tie"]), &[], Some(5))
            .unwrap();
        store
            .record_dead_refs(&a, &s_a, &[], &bset(&["tie"]), Some(5))
            .unwrap();
        store
            .record_dead_refs(&a, &s_a, &[], &bset(&["dead"]), Some(6))
            .unwrap();
        store
            .record_dead_refs(&a, &s_a, &bset(&["dead"]), &[], Some(4))
            .unwrap();
        store
            .record_dead_refs(&a, &s_a, &bset(&["auto"]), &[], None)
            .unwrap();
        store
            .record_dead_refs(&a, &s_a, &bset(&["both"]), &bset(&["both"]), Some(8))
            .unwrap();
        // A sibling session in the same (tenant, branch) scope sees them.
        assert_eq!(
            store.scope_dead_refs(&a, &s_b).unwrap(),
            dead_set(&["auto", "both", "tie"])
        );
        // Scope isolation: the other branch sees none of them.
        assert!(store
            .scope_dead_refs(&other_auth, &other)
            .unwrap()
            .is_empty());
        store
            .record_dead_refs(&other_auth, &other, &bset(&["x"]), &[], Some(9))
            .unwrap();
        assert_eq!(
            store.scope_dead_refs(&a, &s_a).unwrap(),
            dead_set(&["auto", "both", "tie"])
        );

        let restarted = store.restart().unwrap();
        drop(store);
        assert_eq!(
            restarted.scope_dead_refs(&a, &s_a).unwrap(),
            dead_set(&["auto", "both", "tie"])
        );
        assert_eq!(
            restarted.scope_dead_refs(&a, &s_b).unwrap(),
            dead_set(&["auto", "both", "tie"])
        );
        assert_eq!(
            restarted.scope_dead_refs(&other_auth, &other).unwrap(),
            dead_set(&["x"])
        );

        // Unversioned reauth after restart advances past epoch 8.
        restarted
            .record_dead_refs(&a, &s_a, &[], &bset(&["auto"]), None)
            .unwrap();
        assert_eq!(
            restarted.scope_dead_refs(&a, &s_a).unwrap(),
            dead_set(&["both", "tie"])
        );
        drop(restarted);
        let _ = std::fs::remove_file(&path);
    }

    /// Upgrade contract (memory.py `commit` fingerprint): with both
    /// tombstone lists empty the idempotency fingerprint must stay the
    /// exact pre-tombstone eight-field payload, so a `dedup` row written
    /// before `dead_refs`/`live_refs` existed still replays the original
    /// commit after reopen — and a genuinely changed request, including
    /// one that differs only by tombstone deltas, still conflicts.
    #[test]
    fn empty_tombstone_commit_keeps_pre_tombstone_fingerprint() {
        let path = temp_db("idem-fingerprint");
        let a = full_auth();
        let s = scope();
        let cp = Checkpoint {
            checkpoint_id: "cp1".to_string(),
            branch: "main".to_string(),
            state_digest: sha256_bytes(b"cp1"),
            created_seq: 1,
            record_count: 1,
            parent: None,
            authority_floor: None,
        };
        let payload_digest = cp.payload_digest();
        let make_req = |commit_id: &str, lease_epoch: i64| StoreCommitRequest {
            commit_id: commit_id.to_string(),
            idempotency_key: "k1".to_string(),
            scope: s.clone(),
            branch: "main".to_string(),
            parent_revision: None,
            parent_digest: None,
            checkpoint: cp.clone(),
            payload_digest: payload_digest.clone(),
            lease_epoch,
            policy_epoch: 1,
            referenced_blobs: vec![],
            is_fork: false,
            fork_parent_branch: None,
            merged_branches: vec![],
            dead_refs: vec![],
            live_refs: vec![],
        };

        let store = SqliteStore::open(&path).unwrap();
        let lease = store.acquire_lease(&a, &s, 60.0).unwrap();
        let req = make_req("c1", lease.epoch);
        let first = store.commit(&a, &req).unwrap();
        assert!(!first.deduplicated);

        // The stored fingerprint is byte-identical to the pre-tombstone
        // payload an older build wrote for this same request.
        let legacy = sha256_canonical(&Value::Array(vec![
            Value::String("c1".to_string()),
            Value::Null,
            Value::Null,
            Value::String(payload_digest.clone()),
            Value::Array(vec![]),
            Value::Bool(false),
            Value::Null,
            Value::Array(vec![]),
        ]));
        {
            let conn = store.conn.lock().unwrap();
            let stored: String = conn
                .query_row("SELECT fingerprint FROM dedup WHERE idem='k1'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(stored, legacy);
        }

        // Reopen (upgrade/restart): the identical retry replays the
        // original commit; changed core requests still conflict, while a
        // normal ingest retry carrying non-empty tombstone deltas matches
        // the explicit legacy eight-field projection and applies its deltas
        // at the stored commit's revision.
        let restarted = store.restart().unwrap();
        drop(store);
        let again = restarted.commit(&a, &req).unwrap();
        assert!(again.deduplicated);
        assert_eq!(again.revision, first.revision);
        assert_eq!(again.commit_id, "c1");

        let replay_req = StoreCommitRequest {
            dead_refs: vec!["ref-dead".to_string()],
            live_refs: vec!["ref-live".to_string()],
            ..make_req("c1", lease.epoch)
        };
        let legacy_replay = restarted.commit(&a, &replay_req).unwrap();
        assert!(legacy_replay.deduplicated);
        assert_eq!(legacy_replay.revision, first.revision);
        let restore_auth = auth(&["commit", "restore"]);
        assert!(restarted
            .scope_dead_refs(&restore_auth, &s)
            .unwrap()
            .contains("ref-dead"));
        let bound_fp = sha256_canonical(&Value::Array(vec![
            Value::String("c1".to_string()),
            Value::Null,
            Value::Null,
            Value::String(payload_digest.clone()),
            Value::Array(vec![]),
            Value::Bool(false),
            Value::Null,
            Value::Array(vec![]),
            Value::Array(vec![Value::String("ref-dead".to_string())]),
            Value::Array(vec![Value::String("ref-live".to_string())]),
        ]));
        assert_ne!(bound_fp, legacy);
        let changed_dead = StoreCommitRequest {
            dead_refs: vec!["ref-other".to_string()],
            ..replay_req.clone()
        };
        let changed_live = StoreCommitRequest {
            live_refs: vec!["ref-other".to_string()],
            ..replay_req.clone()
        };
        let empty_retry = make_req("c1", lease.epoch);
        let changed_core = make_req("c2", lease.epoch);
        let check_binding = |st: &SqliteStore| {
            {
                let conn = st.conn.lock().unwrap();
                let stored: String = conn
                    .query_row("SELECT fingerprint FROM dedup WHERE idem='k1'", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(stored, bound_fp);
                let live_epoch: Option<i64> = conn
                    .query_row(
                        "SELECT live_epoch FROM ref_epochs WHERE ref_id='ref-live'",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(live_epoch, Some(first.revision));
            }
            let same = st.commit(&a, &replay_req).unwrap();
            assert!(same.deduplicated);
            assert_eq!(same.revision, first.revision);
            for changed in [&changed_dead, &changed_live, &empty_retry, &changed_core] {
                match st.commit(&a, changed) {
                    Err(StoreError::Rejected(r)) => {
                        assert_eq!(r.reason, "malformed");
                        assert_eq!(r.detail, "idempotency_conflict");
                    }
                    other => panic!("expected idempotency_conflict, got {other:?}"),
                }
            }
            let dead = st.scope_dead_refs(&restore_auth, &s).unwrap();
            assert!(dead.contains("ref-dead"));
            assert!(!dead.contains("ref-other"));
        };
        check_binding(&restarted);
        let reopened = restarted.restart().unwrap();
        drop(restarted);
        check_binding(&reopened);
        drop(reopened);
        let _ = std::fs::remove_file(&path);
    }

    /// A pre-migration dedup row (NULL fingerprint) still replays an empty
    /// request, but carrying tombstone deltas against it fails closed rather
    /// than acknowledging tombstones that cannot be verified/applied. A
    /// tombstone-aware row (non-empty delta fingerprint) still rejects changed
    /// deltas and leaves existing markers untouched.
    #[test]
    fn null_fingerprint_rejects_tombstone_deltas_and_aware_row_binds_deltas() {
        let cp = Checkpoint {
            checkpoint_id: "cp1".to_string(),
            branch: "main".to_string(),
            state_digest: sha256_bytes(b"cp1"),
            created_seq: 1,
            record_count: 1,
            parent: None,
            authority_floor: None,
        };
        let payload_digest = cp.payload_digest();
        let make_req = |commit_id: &str, lease_epoch: i64| StoreCommitRequest {
            commit_id: commit_id.to_string(),
            idempotency_key: "k1".to_string(),
            scope: scope(),
            branch: "main".to_string(),
            parent_revision: None,
            parent_digest: None,
            checkpoint: cp.clone(),
            payload_digest: payload_digest.clone(),
            lease_epoch,
            policy_epoch: 1,
            referenced_blobs: vec![],
            is_fork: false,
            fork_parent_branch: None,
            merged_branches: vec![],
            dead_refs: vec![],
            live_refs: vec![],
        };

        let path = temp_db("idem-null");
        let store = SqliteStore::open(&path).unwrap();
        let a = full_auth();
        let s = scope();
        let lease = store.acquire_lease(&a, &s, 60.0).unwrap();
        let req = make_req("c1", lease.epoch);
        let first = store.commit(&a, &req).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute("UPDATE dedup SET fingerprint=NULL WHERE idem='k1'", [])
                .unwrap();
        }
        let restore_auth = auth(&["commit", "restore"]);
        let null_deltas = [
            StoreCommitRequest {
                dead_refs: vec!["ref-null".to_string()],
                ..make_req("c1", lease.epoch)
            },
            StoreCommitRequest {
                live_refs: vec!["ref-null".to_string()],
                ..make_req("c1", lease.epoch)
            },
        ];
        let check_null = |st: &SqliteStore| {
            let empty_again = st.commit(&a, &req).unwrap();
            assert!(empty_again.deduplicated);
            assert_eq!(empty_again.revision, first.revision);
            for bad in &null_deltas {
                match st.commit(&a, bad) {
                    Err(StoreError::Rejected(r)) => {
                        assert_eq!(r.reason, "malformed");
                        assert_eq!(r.detail, "idempotency_conflict");
                    }
                    other => panic!("expected idempotency_conflict, got {other:?}"),
                }
            }
            assert!(st.scope_dead_refs(&restore_auth, &s).unwrap().is_empty());
        };
        check_null(&store);
        let reopened = store.restart().unwrap();
        drop(store);
        check_null(&reopened);
        drop(reopened);
        let _ = std::fs::remove_file(&path);

        let path = temp_db("idem-aware");
        let store = SqliteStore::open(&path).unwrap();
        let lease = store.acquire_lease(&a, &s, 60.0).unwrap();
        let req = StoreCommitRequest {
            dead_refs: vec!["ref-a".to_string()],
            live_refs: vec!["ref-b".to_string()],
            ..make_req("c1", lease.epoch)
        };
        let first = store.commit(&a, &req).unwrap();
        let same = store.commit(&a, &req).unwrap();
        assert!(same.deduplicated);
        assert_eq!(same.revision, first.revision);
        for changed in [
            StoreCommitRequest {
                dead_refs: vec!["ref-c".to_string()],
                ..make_req("c1", lease.epoch)
            },
            StoreCommitRequest {
                live_refs: vec!["ref-c".to_string()],
                ..make_req("c1", lease.epoch)
            },
        ] {
            match store.commit(&a, &changed) {
                Err(StoreError::Rejected(r)) => {
                    assert_eq!(r.reason, "malformed");
                    assert_eq!(r.detail, "idempotency_conflict");
                }
                other => panic!("expected idempotency_conflict, got {other:?}"),
            }
        }
        let dead = store.scope_dead_refs(&restore_auth, &s).unwrap();
        assert!(dead.contains("ref-a"));
        assert!(!dead.contains("ref-c"));
        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}
