//! Bounded store GC and session/scope cleanup lifecycle for `SqliteStore`.
//!
//! Aligns with the Tameru v2 storage northstar:
//! - Bounded per-tick garbage collection (`gc_bounded`) that caps blob
//!   deletions, expired idempotency dedup purging, and closed snapshot/export
//!   handle pruning in a single `BEGIN IMMEDIATE` transaction so GC never
//!   stalls concurrent workers or holds unbounded locks.
//! - Explicit scope cleanup (`cleanup_scope`) and tenant-isolated bounded idle
//!   scope sweeping (`sweep_idle_scopes`) that strictly enforce authorisation,
//!   active leases, open snapshot/export handles, legal holds, pins,
//!   retention classes, and retention/grace windows before removing any data.
//! - Optional non-blocking passive WAL checkpointing (`PRAGMA wal_checkpoint(PASSIVE)`)
//!   to bound WAL growth on disk.

use crate::store::{ScopeRow, SqliteStore};
use crate::types::*;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::collections::BTreeSet;

/// Per-tick bounds for `SqliteStore::gc_bounded`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcBudget {
    /// Maximum collectable blobs deleted in one bounded pass.
    pub max_blobs: usize,
    /// Maximum expired idempotency dedup rows deleted in one bounded pass.
    pub max_dedup_rows: usize,
    /// Maximum closed snapshot + export handle rows pruned in one bounded pass.
    pub max_closed_handles: usize,
    /// Run a non-blocking passive WAL checkpoint after reclaiming rows.
    pub wal_checkpoint: bool,
}

impl Default for GcBudget {
    fn default() -> Self {
        Self {
            max_blobs: 256,
            max_dedup_rows: 1_000,
            max_closed_handles: 500,
            wal_checkpoint: true,
        }
    }
}

/// Summary returned by `SqliteStore::gc_bounded`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoundedGcReport {
    pub reclaimed_blobs: i64,
    pub reclaimed_bytes: i64,
    pub retained_roots: i64,
    pub purged_dedup_rows: i64,
    pub purged_closed_snapshots: i64,
    pub purged_closed_exports: i64,
    pub has_more: bool,
    pub wal_checkpointed: bool,
}

/// Summary returned by `SqliteStore::cleanup_scope`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeCleanupReport {
    pub cleaned: bool,
    pub removed_blobs: i64,
    pub removed_bytes: i64,
    pub removed_commits: i64,
    pub removed_journal_entries: i64,
    pub removed_dedup_rows: i64,
    pub removed_handles: i64,
}

/// Bounds and eligibility thresholds for `SqliteStore::sweep_idle_scopes`.
#[derive(Debug, Clone, PartialEq)]
pub struct IdleSweepBudget {
    /// Minimum elapsed seconds since a scope's last activity before removal.
    pub min_idle_seconds: f64,
    /// Maximum scopes removed in one bounded sweep.
    pub max_scopes: usize,
    /// Whether completely empty scopes (no commits, blobs, journal, dedup, or
    /// lease timestamp) are eligible for cleanup.
    pub include_empty_scopes: bool,
    /// Run a non-blocking passive WAL checkpoint after removing scopes.
    pub wal_checkpoint: bool,
}

impl Default for IdleSweepBudget {
    fn default() -> Self {
        Self {
            min_idle_seconds: 3_600.0,
            max_scopes: 64,
            include_empty_scopes: true,
            wal_checkpoint: true,
        }
    }
}

/// Summary returned by `SqliteStore::sweep_idle_scopes`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdleSweepReport {
    pub scopes_scanned: i64,
    pub scopes_removed: i64,
    pub scopes_skipped_active: i64,
    pub scopes_skipped_pinned: i64,
    pub removed_blobs: i64,
    pub removed_bytes: i64,
    pub has_more: bool,
    pub wal_checkpointed: bool,
}

impl SqliteStore {
    /// Bounded garbage collection for a single scope.
    ///
    /// Unlike `gc()`, this method:
    /// - Does not allocate a `scopes` row when the scope does not exist.
    /// - Caps blob reclamation, expired dedup pruning, and closed handle
    ///   (snapshot/export) pruning per pass according to `budget`.
    /// - Sets `has_more = true` whenever additional collectable work remains.
    /// - Optionally runs `PRAGMA wal_checkpoint(PASSIVE)` on file-backed DBs.
    pub fn gc_bounded(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
        live_refs: &BTreeSet<String>,
        budget: &GcBudget,
    ) -> OpResult<BoundedGcReport> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("gc"))
            .map_err(StoreError::Rejected)?;
        let scope_id = scope_key.scope_id();

        // Acquire the write lock BEFORE evaluating collectability, dedup
        // expiry, or handle state so a concurrent connection cannot open a
        // snapshot/export pin or update a blob policy in the gap between
        // eligibility checks and row deletion.
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        let Some(scope) = Self::scope_row(&tx, &scope_id)? else {
            return Ok(BoundedGcReport::default());
        };
        self.check_auth(auth, &scope, Some("gc"))
            .map_err(StoreError::Rejected)?;

        let now = self.now();
        let blobs = Self::scope_blobs(&tx, &scope.scope_id)?;
        let mut collectable = Vec::new();
        let mut retained = 0i64;
        for b in blobs {
            if self.blob_collectable(&tx, &scope, &b, now, live_refs)? {
                collectable.push(b);
            } else {
                retained += 1;
            }
        }
        // Deterministic eviction order: tombstoned first, then oldest
        // (grace_until, created_at, ref_id).
        collectable.sort_by(|a, b| {
            (!a.tombstoned)
                .cmp(&(!b.tombstoned))
                .then_with(|| a.grace_until.total_cmp(&b.grace_until))
                .then_with(|| a.created_at.total_cmp(&b.created_at))
                .then_with(|| a.ref_id.cmp(&b.ref_id))
        });

        let mut has_more = collectable.len() > budget.max_blobs;
        let blobs_to_delete = &collectable[..collectable.len().min(budget.max_blobs)];

        // Expired dedup rows (ordered deterministically by PK).
        let expired_dedup = self.find_expired_dedup(&tx, &scope, now, budget.max_dedup_rows)?;
        if expired_dedup.has_more {
            has_more = true;
        }

        // Closed snapshot and export handle rows (`handle_counters` keeps the
        // monotonic sequence counter, so pruning closed rows never reuses IDs).
        let (closed_snaps, closed_exports, handles_more) =
            Self::find_closed_handles(&tx, &scope.scope_id, budget.max_closed_handles)?;
        if handles_more {
            has_more = true;
        }

        let mut reclaimed_blobs = 0i64;
        let mut reclaimed_bytes = 0i64;
        let mut purged_dedup_rows = 0i64;
        let mut purged_closed_snapshots = 0i64;
        let mut purged_closed_exports = 0i64;

        let any_mutations = !blobs_to_delete.is_empty()
            || !expired_dedup.keys.is_empty()
            || !closed_snaps.is_empty()
            || !closed_exports.is_empty();

        if any_mutations {
            for b in blobs_to_delete {
                tx.execute("DELETE FROM blobs WHERE ref_id=?1", params![b.ref_id])?;
                reclaimed_blobs += 1;
                reclaimed_bytes += b.size_bytes;
            }
            for (session, branch, idem) in &expired_dedup.keys {
                let n = tx.execute(
                    "DELETE FROM dedup WHERE scope_id=?1 AND session=?2
                     AND branch=?3 AND idem=?4",
                    params![scope.scope_id, session, branch, idem],
                )?;
                purged_dedup_rows += n as i64;
            }
            for sid in &closed_snaps {
                let n = tx.execute("DELETE FROM snapshots WHERE snapshot_id=?1", params![sid])?;
                purged_closed_snapshots += n as i64;
            }
            for eid in &closed_exports {
                let n = tx.execute("DELETE FROM exports WHERE export_id=?1", params![eid])?;
                purged_closed_exports += n as i64;
            }
            tx.commit()?;
        } else {
            drop(tx);
        }

        let wal_checkpointed = if budget.wal_checkpoint && any_mutations {
            self.run_wal_checkpoint_passive(&conn)?
        } else {
            false
        };

        Ok(BoundedGcReport {
            reclaimed_blobs,
            reclaimed_bytes,
            retained_roots: retained,
            purged_dedup_rows,
            purged_closed_snapshots,
            purged_closed_exports,
            has_more,
            wal_checkpointed,
        })
    }

    /// Clean up an entire session/branch scope atomically.
    ///
    /// Requires both `gc` and `delete` rights for the target scope. Refuses
    /// with `Rejected("pinned", ...)` without deleting anything if the scope
    /// still has open snapshots/exports, an active unexpired lease, or any
    /// non-collectable blob (legal hold, pin, retention class, active commit
    /// retention window, or grace window).
    pub fn cleanup_scope(
        &self,
        auth: &AuthContext,
        scope_key: &ScopeKey,
    ) -> OpResult<ScopeCleanupReport> {
        let conn = self.conn.lock().unwrap();
        self.check_auth_key(auth, scope_key, Some("gc"))
            .map_err(StoreError::Rejected)?;
        self.check_auth_key(auth, scope_key, Some("delete"))
            .map_err(StoreError::Rejected)?;
        let scope_id = scope_key.scope_id();

        // Acquire the write lock BEFORE evaluating scope guards so no
        // concurrent handle can acquire a lease, open a snapshot/export, or
        // pin a blob between the guard check and deletion.
        let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
        let Some(scope) = Self::scope_row(&tx, &scope_id)? else {
            return Ok(ScopeCleanupReport::default());
        };
        self.check_auth(auth, &scope, Some("gc"))
            .map_err(StoreError::Rejected)?;
        self.check_auth(auth, &scope, Some("delete"))
            .map_err(StoreError::Rejected)?;

        let now = self.now();
        if let Some(reason) = self.scope_cleanup_blocker(&tx, &scope, now)? {
            return rej(Rejected::detail("pinned", reason));
        }

        let report = Self::delete_scope_rows_in_tx(&tx, &scope.scope_id)?;
        tx.commit()?;
        Ok(report)
    }

    /// Bounded tenant-scoped sweep of idle scopes.
    ///
    /// Requires `admin`, `gc`, and `delete` rights. Strictly scoped to
    /// `auth.tenant` — a tenant admin can never observe or delete another
    /// tenant's scopes. Skips scopes that are active, still within
    /// `budget.min_idle_seconds`, hold open handles or an unexpired lease, or
    /// retain any non-collectable blobs.
    pub fn sweep_idle_scopes(
        &self,
        auth: &AuthContext,
        budget: &IdleSweepBudget,
    ) -> OpResult<IdleSweepReport> {
        if budget.min_idle_seconds < 0.0 || !budget.min_idle_seconds.is_finite() {
            return rej(Rejected::detail("malformed", "bad_idle_seconds"));
        }
        let conn = self.conn.lock().unwrap();
        self.check_caller(auth).map_err(StoreError::Rejected)?;
        for right in ["admin", "gc", "delete"] {
            if !auth.permits(right) {
                return rej(Rejected::missing("unauthorised", right));
            }
        }

        let scope_ids: Vec<String> = {
            let mut stmt =
                conn.prepare("SELECT scope_id FROM scopes WHERE tenant IS ?1 ORDER BY scope_id")?;
            let collected = stmt
                .query_map(params![auth.tenant], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        };

        let mut report = IdleSweepReport::default();
        let min_epochs = self
            .min_auth_epoch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        for sid in scope_ids {
            // Re-read the scope and evaluate every guard inside the same
            // `BEGIN IMMEDIATE` write transaction that performs the deletion
            // so concurrent handles cannot slip a lease, handle, or pin in
            // between the guard check and removal.
            let tx = Transaction::new_unchecked(&conn, TransactionBehavior::Immediate)?;
            let Some(scope) = Self::scope_row(&tx, &sid)? else {
                continue;
            };
            if scope.tenant != auth.tenant {
                continue;
            }
            let min_epoch = min_epochs.get(&scope.scope_id).copied().unwrap_or(0);
            if auth.epoch < min_epoch {
                continue;
            }
            report.scopes_scanned += 1;

            let now = self.now();
            if Self::has_open_handles(&tx, &scope.scope_id)? || Self::has_active_lease(&scope, now)
            {
                report.scopes_skipped_active += 1;
                continue;
            }

            let last_activity = Self::scope_last_activity(&tx, &scope)?;
            let is_idle = match last_activity {
                Some(ts) => now - ts >= budget.min_idle_seconds,
                None => budget.include_empty_scopes,
            };
            if !is_idle {
                report.scopes_skipped_active += 1;
                continue;
            }

            if self.scope_has_retained_blobs(&tx, &scope, now)? {
                report.scopes_skipped_pinned += 1;
                continue;
            }

            if report.scopes_removed as usize >= budget.max_scopes {
                report.has_more = true;
                break;
            }

            let cleaned = Self::delete_scope_rows_in_tx(&tx, &scope.scope_id)?;
            tx.commit()?;
            if cleaned.cleaned {
                report.scopes_removed += 1;
                report.removed_blobs += cleaned.removed_blobs;
                report.removed_bytes += cleaned.removed_bytes;
            }
        }

        if budget.wal_checkpoint && report.scopes_removed > 0 {
            report.wal_checkpointed = self.run_wal_checkpoint_passive(&conn)?;
        }

        Ok(report)
    }

    // --------------------------------------------------------- helpers

    fn find_expired_dedup(
        &self,
        conn: &Connection,
        scope: &ScopeRow,
        now: f64,
        limit: usize,
    ) -> Result<ExpiredDedupBatch, StoreError> {
        let mut stmt = conn.prepare(
            "SELECT session, branch, idem, created_at, journal_seq
             FROM dedup WHERE scope_id=?1
             ORDER BY created_at, session, branch, idem",
        )?;
        let rows = stmt.query_map(params![scope.scope_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, f64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        let mut keys = Vec::new();
        let mut has_more = false;
        for row in rows {
            let (session, branch, idem, created_at, jseq) = row?;
            if self.dedup_expired(scope, created_at, jseq, now) {
                if keys.len() < limit {
                    keys.push((session, branch, idem));
                } else {
                    has_more = true;
                    break;
                }
            }
        }
        Ok(ExpiredDedupBatch { keys, has_more })
    }

    fn find_closed_handles(
        conn: &Connection,
        scope_id: &str,
        limit: usize,
    ) -> Result<(Vec<String>, Vec<String>, bool), StoreError> {
        let fetch_limit = (limit as i64).saturating_add(1);
        let snaps: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT snapshot_id FROM snapshots
                 WHERE scope_id=?1 AND closed=1
                 ORDER BY snapshot_id LIMIT ?2",
            )?;
            let collected = stmt
                .query_map(params![scope_id, fetch_limit], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        };
        if snaps.len() > limit {
            return Ok((snaps[..limit].to_vec(), Vec::new(), true));
        }
        let remaining = limit - snaps.len();
        let exp_fetch = (remaining as i64).saturating_add(1);
        let exports: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT export_id FROM exports
                 WHERE scope_id=?1 AND closed=1
                 ORDER BY export_id LIMIT ?2",
            )?;
            let collected = stmt
                .query_map(params![scope_id, exp_fetch], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        };
        let has_more = exports.len() > remaining;
        let exports_capped = exports[..exports.len().min(remaining)].to_vec();
        Ok((snaps, exports_capped, has_more))
    }

    fn has_open_handles(conn: &Connection, scope_id: &str) -> Result<bool, StoreError> {
        Ok(Self::open_count(conn, "snapshot", scope_id)? > 0
            || Self::open_count(conn, "export", scope_id)? > 0)
    }

    fn has_active_lease(scope: &ScopeRow, now: f64) -> bool {
        scope.lease_epoch.is_some() && scope.lease_expires.map(|exp| exp > now).unwrap_or(false)
    }

    fn scope_has_retained_blobs(
        &self,
        conn: &Connection,
        scope: &ScopeRow,
        now: f64,
    ) -> Result<bool, StoreError> {
        let empty = BTreeSet::new();
        for b in Self::scope_blobs(conn, &scope.scope_id)? {
            if !self.blob_collectable(conn, scope, &b, now, &empty)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn scope_cleanup_blocker(
        &self,
        conn: &Connection,
        scope: &ScopeRow,
        now: f64,
    ) -> Result<Option<&'static str>, StoreError> {
        if Self::has_open_handles(conn, &scope.scope_id)? {
            return Ok(Some("open_handles"));
        }
        if Self::has_active_lease(scope, now) {
            return Ok(Some("active_lease"));
        }
        if self.scope_has_retained_blobs(conn, scope, now)? {
            return Ok(Some("pinned_blobs"));
        }
        Ok(None)
    }

    fn scope_last_activity(conn: &Connection, scope: &ScopeRow) -> Result<Option<f64>, StoreError> {
        let max_commit: Option<f64> = conn
            .query_row(
                "SELECT MAX(timestamp) FROM commits WHERE scope_id=?1",
                params![scope.scope_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let max_journal: Option<f64> = conn
            .query_row(
                "SELECT MAX(timestamp) FROM journal WHERE scope_id=?1",
                params![scope.scope_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let max_blob: Option<f64> = conn
            .query_row(
                "SELECT MAX(created_at) FROM blobs WHERE scope_id=?1",
                params![scope.scope_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let max_dedup: Option<f64> = conn
            .query_row(
                "SELECT MAX(created_at) FROM dedup WHERE scope_id=?1",
                params![scope.scope_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();

        let mut latest: Option<f64> = None;
        for ts in [
            max_commit,
            max_journal,
            max_blob,
            max_dedup,
            scope.lease_expires,
        ]
        .into_iter()
        .flatten()
        {
            latest = Some(match latest {
                Some(cur) => cur.max(ts),
                None => ts,
            });
        }
        Ok(latest)
    }

    fn delete_scope_rows_in_tx(
        tx: &Transaction<'_>,
        scope_id: &str,
    ) -> Result<ScopeCleanupReport, StoreError> {
        let (removed_blobs, removed_bytes): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM blobs WHERE scope_id=?1",
            params![scope_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        tx.execute("DELETE FROM blobs WHERE scope_id=?1", params![scope_id])?;
        tx.execute(
            "DELETE FROM commit_refs WHERE scope_id=?1",
            params![scope_id],
        )?;
        tx.execute(
            "DELETE FROM source_keys WHERE scope_id=?1",
            params![scope_id],
        )?;
        let removed_commits =
            tx.execute("DELETE FROM commits WHERE scope_id=?1", params![scope_id])? as i64;
        tx.execute(
            "DELETE FROM branch_heads WHERE scope_id=?1",
            params![scope_id],
        )?;
        let removed_journal_entries =
            tx.execute("DELETE FROM journal WHERE scope_id=?1", params![scope_id])? as i64;
        let removed_dedup_rows =
            tx.execute("DELETE FROM dedup WHERE scope_id=?1", params![scope_id])? as i64;
        let removed_snaps =
            tx.execute("DELETE FROM snapshots WHERE scope_id=?1", params![scope_id])? as i64;
        let removed_exports =
            tx.execute("DELETE FROM exports WHERE scope_id=?1", params![scope_id])? as i64;
        let removed_scopes =
            tx.execute("DELETE FROM scopes WHERE scope_id=?1", params![scope_id])? as i64;

        Ok(ScopeCleanupReport {
            cleaned: removed_scopes > 0,
            removed_blobs,
            removed_bytes,
            removed_commits,
            removed_journal_entries,
            removed_dedup_rows,
            removed_handles: removed_snaps + removed_exports,
        })
    }

    fn run_wal_checkpoint_passive(&self, conn: &Connection) -> Result<bool, StoreError> {
        if self.path == ":memory:" {
            return Ok(false);
        }
        let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| r.get(0))?;
        Ok(busy == 0)
    }
}

struct ExpiredDedupBatch {
    keys: Vec<(String, String, String)>,
    has_more: bool,
}
