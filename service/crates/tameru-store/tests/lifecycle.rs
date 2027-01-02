use rusqlite::Connection;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tameru_store::{
    AuthContext, BlobPolicy, BoundedGcReport, Checkpoint, GcBudget, IdleSweepBudget,
    RetentionPolicy, ScopeKey, SqliteStore, StoreCommitRequest, StoreError,
    DEFAULT_BUSY_TIMEOUT_MS,
};

fn temp_db(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "tameru-store-{tag}-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

fn cleanup_db(path: &PathBuf) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

fn make_clock(initial: f64) -> (Arc<Mutex<f64>>, tameru_store::Clock) {
    let cell = Arc::new(Mutex::new(initial));
    let cloned = Arc::clone(&cell);
    let clock: tameru_store::Clock = Arc::new(move || *cloned.lock().unwrap());
    (cell, clock)
}

fn auth(tenant: Option<&str>, branch: &str, rights: &[&str]) -> AuthContext {
    AuthContext {
        principal: "worker-1".to_string(),
        rights: rights.iter().map(|s| s.to_string()).collect(),
        branch: branch.to_string(),
        epoch: 1,
        tenant: tenant.map(str::to_string),
    }
}

fn full_rights() -> &'static [&'static str] {
    &[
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
        "journal",
        "admin",
    ]
}

#[allow(clippy::too_many_arguments)]
fn commit_req(
    scope: &ScopeKey,
    commit_id: &str,
    idem: &str,
    parent_rev: Option<i64>,
    parent_digest: Option<&str>,
    lease_epoch: i64,
    policy_epoch: i64,
    seq: i64,
    referenced_blobs: Vec<String>,
) -> StoreCommitRequest {
    let state_digest = format!("{:064x}", seq as u64 + 1);
    let cp = Checkpoint {
        checkpoint_id: format!("cp-{commit_id}"),
        branch: scope.branch.clone(),
        state_digest,
        created_seq: seq,
        record_count: seq,
        parent: parent_digest.map(str::to_string),
        authority_floor: None,
    };
    let payload_digest = cp.payload_digest();
    StoreCommitRequest {
        commit_id: commit_id.to_string(),
        idempotency_key: idem.to_string(),
        scope: scope.clone(),
        branch: scope.branch.clone(),
        parent_revision: parent_rev,
        parent_digest: parent_digest.map(str::to_string),
        checkpoint: cp,
        payload_digest,
        lease_epoch,
        policy_epoch,
        referenced_blobs,
        is_fork: false,
        fork_parent_branch: None,
        merged_branches: Vec::new(),
    }
}

#[test]
fn busy_timeout_zero_fails_with_sqlite_busy_and_default_waits_and_succeeds() {
    let path = temp_db("busy-timeout");
    let (_t, clock) = make_clock(1_000.0);
    let store_default = SqliteStore::open(&path).expect("open default store");
    assert_eq!(
        store_default.busy_timeout(),
        Duration::from_millis(DEFAULT_BUSY_TIMEOUT_MS)
    );
    let store_zero = SqliteStore::open_with_busy_timeout(&path, clock, 16 * 1024 * 1024, 8, 4, 0)
        .expect("open zero-timeout store");
    assert_eq!(store_zero.busy_timeout(), Duration::from_millis(0));

    let scope = ScopeKey {
        tenant: Some("t1".into()),
        branch: "main".into(),
        session: "s1".into(),
    };
    let a = auth(Some("t1"), "main", full_rights());
    store_default
        .put_blob(&a, &scope, b"seed", None)
        .expect("seed blob");

    // Hold a raw SQLite write transaction for 150ms.
    let lock_acquired = Arc::new(Barrier::new(2));
    let lock_acquired_bg = Arc::clone(&lock_acquired);
    let path_bg = path.clone();
    let holder = thread::spawn(move || {
        let conn = Connection::open(&path_bg).expect("raw conn");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("begin immediate");
        lock_acquired_bg.wait();
        thread::sleep(Duration::from_millis(150));
        conn.execute_batch("COMMIT;").expect("commit");
    });

    lock_acquired.wait();
    // With busy_timeout=0, a concurrent writer fails immediately with SQLITE_BUSY.
    let zero_res = store_zero.put_blob(&a, &scope, b"fails-immediately", None);
    match zero_res {
        Err(StoreError::Io(msg)) => {
            assert!(
                msg.contains("database is locked") || msg.contains("SQLITE_BUSY"),
                "expected SQLITE_BUSY error, got: {msg}"
            );
        }
        other => panic!("expected StoreError::Io(database is locked), got {other:?}"),
    }

    // With default busy_timeout (5000ms), the concurrent writer waits for the
    // 150ms holder transaction to finish and succeeds cleanly.
    let ok_res = store_default.put_blob(&a, &scope, b"waits-and-succeeds", None);
    holder.join().expect("holder thread");
    cleanup_db(&path);

    let blob = ok_res.expect("default busy_timeout must wait and succeed");
    assert_eq!(blob.size_bytes, "waits-and-succeeds".len() as i64);
}

#[test]
fn busy_timeout_preserved_across_restart_and_updatable() {
    let path = temp_db("busy-restart");
    let (_t, clock) = make_clock(1_000.0);
    let store = SqliteStore::open_with_busy_timeout(&path, clock, 16 * 1024 * 1024, 8, 4, 2_500)
        .expect("open");
    assert_eq!(store.busy_timeout(), Duration::from_millis(2_500));

    store
        .set_busy_timeout(Duration::from_millis(7_500))
        .expect("set_busy_timeout");
    assert_eq!(store.busy_timeout(), Duration::from_millis(7_500));

    let reopened = store.restart().expect("restart");
    assert_eq!(reopened.busy_timeout(), Duration::from_millis(7_500));
    cleanup_db(&path);
}

#[test]
fn concurrent_commits_across_separate_handles_use_immediate_and_succeed() {
    let path = temp_db("concurrent-commits");
    // Initialise DB once.
    let _init = SqliteStore::open(&path).expect("init");

    let workers = 4;
    let commits_per_worker = 10;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::new();

    for w in 0..workers {
        let p = path.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let store = SqliteStore::open(&p).expect("worker open");
            let branch = format!("session-{w}");
            let scope = ScopeKey {
                tenant: Some("t1".into()),
                branch: branch.clone(),
                session: format!("s-{w}"),
            };
            let a = auth(Some("t1"), &branch, full_rights());
            let lease = store.acquire_lease(&a, &scope, 300.0).expect("lease");
            b.wait();
            let mut parent_rev = None;
            let mut parent_digest: Option<String> = None;
            for i in 0..commits_per_worker {
                let blob = store
                    .put_blob(&a, &scope, format!("w{w}-payload-{i}").as_bytes(), None)
                    .expect("put_blob");
                let req = commit_req(
                    &scope,
                    &format!("c-{w}-{i}"),
                    &format!("idem-{w}-{i}"),
                    parent_rev,
                    parent_digest.as_deref(),
                    lease.epoch,
                    1,
                    (i + 1) as i64,
                    vec![blob.ref_id],
                );
                let c = store.commit(&a, &req).expect("commit under contention");
                parent_rev = Some(c.revision);
                parent_digest = Some(c.checkpoint.state_digest.clone());
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
    cleanup_db(&path);
}

#[test]
fn gc_bounded_caps_blobs_dedup_and_closed_handles_with_has_more() {
    let path = temp_db("gc-bounded");
    let (clock_now, clock) = make_clock(1_000.0);
    let store = SqliteStore::open_with(&path, clock, 16 * 1024 * 1024, 8, 4).expect("open store");

    let scope = ScopeKey {
        tenant: Some("t1".into()),
        branch: "main".into(),
        session: "s1".into(),
    };
    let a = auth(Some("t1"), "main", full_rights());

    // Nonexistent scope: gc_bounded returns default report without allocating a scope row.
    let empty = store
        .gc_bounded(&a, &scope, &BTreeSet::new(), &GcBudget::default())
        .expect("empty gc_bounded");
    assert_eq!(empty, BoundedGcReport::default());
    assert!(!store.scope_exists(&scope).expect("scope_exists"));

    // Configure short retention/dedup/grace windows so items expire cleanly.
    let pol = RetentionPolicy {
        default_ttl_seconds: Some(10.0),
        dedup_window_seconds: 5.0,
        dedup_window_revisions: 0,
        grace_window_seconds: 5.0,
        policy_epoch: 2,
    };
    store
        .apply_retention(&a, &scope, &pol)
        .expect("apply_retention");

    // 4 collectable blobs (one tombstoned) + 1 pinned blob + 1 live_ref blob.
    let b_tomb = store
        .put_blob(&a, &scope, b"tombstoned-blob", None)
        .unwrap();
    store.delete(&a, &b_tomb.ref_id).unwrap();
    let b1 = store.put_blob(&a, &scope, b"old-blob-1", None).unwrap();
    let b2 = store.put_blob(&a, &scope, b"old-blob-2", None).unwrap();
    let b3 = store.put_blob(&a, &scope, b"old-blob-3", None).unwrap();
    let b_pinned = store
        .put_blob(
            &a,
            &scope,
            b"pinned-blob",
            Some(&BlobPolicy {
                pinned: true,
                ..BlobPolicy::default()
            }),
        )
        .unwrap();
    let b_live = store.put_blob(&a, &scope, b"live-ref-blob", None).unwrap();

    // 2 commits -> 2 dedup rows that will expire once clock advances + journal advances.
    let lease = store.acquire_lease(&a, &scope, 30.0).unwrap();
    let c1 = store
        .commit(
            &a,
            &commit_req(&scope, "c1", "k1", None, None, lease.epoch, 2, 1, vec![]),
        )
        .unwrap();
    let c2 = store
        .commit(
            &a,
            &commit_req(
                &scope,
                "c2",
                "k2",
                Some(c1.revision),
                Some(&c1.checkpoint.state_digest),
                lease.epoch,
                2,
                2,
                vec![],
            ),
        )
        .unwrap();
    let _c3 = store
        .commit(
            &a,
            &commit_req(
                &scope,
                "c3",
                "k3",
                Some(c2.revision),
                Some(&c2.checkpoint.state_digest),
                lease.epoch,
                2,
                3,
                vec![],
            ),
        )
        .unwrap();

    // 2 closed snapshots + 1 closed export + 1 open snapshot.
    let s1 = store.snapshot(&a, &scope).unwrap();
    let s2 = store.snapshot(&a, &scope).unwrap();
    let s_open = store.snapshot(&a, &scope).unwrap();
    store.close_snapshot(&a, &s1.snapshot_id).unwrap();
    store.close_snapshot(&a, &s2.snapshot_id).unwrap();
    let e1 = store.begin_export(&a, &scope).unwrap();
    store.close_export(&a, &e1).unwrap();

    // Advance clock past grace + dedup windows.
    *clock_now.lock().unwrap() = 2_000.0;

    let mut live_refs = BTreeSet::new();
    live_refs.insert(b_live.ref_id.clone());

    let small_budget = GcBudget {
        max_blobs: 2,
        max_dedup_rows: 1,
        max_closed_handles: 1,
        wal_checkpoint: true,
    };

    // Pass 1: bounded to 2 blobs, 1 dedup row, 1 closed handle.
    let r1 = store
        .gc_bounded(&a, &scope, &live_refs, &small_budget)
        .expect("pass 1");
    assert_eq!(r1.reclaimed_blobs, 2);
    assert_eq!(r1.purged_dedup_rows, 1);
    assert_eq!(r1.purged_closed_snapshots + r1.purged_closed_exports, 1);
    assert_eq!(r1.retained_roots, 2); // b_pinned + b_live
    assert!(r1.has_more);
    assert!(r1.wal_checkpointed);

    // Tombstoned blob was prioritized first and is gone.
    assert!(store.read_range(&a, &b_tomb.ref_id, 0, None, None).is_err());

    // Drain remaining bounded passes.
    let mut total_blobs = r1.reclaimed_blobs;
    let mut total_dedup = r1.purged_dedup_rows;
    let mut total_handles = r1.purged_closed_snapshots + r1.purged_closed_exports;
    let mut last = r1;
    for _ in 0..10 {
        if !last.has_more {
            break;
        }
        last = store
            .gc_bounded(&a, &scope, &live_refs, &small_budget)
            .expect("drain pass");
        total_blobs += last.reclaimed_blobs;
        total_dedup += last.purged_dedup_rows;
        total_handles += last.purged_closed_snapshots + last.purged_closed_exports;
    }
    assert!(!last.has_more);
    assert_eq!(total_blobs, 4); // b_tomb + b1 + b2 + b3
    assert_eq!(total_dedup, 2); // c1 + c2 (c3 has journal_seq == scope.journal_seq so 0 <= 0)
    assert_eq!(total_handles, 3); // s1 + s2 + e1

    // Pinned and live_refs blobs survive intact, and open snapshot survives.
    assert_eq!(
        store
            .read_range(&a, &b_pinned.ref_id, 0, None, None)
            .unwrap(),
        b"pinned-blob"
    );
    assert_eq!(
        store.read_range(&a, &b_live.ref_id, 0, None, None).unwrap(),
        b"live-ref-blob"
    );
    assert!(store.read_range(&a, &b1.ref_id, 0, None, None).is_err());
    assert!(store.read_range(&a, &b2.ref_id, 0, None, None).is_err());
    assert!(store.read_range(&a, &b3.ref_id, 0, None, None).is_err());
    assert_eq!(store.usage(&a, &scope).unwrap().open_snapshots, 1);

    // Handle IDs stay strictly monotonic after pruning closed handles + restart.
    store.close_snapshot(&a, &s_open.snapshot_id).unwrap();
    let reopened = store.restart().expect("restart");
    let s_after = reopened.snapshot(&a, &scope).unwrap();
    assert_ne!(s_after.snapshot_id, s1.snapshot_id);
    assert_ne!(s_after.snapshot_id, s2.snapshot_id);
    assert_ne!(s_after.snapshot_id, s_open.snapshot_id);

    cleanup_db(&path);
}

#[test]
fn cleanup_scope_enforces_auth_and_pin_guards_then_deletes_atomically() {
    let path = temp_db("cleanup-scope");
    let (clock_now, clock) = make_clock(1_000.0);
    let store = SqliteStore::open_with(&path, clock, 16 * 1024 * 1024, 8, 4).expect("open store");

    let scope = ScopeKey {
        tenant: Some("t1".into()),
        branch: "session-a".into(),
        session: "s1".into(),
    };
    let a = auth(Some("t1"), "session-a", full_rights());
    let no_delete = auth(Some("t1"), "session-a", &["gc"]);
    let no_gc = auth(Some("t1"), "session-a", &["delete"]);

    // Missing rights fail before touching DB.
    assert!(matches!(
        store.cleanup_scope(&no_delete, &scope),
        Err(StoreError::Rejected(ref r)) if r.reason == "unauthorised" && r.missing_right == Some("delete")
    ));
    assert!(matches!(
        store.cleanup_scope(&no_gc, &scope),
        Err(StoreError::Rejected(ref r)) if r.reason == "unauthorised" && r.missing_right == Some("gc")
    ));
    assert!(!store.scope_exists(&scope).unwrap());

    // Nonexistent scope returns cleaned: false without creating a row.
    let res = store.cleanup_scope(&a, &scope).unwrap();
    assert!(!res.cleaned);
    assert!(!store.scope_exists(&scope).unwrap());

    // Populate scope with an active lease, an open snapshot, and a blob.
    let lease = store.acquire_lease(&a, &scope, 30.0).unwrap();
    let blob = store.put_blob(&a, &scope, b"session-data", None).unwrap();
    let snap = store.snapshot(&a, &scope).unwrap();
    store
        .commit(
            &a,
            &commit_req(&scope, "c1", "k1", None, None, lease.epoch, 1, 1, vec![]),
        )
        .unwrap();

    // Guard 1: open snapshot blocks cleanup.
    assert!(matches!(
        store.cleanup_scope(&a, &scope),
        Err(StoreError::Rejected(ref r)) if r.reason == "pinned" && r.detail == "open_handles"
    ));
    store.close_snapshot(&a, &snap.snapshot_id).unwrap();

    // Guard 2: active lease blocks cleanup.
    assert!(matches!(
        store.cleanup_scope(&a, &scope),
        Err(StoreError::Rejected(ref r)) if r.reason == "pinned" && r.detail == "active_lease"
    ));

    // Expire lease (30s) while blob is still inside default grace window (60s).
    *clock_now.lock().unwrap() = 1_040.0;
    // Guard 3: blob still in grace window blocks cleanup.
    assert!(matches!(
        store.cleanup_scope(&a, &scope),
        Err(StoreError::Rejected(ref r)) if r.reason == "pinned" && r.detail == "pinned_blobs"
    ));

    // Advance past grace window (60s): cleanup now succeeds atomically.
    *clock_now.lock().unwrap() = 1_100.0;
    let report = store.cleanup_scope(&a, &scope).expect("cleanup_scope");
    assert!(report.cleaned);
    assert_eq!(report.removed_blobs, 1);
    assert_eq!(report.removed_bytes, blob.size_bytes);
    assert_eq!(report.removed_commits, 1);
    assert_eq!(report.removed_journal_entries, 1);
    assert_eq!(report.removed_dedup_rows, 1);
    assert_eq!(report.removed_handles, 1);
    assert!(!store.scope_exists(&scope).unwrap());

    cleanup_db(&path);
}

#[test]
fn sweep_idle_scopes_respects_tenant_isolation_idle_age_pins_and_budget() {
    let path = temp_db("sweep-idle");
    let (clock_now, clock) = make_clock(1_000.0);
    let store = SqliteStore::open_with(&path, clock, 16 * 1024 * 1024, 8, 4).expect("open store");

    let mk_scope = |tenant: &str, branch: &str| ScopeKey {
        tenant: Some(tenant.into()),
        branch: branch.into(),
        session: branch.into(),
    };

    // 3 idle eligible scopes in tenant-a.
    let a_idle_1 = mk_scope("tenant-a", "idle-1");
    let a_idle_2 = mk_scope("tenant-a", "idle-2");
    let a_idle_3 = mk_scope("tenant-a", "idle-3");
    for s in [&a_idle_1, &a_idle_2, &a_idle_3] {
        let au = auth(Some("tenant-a"), &s.branch, full_rights());
        store.put_blob(&au, s, b"old-payload", None).unwrap();
    }

    // 1 pinned (legal_hold) scope in tenant-a.
    let a_pinned = mk_scope("tenant-a", "pinned");
    {
        let au = auth(Some("tenant-a"), "pinned", full_rights());
        store
            .put_blob(
                &au,
                &a_pinned,
                b"hold-me",
                Some(&BlobPolicy {
                    legal_hold: true,
                    ..BlobPolicy::default()
                }),
            )
            .unwrap();
    }

    // 1 idle eligible scope in tenant-b (must NEVER be touched by tenant-a admin).
    let b_idle = mk_scope("tenant-b", "idle-b");
    {
        let au = auth(Some("tenant-b"), "idle-b", full_rights());
        store.put_blob(&au, &b_idle, b"other-tenant", None).unwrap();
    }

    // Advance time to t=2000 and create 1 recent active scope in tenant-a.
    *clock_now.lock().unwrap() = 2_000.0;
    let a_recent = mk_scope("tenant-a", "recent");
    {
        let au = auth(Some("tenant-a"), "recent", full_rights());
        store
            .put_blob(&au, &a_recent, b"fresh-payload", None)
            .unwrap();
    }

    // Advance slightly to t=2010: idle-* scopes are 1010s old (> 500s),
    // while `recent` is only 10s old (< 500s).
    *clock_now.lock().unwrap() = 2_010.0;

    let tenant_a_admin = auth(Some("tenant-a"), "main", &["admin", "gc", "delete"]);
    let non_admin = auth(Some("tenant-a"), "main", &["gc", "delete"]);

    // Non-admin rejected.
    assert!(matches!(
        store.sweep_idle_scopes(&non_admin, &IdleSweepBudget::default()),
        Err(StoreError::Rejected(ref r)) if r.reason == "unauthorised" && r.missing_right == Some("admin")
    ));

    // Invalid min_idle_seconds rejected.
    assert!(matches!(
        store.sweep_idle_scopes(
            &tenant_a_admin,
            &IdleSweepBudget {
                min_idle_seconds: f64::NAN,
                ..IdleSweepBudget::default()
            }
        ),
        Err(StoreError::Rejected(ref r)) if r.reason == "malformed" && r.detail == "bad_idle_seconds"
    ));

    // Bounded pass 1: max_scopes = 2.
    let budget = IdleSweepBudget {
        min_idle_seconds: 500.0,
        max_scopes: 2,
        include_empty_scopes: true,
        wal_checkpoint: true,
    };
    let r1 = store
        .sweep_idle_scopes(&tenant_a_admin, &budget)
        .expect("sweep pass 1");
    assert_eq!(r1.scopes_removed, 2);
    assert!(r1.has_more);
    assert!(r1.wal_checkpointed);

    // Bounded pass 2: drains the 3rd idle scope in tenant-a.
    let r2 = store
        .sweep_idle_scopes(&tenant_a_admin, &budget)
        .expect("sweep pass 2");
    assert_eq!(r2.scopes_removed, 1);
    assert_eq!(r2.scopes_skipped_active, 1); // a_recent
    assert_eq!(r2.scopes_skipped_pinned, 1); // a_pinned
    assert!(!r2.has_more);

    // Verify final state:
    assert!(!store.scope_exists(&a_idle_1).unwrap());
    assert!(!store.scope_exists(&a_idle_2).unwrap());
    assert!(!store.scope_exists(&a_idle_3).unwrap());
    assert!(store.scope_exists(&a_pinned).unwrap());
    assert!(store.scope_exists(&a_recent).unwrap());
    assert!(store.scope_exists(&b_idle).unwrap());

    cleanup_db(&path);
}

#[test]
fn cleanup_scope_blocks_when_concurrent_handle_acquires_lease_before_write_lock() {
    let path = temp_db("cleanup-concurrent-lease");
    let (clock_now, clock) = make_clock(1_000.0);
    let store_setup =
        SqliteStore::open_with(&path, clock.clone(), 16 * 1024 * 1024, 8, 4).expect("open setup");
    let store_cleanup =
        SqliteStore::open_with(&path, clock, 16 * 1024 * 1024, 8, 4).expect("open cleanup");

    let scope = ScopeKey {
        tenant: Some("tenant-a".into()),
        branch: "main".into(),
        session: "s-race".into(),
    };
    let a = auth(Some("tenant-a"), "main", full_rights());
    let blob = store_setup
        .put_blob(&a, &scope, b"survive-if-leased", None)
        .unwrap();

    // Advance past the default grace window so the scope is initially eligible
    // for cleanup.
    *clock_now.lock().unwrap() = 1_100.0;

    // Second SQLite handle holds the write lock BEFORE `cleanup_scope` starts.
    // Under a TOCTOU implementation (guards outside `BEGIN IMMEDIATE`),
    // `cleanup_scope` would read stale state (no lease), block on the delete
    // transaction, and delete the newly acquired lease once we commit.
    let blocker = Connection::open(&path).expect("open blocker");
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let scope_bg = scope.clone();
    let auth_bg = a.clone();
    let started = Arc::new(Barrier::new(2));
    let started_bg = Arc::clone(&started);
    let handle = thread::spawn(move || {
        started_bg.wait();
        store_cleanup.cleanup_scope(&auth_bg, &scope_bg)
    });

    started.wait();
    // Give `cleanup_scope` time to reach `BEGIN IMMEDIATE` and wait on the
    // write lock.
    thread::sleep(Duration::from_millis(80));

    // Commit a fresh active lease from the blocking handle before releasing
    // the write lock.
    blocker
        .execute(
            "UPDATE scopes SET lease_holder='worker-2', lease_epoch=1,
             lease_expires=1200.0, lease_counter=1 WHERE scope_id=?1",
            rusqlite::params![scope.scope_id()],
        )
        .unwrap();
    blocker.execute_batch("COMMIT;").unwrap();

    let res = handle.join().expect("cleanup thread");
    assert!(
        matches!(
            res,
            Err(StoreError::Rejected(ref r)) if r.reason == "pinned" && r.detail == "active_lease"
        ),
        "cleanup_scope must observe the concurrently committed lease and refuse, got {res:?}"
    );
    assert!(store_setup.scope_exists(&scope).unwrap());
    assert_eq!(
        store_setup
            .read_range(&a, &blob.ref_id, 0, None, None)
            .unwrap(),
        b"survive-if-leased"
    );

    cleanup_db(&path);
}

#[test]
fn gc_bounded_and_gc_preserve_blob_pinned_by_concurrent_snapshot_before_write_lock() {
    let path = temp_db("gc-concurrent-snapshot");
    let (clock_now, clock) = make_clock(1_000.0);
    let store_setup =
        SqliteStore::open_with(&path, clock.clone(), 16 * 1024 * 1024, 8, 4).expect("open setup");
    let store_gc =
        SqliteStore::open_with(&path, clock, 16 * 1024 * 1024, 8, 4).expect("open gc handle");

    let scope = ScopeKey {
        tenant: Some("tenant-a".into()),
        branch: "main".into(),
        session: "s-gc-race".into(),
    };
    let a = auth(Some("tenant-a"), "main", full_rights());
    let b1 = store_setup
        .put_blob(&a, &scope, b"pinned-for-gc-bounded", None)
        .unwrap();
    let b2 = store_setup
        .put_blob(&a, &scope, b"pinned-for-gc", None)
        .unwrap();

    // Advance past the grace window so both blobs are initially collectable.
    *clock_now.lock().unwrap() = 1_100.0;

    // 1. Race against `gc_bounded`: blocker holds `BEGIN IMMEDIATE`, then
    //    inserts an open snapshot pinning `b1` and commits.
    let blocker = Connection::open(&path).expect("open blocker");
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let scope_bg = scope.clone();
    let auth_bg = a.clone();
    let b2_live = b2.ref_id.clone();
    let started = Arc::new(Barrier::new(2));
    let started_bg = Arc::clone(&started);
    let store_gc = Arc::new(store_gc);
    let store_gc_bg = Arc::clone(&store_gc);
    let handle = thread::spawn(move || {
        let mut live = BTreeSet::new();
        live.insert(b2_live);
        started_bg.wait();
        store_gc_bg.gc_bounded(&auth_bg, &scope_bg, &live, &GcBudget::default())
    });

    started.wait();
    thread::sleep(Duration::from_millis(80));

    let pinned_b1 = serde_json::to_string(&vec![&b1.ref_id]).unwrap();
    blocker
        .execute(
            "INSERT INTO snapshots(snapshot_id, scope_id, tenant, branch, revision,
                                   pinned_refs, closed, opener)
             VALUES('snap-race-1', ?1, 'tenant-a', 'main', 0, ?2, 0, 'u1')",
            rusqlite::params![scope.scope_id(), pinned_b1],
        )
        .unwrap();
    blocker.execute_batch("COMMIT;").unwrap();

    let report = handle.join().expect("gc_bounded thread").unwrap();
    assert_eq!(report.reclaimed_blobs, 0);
    assert_eq!(report.retained_roots, 2);
    assert_eq!(
        store_setup
            .read_range(&a, &b1.ref_id, 0, None, None)
            .unwrap(),
        b"pinned-for-gc-bounded"
    );

    // 2. Race against `gc()`: blocker holds `BEGIN IMMEDIATE`, then inserts an
    //    open snapshot pinning `b2` and commits.
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let scope_bg2 = scope.clone();
    let auth_bg2 = a.clone();
    let started2 = Arc::new(Barrier::new(2));
    let started_bg2 = Arc::clone(&started2);
    let store_gc_bg2 = Arc::clone(&store_gc);
    let handle2 = thread::spawn(move || {
        started_bg2.wait();
        store_gc_bg2.gc(&auth_bg2, &scope_bg2, &BTreeSet::new())
    });

    started2.wait();
    thread::sleep(Duration::from_millis(80));

    let pinned_b2 = serde_json::to_string(&vec![&b2.ref_id]).unwrap();
    blocker
        .execute(
            "INSERT INTO snapshots(snapshot_id, scope_id, tenant, branch, revision,
                                   pinned_refs, closed, opener)
             VALUES('snap-race-2', ?1, 'tenant-a', 'main', 0, ?2, 0, 'u1')",
            rusqlite::params![scope.scope_id(), pinned_b2],
        )
        .unwrap();
    blocker.execute_batch("COMMIT;").unwrap();

    let gc_report = handle2.join().expect("gc thread").unwrap();
    assert_eq!(gc_report.reclaimed_blobs, 0);
    assert_eq!(gc_report.retained_roots, 2);
    assert_eq!(
        store_setup
            .read_range(&a, &b2.ref_id, 0, None, None)
            .unwrap(),
        b"pinned-for-gc"
    );

    cleanup_db(&path);
}

#[test]
fn sweep_idle_scopes_skips_scope_opened_by_concurrent_snapshot_before_write_lock() {
    let path = temp_db("sweep-concurrent-snapshot");
    let (clock_now, clock) = make_clock(1_000.0);
    let store_setup =
        SqliteStore::open_with(&path, clock.clone(), 16 * 1024 * 1024, 8, 4).expect("open setup");
    let store_sweep =
        SqliteStore::open_with(&path, clock, 16 * 1024 * 1024, 8, 4).expect("open sweep handle");

    let scope = ScopeKey {
        tenant: Some("tenant-a".into()),
        branch: "main".into(),
        session: "s-sweep-race".into(),
    };
    let a = auth(Some("tenant-a"), "main", full_rights());
    let blob = store_setup
        .put_blob(&a, &scope, b"survive-sweep-if-snapshotted", None)
        .unwrap();

    // Advance well past grace and idle thresholds so the scope is initially
    // eligible for sweeping.
    *clock_now.lock().unwrap() = 2_000.0;

    let blocker = Connection::open(&path).expect("open blocker");
    blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let admin = auth(Some("tenant-a"), "main", &["admin", "gc", "delete"]);
    let budget = IdleSweepBudget {
        min_idle_seconds: 500.0,
        max_scopes: 10,
        include_empty_scopes: true,
        wal_checkpoint: false,
    };

    let started = Arc::new(Barrier::new(2));
    let started_bg = Arc::clone(&started);
    let handle = thread::spawn(move || {
        started_bg.wait();
        store_sweep.sweep_idle_scopes(&admin, &budget)
    });

    started.wait();
    thread::sleep(Duration::from_millis(80));

    // Open a snapshot on the scope inside the blocking write transaction.
    blocker
        .execute(
            "INSERT INTO snapshots(snapshot_id, scope_id, tenant, branch, revision,
                                   pinned_refs, closed, opener)
             VALUES('snap-sweep-race', ?1, 'tenant-a', 'main', 0, '[]', 0, 'u1')",
            rusqlite::params![scope.scope_id()],
        )
        .unwrap();
    blocker.execute_batch("COMMIT;").unwrap();

    let report = handle.join().expect("sweep thread").unwrap();
    assert_eq!(report.scopes_removed, 0);
    assert_eq!(report.scopes_skipped_active, 1);
    assert!(store_setup.scope_exists(&scope).unwrap());
    assert_eq!(
        store_setup
            .read_range(&a, &blob.ref_id, 0, None, None)
            .unwrap(),
        b"survive-sweep-if-snapshotted"
    );

    cleanup_db(&path);
}
