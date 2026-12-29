//! Pool smoke test — requires the real v2 engine. Uses
//! `TAMERU_ENGINE_SRC` when set, else probes the unified repo's `src/`
//! next to `service/`, then a sibling `../Tameru/src` checkout (the
//! standalone layout). Skips when none exists.

use std::path::PathBuf;
use std::time::Duration;
use tameru_workers::{
    compute_bundle_digest, CommittedOp, OpKind, Pool, PoolError, SessionIdentity, SessionTip,
    WorkerConfig,
};

fn repo_root() -> PathBuf {
    // Canonicalize so `..` components resolve: parent() is lexical and
    // would otherwise land inside crates/ instead of the worktree root.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))
}

fn engine_src() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("TAMERU_ENGINE_SRC") {
        let p = PathBuf::from(p);
        if p.is_dir() {
            return Some(p);
        }
    }
    // Unified repo: <root>/src next to service/. Standalone layout: a
    // sibling <parent>/Tameru/src checkout. Either is accepted only when
    // it actually carries the v4 protocol (older engine checkouts are
    // skipped, not misused).
    let root = repo_root();
    let parent = root.parent()?;
    [parent.join("src"), parent.join("Tameru/src")]
        .into_iter()
        .find(|p| p.join("tameru/protocol/v4.py").is_file())
}

fn config() -> WorkerConfig {
    let src = engine_src().expect("engine src");
    WorkerConfig {
        python: PathBuf::from(std::env::var("TAMERU_PYTHON").unwrap_or_else(|_| "python".into())),
        run_worker: repo_root().join("python/run_worker.py"),
        engine_src: src,
        expected_bundle_digest: String::new(),
        request_timeout: Duration::from_secs(30),
        handshake_timeout: Duration::from_secs(60),
        max_workers_per_tenant: 2,
        max_workers_total: 4,
        max_inflight: 8,
        ..WorkerConfig::default()
    }
}

#[tokio::test]
async fn ping_and_compress_roundtrip() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    };
    eprintln!("before Pool::new");
    let pool = Pool::new(config()).expect("pool");
    eprintln!("after Pool::new");
    let digest = compute_bundle_digest(&pool_cfg_src()).unwrap();
    assert_eq!(pool.bundle_digest(), digest);
    eprintln!("digest ok");

    // ping
    let frame = br#"{"id":"p1","op":"ping","protocol":4}"#.to_vec();
    let reply = pool.call("tenant-a", &frame, None).await.unwrap();
    let text = String::from_utf8_lossy(&reply);
    assert!(text.contains("\"pong\":true"), "{text}");

    // compress v4 with correlation echo
    let req = serde_json::json!({
        "id": "c1", "op": "compress", "protocol": 4,
        "text": "alpha beta gamma. ".repeat(500),
        "query": "alpha",
        "correlation_id": "corr-1",
    });
    let frame = serde_json::to_vec(&req).unwrap();
    let reply = pool.call("tenant-a", &frame, Some("sess-1")).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["correlation_id"], "corr-1");
    assert!(v["text"].is_string());

    // session switch triggers reset then works
    let reply = pool.call("tenant-a", &frame, Some("sess-2")).await.unwrap();
    assert!(String::from_utf8_lossy(&reply).contains("\"ok\":true"));

    pool.shutdown().await;
}

#[tokio::test]
async fn tenant_isolation_and_env_scrub() {
    if engine_src().is_none() {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    }
    // Plant a canary secret in OUR environment — the worker must never
    // inherit it (spawn env is scrubbed).
    std::env::set_var("OPENAI_API_KEY", "sk-test-canary-not-real");
    let mut cfg = config();
    cfg.enable_canary = true;
    let pool = Pool::new(cfg).expect("pool");

    let frame = |id: &str| {
        serde_json::to_vec(&serde_json::json!({
            "id": id, "op": "ping", "protocol": 4,
        }))
        .unwrap()
    };
    pool.call("tenant-a", &frame("a1"), None).await.unwrap();
    pool.call("tenant-b", &frame("b1"), None).await.unwrap();

    // Distinct tenants → distinct worker processes.
    let pa = pool.worker_pid("tenant-a").expect("pid a");
    let pb = pool.worker_pid("tenant-b").expect("pid b");
    assert_ne!(pa, pb, "tenants must not share a worker process");

    // Env canary: worker reports presence flags only; all must be false.
    let canary = serde_json::to_vec(&serde_json::json!({
        "id": "c1", "op": "canary", "protocol": 4, "probe": "env",
    }))
    .unwrap();
    let reply = pool.call("tenant-a", &canary, None).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(v["ok"], true);
    let flags = &v["flags"];
    for key in ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "TAVILY_API_KEY"] {
        assert_eq!(flags[key], false, "{key} leaked into worker env");
    }

    std::env::remove_var("OPENAI_API_KEY");
    pool.shutdown().await;
}

#[tokio::test]
async fn canary_is_disabled_by_default() {
    if engine_src().is_none() {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    }
    let pool = Pool::new(config()).expect("pool");

    let caps = br#"{"id":"cap1","op":"capabilities","protocol":4}"#.to_vec();
    let reply = pool.call("tenant-a", &caps, None).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(v["ok"], true);
    let ops = v["supported_ops"].as_array().expect("supported_ops array");
    assert!(
        !ops.iter().any(|op| op.as_str() == Some("canary")),
        "canary must not be advertised by default"
    );

    let canary = serde_json::to_vec(&serde_json::json!({
        "id": "c-denied", "op": "canary", "protocol": 4, "probe": "env",
    }))
    .unwrap();
    let reply = pool.call("tenant-a", &canary, None).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"], "unknown_kind");

    pool.shutdown().await;
}

#[tokio::test]
async fn replay_screen_mismatch_returns_worker_untouched() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    };
    let pool = Pool::new(config()).expect("pool");
    let cfg = serde_json::json!({
        "tenant": "tenant-scr",
        "branch": "main",
        "session_id": "sess-scr",
        "principal": "tester",
        "rights": ["blob_write", "commit"],
        "epoch": 1,
        "policy": {
            "strategy": "extract",
            "budget_tokens": 200000,
            "pin_count": 0,
            "policy_epoch": 1,
            "workspace_fingerprint": "",
        },
    });
    let identity = SessionIdentity::new("tenant-scr", "main", "sess-scr", &cfg);
    let ping = br#"{"id":"p1","op":"ping","protocol":4}"#.to_vec();

    // Warm the session binding with an empty durable log.
    pool.call_scoped_session(
        "tenant-scr",
        &identity,
        &ping,
        &cfg,
        None,
        || Ok(Vec::new()),
    )
    .await
    .expect("warm-up call");
    let pid_before = pool.worker_pid("tenant-scr").expect("pid before");

    // A committed op written under a different secret screen can never
    // replay: the pool must refuse BEFORE any frame reaches the worker,
    // hand the slot back untouched, and record no poison strike — so
    // the same request keeps refusing deterministically. tip=None keeps
    // every call on the cold path so the loader supplies the stale op.
    let stale = CommittedOp {
        kind: OpKind::Commit,
        revision: 1,
        state_digest: "0".repeat(64),
        session_config: cfg.clone(),
        frame: ping.clone(),
        screen_version: Some(u64::MAX),
    };
    for _ in 0..2 {
        let err = pool
            .call_scoped_session("tenant-scr", &identity, &ping, &cfg, None, || {
                Ok(vec![stale.clone()])
            })
            .await
            .expect_err("screen mismatch must refuse");
        match err {
            PoolError::ProtocolViolation(m) => assert_eq!(m, "replay_screen_version"),
            other => panic!("expected replay_screen_version, got {other}"),
        }
    }
    assert_eq!(
        pool.worker_pid("tenant-scr"),
        Some(pid_before),
        "refused worker must return to the pool, not be killed"
    );

    // The binding still serves: the refusals left the slot — and its
    // in-memory session state — untouched.
    pool.call_scoped_session(
        "tenant-scr",
        &identity,
        &ping,
        &cfg,
        None,
        || Ok(Vec::new()),
    )
    .await
    .expect("worker still serves after refusal");
    pool.shutdown().await;
}

fn pool_cfg_src() -> PathBuf {
    engine_src().unwrap()
}

#[tokio::test]
async fn relative_paths_resolve_before_spawn() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    };
    // Cargo runs tests with cwd = this crate's dir
    // (service/crates/tameru-workers): ../../python/run_worker.py and
    // ../../../src are stable relative paths to the in-repo files. The
    // pool must absolutize them BEFORE workers get their empty temp CWD.
    let cfg = WorkerConfig {
        python: PathBuf::from(std::env::var("TAMERU_PYTHON").unwrap_or_else(|_| "python".into())),
        run_worker: PathBuf::from("../../python/run_worker.py"),
        engine_src: PathBuf::from("../../../src"),
        request_timeout: Duration::from_secs(30),
        handshake_timeout: Duration::from_secs(60),
        ..WorkerConfig::default()
    };
    let pool = Pool::new(cfg).expect("pool");

    let ping = br#"{"id":"p1","op":"ping","protocol":4}"#.to_vec();
    let reply = pool.call("tenant-rel", &ping, None).await.unwrap();
    assert!(String::from_utf8_lossy(&reply).contains("\"pong\":true"));

    let req = serde_json::json!({
        "id": "c1", "op": "compress", "protocol": 4,
        "text": "alpha beta gamma. ".repeat(100),
        "query": "alpha",
    });
    let frame = serde_json::to_vec(&req).unwrap();
    let reply = pool
        .call("tenant-rel", &frame, Some("sess-rel"))
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(v["ok"], true, "{v}");

    pool.shutdown().await;
}

#[tokio::test]
async fn cross_tenant_eviction_under_global_cap() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    };
    let mut cfg = config();
    cfg.max_workers_total = 2;
    cfg.max_workers_per_tenant = 4;
    let pool = Pool::new(cfg).expect("pool");

    let ping = |id: &str| {
        serde_json::to_vec(&serde_json::json!({
            "id": id, "op": "ping", "protocol": 4,
        }))
        .unwrap()
    };
    // t1 + t2 fill the global cap; t3 must evict an idle foreign-tenant
    // worker rather than queue forever.
    pool.call("t1", &ping("a"), None).await.unwrap();
    pool.call("t2", &ping("b"), None).await.unwrap();
    let pa = pool.worker_pid("t1").expect("pid t1");
    let pb = pool.worker_pid("t2").expect("pid t2");

    let reply = pool.call("t3", &ping("c"), None).await.unwrap();
    assert!(String::from_utf8_lossy(&reply).contains("\"pong\":true"));
    let pc = pool.worker_pid("t3").expect("pid t3");
    assert_ne!(pc, pa, "t3 reused an evicted slot's pid");
    assert_ne!(pc, pb, "t3 reused an evicted slot's pid");

    // Eviction destroyed a live worker, not just bypassed it: t1's next
    // call must spawn a fresh process (new pid), never resurrect the
    // evicted one — foreign-tenant state is never reused.
    pool.call("t1", &ping("d"), None).await.unwrap();
    let pa2 = pool.worker_pid("t1").expect("pid t1 respawn");
    assert_ne!(pa2, pa, "evicted t1 worker must not come back");

    pool.shutdown().await;
}

#[tokio::test]
async fn rehydrate_replays_logged_step_without_reply_cap() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    };
    let pool = Pool::new(config()).expect("pool");
    let session_config = serde_json::json!({
        "tenant": "t1", "branch": "main", "session_id": "sess-replay",
        "principal": "alice",
        "rights": ["read", "blob_write", "commit", "lease",
                   "journal", "restore", "write"],
        "epoch": 1,
        "policy": {
            "strategy": "extract", "budget_tokens": 2_000_000,
            "pin_count": 0, "policy_epoch": 1,
            "workspace_fingerprint": "",
        },
    });
    let identity = SessionIdentity::new("t1", "main", "sess-replay", &session_config);
    // A step logged BEFORE the reply cap existed: its projection can
    // never fit the live wire budget, but replay must still re-pin the
    // evidence and receipt — only live traffic is refused.
    let original = "😀".repeat(174_000);
    let step_obj = serde_json::json!({
        "id": "hist-step", "op": "step", "protocol": 4,
        "event_kind": "optional", "cache_state": "unknown",
        "lossy_compress": true, "original_input": original, "query": "x",
    });
    let committed = vec![CommittedOp {
        kind: OpKind::Step,
        revision: 0,
        // genesis head digest for a still-empty durable log
        state_digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_string(),
        session_config: session_config.clone(),
        frame: serde_json::to_vec(&step_obj).unwrap(),
        // matches run_worker._SCREEN_VERSION — a bump refuses replay of
        // old screens by design, and this test must move with it
        screen_version: Some(1),
    }];
    // Live frame after rehydration: receipts prove the replayed step
    // receipted on the real worker boundary.
    let receipts_frame = serde_json::to_vec(&serde_json::json!({
        "id": "rcpt", "op": "receipts", "protocol": 4,
    }))
    .unwrap();
    let reply = pool
        .call_scoped_session(
            "t1",
            &identity,
            &receipts_frame,
            &session_config,
            None,
            || Ok(committed.clone()),
        )
        .await
        .expect("receipts after rehydrate");
    let v: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert!(
        v["receipts"].as_array().is_some_and(|r| !r.is_empty()),
        "{v}"
    );

    // The identical step sent LIVE is refused by the reply cap.
    let live_frame = serde_json::to_vec(&step_obj).unwrap();
    let reply = pool
        .call_scoped_session("t1", &identity, &live_frame, &session_config, None, || {
            Ok(committed.clone())
        })
        .await
        .expect("live oversize step reply");
    let v: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["error"], "projection_too_large", "{v}");
    pool.shutdown().await;
}

/// Shared fixture: one committed step op + the tip a `svc-oplog/3`
/// head checkpoint would report for it (count 1, genesis head digest).
fn warm_fixture() -> (
    serde_json::Value,
    SessionIdentity,
    Vec<CommittedOp>,
    SessionTip,
) {
    let session_config = serde_json::json!({
        "tenant": "t1", "branch": "main", "session_id": "sess-warm",
        "principal": "alice",
        "rights": ["read", "blob_write", "commit", "lease",
                   "journal", "restore", "write"],
        "epoch": 1,
        "policy": {
            "strategy": "extract", "budget_tokens": 2_000_000,
            "pin_count": 0, "policy_epoch": 1,
            "workspace_fingerprint": "",
        },
    });
    let identity = SessionIdentity::new("t1", "main", "sess-warm", &session_config);
    let genesis = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let committed = vec![CommittedOp {
        kind: OpKind::Step,
        revision: 0,
        state_digest: genesis.to_string(),
        session_config: session_config.clone(),
        frame: serde_json::to_vec(&serde_json::json!({
            "id": "hist-step", "op": "step", "protocol": 4,
            "event_kind": "optional", "cache_state": "unknown",
            "lossy_compress": true, "original_input": "warm probe",
            "query": "x",
        }))
        .unwrap(),
        // matches run_worker._SCREEN_VERSION — a bump refuses replay of
        // old screens by design, and this test must move with it
        screen_version: Some(1),
    }];
    let tip = SessionTip {
        count: 1,
        state_digest: genesis.to_string(),
        revision: 0,
    };
    (session_config, identity, committed, tip)
}

#[tokio::test]
async fn warm_call_never_loads_oplog() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    };
    let pool = Pool::new(config()).expect("pool");
    let (session_config, identity, committed, tip) = warm_fixture();
    let receipts_frame = serde_json::to_vec(&serde_json::json!({
        "id": "rcpt", "op": "receipts", "protocol": 4,
    }))
    .unwrap();

    // Cold call: worker unbound → loader runs, chain replays, tip
    // verifies against the loaded head.
    let reply = pool
        .call_scoped_session(
            "t1",
            &identity,
            &receipts_frame,
            &session_config,
            Some(&tip),
            || Ok(committed.clone()),
        )
        .await
        .expect("cold call");
    assert!(String::from_utf8_lossy(&reply).contains("\"ok\":true"));

    // Warm call: binding already matches the tip — the loader MUST NOT
    // run. It returns Err so any invocation fails the call loudly.
    let reply = pool
        .call_scoped_session(
            "t1",
            &identity,
            &receipts_frame,
            &session_config,
            Some(&tip),
            || -> Result<Vec<CommittedOp>, String> {
                Err("oplog must not load on a warm call".to_string())
            },
        )
        .await
        .expect("warm call");
    assert!(String::from_utf8_lossy(&reply).contains("\"ok\":true"));

    pool.shutdown().await;
}

#[tokio::test]
async fn oplog_tip_mismatch_and_load_failure_fail_closed() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    };
    let pool = Pool::new(config()).expect("pool");
    let (session_config, identity, committed, _tip) = warm_fixture();
    let receipts_frame = serde_json::to_vec(&serde_json::json!({
        "id": "rcpt", "op": "receipts", "protocol": 4,
    }))
    .unwrap();

    // Tip claims two ops / a different head digest than the loaded log
    // reproduces → fail closed, never rehydrate an unknown head.
    let bad_tip = SessionTip {
        count: 2,
        state_digest: "00".repeat(32),
        revision: 0,
    };
    let err = pool
        .call_scoped_session(
            "t1",
            &identity,
            &receipts_frame,
            &session_config,
            Some(&bad_tip),
            || Ok(committed.clone()),
        )
        .await
        .expect_err("tip mismatch must fail closed");
    assert!(
        matches!(err, tameru_workers::PoolError::ProtocolViolation(_)),
        "{err:?}"
    );

    // A loader failure on the cold path is LogUnavailable, not a
    // silent empty rehydrate.
    let err = pool
        .call_scoped_session(
            "t1",
            &identity,
            &receipts_frame,
            &session_config,
            None,
            || -> Result<Vec<CommittedOp>, String> { Err("store down".to_string()) },
        )
        .await
        .expect_err("load failure must fail closed");
    assert!(
        matches!(err, tameru_workers::PoolError::LogUnavailable),
        "{err:?}"
    );

    pool.shutdown().await;
}

#[tokio::test]
async fn pre_send_failures_return_slot_without_poison() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    };
    let mut cfg = config();
    cfg.poison_kills = 2;
    let pool = Pool::new(cfg).expect("pool");
    let (session_config, identity, committed, _tip) = warm_fixture();
    let receipts_frame = serde_json::to_vec(&serde_json::json!({
        "id": "rcpt", "op": "receipts", "protocol": 4,
    }))
    .unwrap();

    // The op-log load and the tip check run before the first byte
    // reaches the worker: failing them poison_kills+1 times must NOT
    // kill the worker or accrue poison strikes against the payload.
    for _ in 0..3 {
        let err = pool
            .call_scoped_session(
                "t1",
                &identity,
                &receipts_frame,
                &session_config,
                None,
                || -> Result<Vec<CommittedOp>, String> { Err("store down".to_string()) },
            )
            .await
            .expect_err("load failure must fail closed");
        assert!(
            matches!(err, tameru_workers::PoolError::LogUnavailable),
            "{err:?}"
        );
    }
    let bad_tip = SessionTip {
        count: 2,
        state_digest: "00".repeat(32),
        revision: 0,
    };
    for _ in 0..3 {
        let err = pool
            .call_scoped_session(
                "t1",
                &identity,
                &receipts_frame,
                &session_config,
                Some(&bad_tip),
                || Ok(committed.clone()),
            )
            .await
            .expect_err("tip mismatch must fail closed");
        assert!(
            matches!(err, tameru_workers::PoolError::ProtocolViolation(_)),
            "{err:?}"
        );
    }
    assert_eq!(
        pool.poison_entries(),
        0,
        "pre-send failures record no poison"
    );
    let spawns = pool.spawn_times().len();
    assert_eq!(spawns, 1, "one worker spawned, none killed");

    // The store recovers: the SAME payload is served, still by the
    // same single worker.
    let reply = pool
        .call_scoped_session(
            "t1",
            &identity,
            &receipts_frame,
            &session_config,
            None,
            || Ok(committed.clone()),
        )
        .await
        .expect("recovered loader serves the payload");
    assert!(String::from_utf8_lossy(&reply).contains("\"ok\":true"));
    assert_eq!(
        pool.spawn_times().len(),
        spawns,
        "no respawn after recovery"
    );
    assert_eq!(pool.poison_entries(), 0);

    pool.shutdown().await;
}

#[tokio::test]
async fn multiline_frame_smuggling_rejected_without_killing_worker() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src (set TAMERU_ENGINE_SRC)");
        return;
    };
    let pool = Pool::new(config()).expect("pool");
    let ping = br#"{"id":"p1","op":"ping","protocol":4}"#;
    let reply = pool.call("t1", ping, None).await.expect("warm ping");
    assert!(String::from_utf8_lossy(&reply).contains("\"pong\":true"));
    let spawns = pool.spawn_times().len();
    assert_eq!(spawns, 1);

    // Multiline JSON frame attempting to smuggle an internal shutdown op
    // on a second NDJSON line must fail closed BEFORE reaching worker stdin.
    let smuggled = concat!(
        "{\"id\":\"s1\",\"op\":\"ingest\",\"protocol\":4,\"text\":\"hi\",\"evidence_refs\":[\n",
        "{\"id\":\"smug\",\"op\":\"shutdown\",\"protocol\":4}\n",
        "]}"
    );
    let err = pool
        .call("t1", smuggled.as_bytes(), None)
        .await
        .expect_err("multiline frame must be refused");
    assert!(
        matches!(
            err,
            tameru_workers::PoolError::InvalidRequest("raw_json_invalid")
        ),
        "{err:?}"
    );
    assert_eq!(
        pool.poison_entries(),
        0,
        "pre-send reject records no poison"
    );
    assert_eq!(pool.spawn_times().len(), spawns, "worker must stay alive");

    // Same worker still serves subsequent traffic.
    let reply2 = pool.call("t1", ping, None).await.expect("post-reject ping");
    assert!(String::from_utf8_lossy(&reply2).contains("\"pong\":true"));
    assert_eq!(pool.spawn_times().len(), spawns);

    pool.shutdown().await;
}
