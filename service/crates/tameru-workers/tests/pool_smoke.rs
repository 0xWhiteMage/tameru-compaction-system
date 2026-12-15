//! Pool smoke test — requires the real v2 engine. Uses
//! `TAMERU_ENGINE_SRC` when set, else probes the unified repo's `src/`
//! next to `service/`, then a sibling `../Tameru/src` checkout (the
//! standalone layout). Skips when none exists.

use std::path::PathBuf;
use std::time::Duration;
use tameru_workers::{compute_bundle_digest, Pool, WorkerConfig};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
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
    let pool = Pool::new(config()).expect("pool");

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

fn pool_cfg_src() -> PathBuf {
    engine_src().unwrap()
}
