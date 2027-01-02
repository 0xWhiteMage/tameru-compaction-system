//! Context API integration tests — real axum router + real worker pool
//! + in-memory CAS store. Engine-backed tests skip when no v4-capable
//!   engine checkout is available (`TAMERU_ENGINE_SRC`, the unified repo's
//!   `src/` next to `service/`, or a sibling `../Tameru/src` with
//!   `tameru/protocol/v4.py`).

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tameru_auth::TokenRegistry;
use tameru_context_api::{router, ApiState, SessionDefaults};
use tameru_store::SqliteStore;
use tameru_workers::{Pool, WorkerConfig};

const TOKEN: &str = "test-token";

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
    // sibling <parent>/Tameru/src checkout — only when it carries v4.
    let root = repo_root();
    let parent = root.parent()?;
    [parent.join("src"), parent.join("Tameru/src")]
        .into_iter()
        .find(|p| p.join("tameru/protocol/v4.py").is_file())
}

struct TestApi {
    addr: SocketAddr,
    state: Arc<ApiState>,
    _task: tokio::task::JoinHandle<()>,
}

async fn serve(state: Arc<ApiState>) -> TestApi {
    let app = router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    TestApi {
        addr,
        state,
        _task: task,
    }
}

fn worker_config() -> WorkerConfig {
    WorkerConfig {
        python: PathBuf::from(std::env::var("TAMERU_PYTHON").unwrap_or_else(|_| "python".into())),
        run_worker: repo_root().join("python/run_worker.py"),
        engine_src: engine_src().expect("engine src"),
        request_timeout: Duration::from_secs(60),
        handshake_timeout: Duration::from_secs(60),
        ..WorkerConfig::default()
    }
}

async fn build_api() -> Option<TestApi> {
    engine_src()?;
    let pool = Pool::new(worker_config()).expect("pool");
    let store = SqliteStore::open_memory().expect("store");
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    build_api_with(pool, Arc::new(store), auth).await
}

async fn build_api_with(
    pool: Arc<Pool>,
    store: Arc<SqliteStore>,
    auth: Arc<TokenRegistry>,
) -> Option<TestApi> {
    engine_src()?;
    let state = Arc::new(ApiState::new(pool, store, auth, SessionDefaults::default()));
    Some(serve(state).await)
}

fn client() -> Client<HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build(HttpConnector::new())
}

async fn call(
    api: &TestApi,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let bytes = match body {
        Some(v) => serde_json::to_vec(&v).unwrap(),
        None => Vec::new(),
    };
    call_method(api, method, path, token, bytes).await
}

async fn call_method(
    api: &TestApi,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{}{}", api.addr, path))
        .header(CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {t}"));
    }
    let resp = client()
        .request(builder.body(Full::new(Bytes::from(body))).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or(json!({"raw": "unparseable"}));
    (status, v)
}

/// POST with a raw byte body — for payloads serde_json cannot or must
/// not produce (oversize text, deep nesting, lone-surrogate escapes).
async fn call_raw(
    api: &TestApi,
    path: &str,
    token: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    call_method(api, Method::POST, path, token, body).await
}

fn ingest_body(event_id: &str, text: &str) -> Value {
    json!({
        "event_id": event_id,
        "text": text,
        "kind": "fact",
    })
}

async fn session_state(api: &TestApi, session: &str) -> Value {
    let (s, v) = call(
        api,
        Method::POST,
        &format!("/v1/context/sessions/{session}/state"),
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

#[tokio::test]
async fn healthz_and_auth_gates() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    let (s, v) = call(&api, Method::GET, "/healthz", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ok"], true);

    // No token → 401.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s1/compress",
        None,
        Some(json!({"text": "hi", "query": "hi"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"], "missing_credentials");

    // Wrong token → 401.
    let (s, _) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s1/compress",
        Some("wrong"),
        Some(json!({"text": "hi"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn compress_roundtrip_and_closed_schema() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // Authenticated compress → engine reply.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s1/compress",
        Some(TOKEN),
        Some(json!({
            "text": "alpha beta gamma. ".repeat(200),
            "query": "alpha",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true);
    assert!(v["text"].is_string());

    // Unknown field → closed-schema 400 before any worker contact.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s1/compress",
        Some(TOKEN),
        Some(json!({"text": "hi", "bogus_field": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"], "unknown_field");

    // Unknown op → 404.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s1/teleport",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v["error"], "unknown_op");
}

#[tokio::test]
async fn ingest_state_and_cas_mirror() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // Ingest a record through the session op.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-mirror/ingest",
        Some(TOKEN),
        Some(json!({
            "event_id": "ev-1",
            "text": "remember the deployment runbook",
            "kind": "fact",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    eprintln!("ingest reply: {v}");

    // Committed decision → CAS mirror on the svc-* lineage.
    if v["committed"] == true {
        let hdr = format!("Bearer {TOKEN}");
        let principal = api.state.auth.authenticate(Some(hdr.as_str())).unwrap();
        let mut auth = api.state.auth.auth_context(&principal);
        let mirror_branch = tameru_context_api::mirror_branch_name("main", "s-mirror");
        auth.branch = mirror_branch.clone();
        let scope = tameru_store::types::ScopeKey {
            tenant: None,
            branch: mirror_branch,
            session: "s-mirror".to_string(),
        };
        let heads = api.state.store.heads(&auth, &scope).unwrap();
        assert_eq!(heads.len(), 1, "expected one mirror branch: {heads:?}");
    }

    // Session state reads back through the same worker session.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-mirror/state",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert!(v.get("state").is_some() || v.get("scope").is_some());
}

#[tokio::test]
async fn error_responses_are_content_free() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // Malformed JSON body → 400 with fixed code, never echoes input.
    let resp = client()
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{}/v1/context/sessions/s1/compress",
                    api.addr
                ))
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
                .body(Full::new(Bytes::from_static(b"{not json SECRET-TEXT")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains("SECRET-TEXT"), "{text}");

    // Reserved wire-envelope fields in caller body must never overwrite route op.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s1/state",
        Some(TOKEN),
        Some(json!({"op": "reset"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "reserved_field", "{v}");
}

#[tokio::test]
async fn session_switch_preserves_committed_context() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // Commit a fact into session A.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-a/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-a1", "fact alpha belongs to session A")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    let rev_a = v["revision"].as_i64().expect("revision");

    // Switch to session B: read + commit a different fact.
    let st = session_state(&api, "s-b").await;
    assert_eq!(st["ok"], true, "{st}");
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-b/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-b1", "fact beta belongs to session B")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");

    // Back to A: its committed fact and revision must be intact — the
    // B session never touched A's worker-side state.
    let st = session_state(&api, "s-a").await;
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["state"]["revision"], rev_a, "{st}");
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(1),
        "{st}"
    );
}

#[tokio::test]
async fn concurrent_requests_on_same_session_serialize() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // Four overlapping ingests on ONE session: the per-session lock must
    // serialize them so revisions come out monotonic 1..4 with every
    // fact committed — no divergent parallel sessions.
    let calls = [
        ingest_body("ev-c1", "concurrent fact one"),
        ingest_body("ev-c2", "concurrent fact two"),
        ingest_body("ev-c3", "concurrent fact three"),
        ingest_body("ev-c4", "concurrent fact four"),
    ];
    let results = tokio::join!(
        call(
            &api,
            Method::POST,
            "/v1/context/sessions/s-conc/ingest",
            Some(TOKEN),
            Some(calls[0].clone())
        ),
        call(
            &api,
            Method::POST,
            "/v1/context/sessions/s-conc/ingest",
            Some(TOKEN),
            Some(calls[1].clone())
        ),
        call(
            &api,
            Method::POST,
            "/v1/context/sessions/s-conc/ingest",
            Some(TOKEN),
            Some(calls[2].clone())
        ),
        call(
            &api,
            Method::POST,
            "/v1/context/sessions/s-conc/ingest",
            Some(TOKEN),
            Some(calls[3].clone())
        ),
    );
    let mut revisions: Vec<i64> = Vec::with_capacity(4);
    for (s, v) in [&results.0, &results.1, &results.2, &results.3] {
        assert_eq!(*s, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true, "{v}");
        revisions.push(v["revision"].as_i64().expect("revision"));
    }
    revisions.sort_unstable();
    assert_eq!(revisions, vec![1, 2, 3, 4], "{revisions:?}");

    let st = session_state(&api, "s-conc").await;
    assert_eq!(st["state"]["revision"], 4, "{st}");
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(4),
        "{st}"
    );
}

#[tokio::test]
async fn same_session_different_branches_isolated() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    // Two principals, same tenant `acme`, same session name `daily`,
    // different branches — fully isolated sessions AND mirror lineages.
    let specs = vec![
        tameru_auth::PrincipalSpec {
            token: "tok-main".into(),
            principal: "p-main".into(),
            tenant: Some("acme".into()),
            branch: "main".into(),
            rights: vec![],
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access: false,
        },
        tameru_auth::PrincipalSpec {
            token: "tok-staging".into(),
            principal: "p-staging".into(),
            tenant: Some("acme".into()),
            branch: "staging".into(),
            rights: vec![],
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access: false,
        },
    ];
    let auth = Arc::new(TokenRegistry::from_specs(&specs).expect("specs"));
    let pool = Pool::new(worker_config()).expect("pool");
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let api = build_api_with(pool, store.clone(), auth)
        .await
        .expect("api");

    for (token, fact) in [
        ("tok-main", "main-branch daily fact"),
        ("tok-staging", "staging-branch daily fact"),
    ] {
        let (s, v) = call(
            &api,
            Method::POST,
            "/v1/context/sessions/daily/ingest",
            Some(token),
            Some(ingest_body(&format!("ev-{token}"), fact)),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true, "{v}");
    }

    // Each branch sees only its own committed state.
    let st_main = call(
        &api,
        Method::POST,
        "/v1/context/sessions/daily/state",
        Some("tok-main"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_main.0, StatusCode::OK, "{}", st_main.1);
    assert_eq!(st_main.1["state"]["branch"], "main", "{}", st_main.1);
    assert_eq!(
        st_main.1["state"]["records"].as_array().map(|r| r.len()),
        Some(1),
        "{}",
        st_main.1
    );
    let st_staging = call(
        &api,
        Method::POST,
        "/v1/context/sessions/daily/state",
        Some("tok-staging"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_staging.0, StatusCode::OK, "{}", st_staging.1);
    assert_eq!(
        st_staging.1["state"]["branch"], "staging",
        "{}",
        st_staging.1
    );

    // Mirror lineages are separate CAS scopes: one head each, distinct
    // checkpoint ids (oplog manifests embed branch-scoped configs).
    let registry = TokenRegistry::from_specs(&specs).expect("specs");
    let mut checkpoint_ids = Vec::new();
    for (token, branch) in [("tok-main", "main"), ("tok-staging", "staging")] {
        let principal = registry
            .authenticate(Some(format!("Bearer {token}").as_str()))
            .unwrap();
        let mut auth_ctx = registry.auth_context(&principal);
        let mirror_branch = tameru_context_api::mirror_branch_name(branch, "daily");
        auth_ctx.branch = mirror_branch.clone();
        let scope = tameru_store::types::ScopeKey {
            tenant: Some("acme".to_string()),
            branch: mirror_branch,
            session: "daily".to_string(),
        };
        let heads = api.state.store.heads(&auth_ctx, &scope).unwrap();
        assert_eq!(heads.len(), 1, "{heads:?}");
        checkpoint_ids.push(heads.values().next().unwrap().checkpoint_id.clone());
    }
    assert_ne!(checkpoint_ids[0], checkpoint_ids[1]);
}

#[tokio::test]
async fn restart_rehydrates_and_advances_mirror() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());

    // First incarnation: ingest fact A (revision 1), then "restart" —
    // abort the HTTP task and drop the API so its pool/workers die.
    let pool1 = Pool::new(worker_config()).expect("pool");
    let api1 = build_api_with(pool1, store.clone(), auth.clone())
        .await
        .expect("api1");
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-restart/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-r1", "fact that must survive restart")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["revision"], 1, "{v}");
    let digest1 = v["state_digest"].as_str().unwrap().to_string();
    api1._task.abort();
    drop(api1);

    // Second incarnation over the SAME store: a fresh pool has empty
    // worker state — the durable op log must rehydrate the session.
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = build_api_with(pool2, store.clone(), auth)
        .await
        .expect("api2");
    let (s, v) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-restart/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-r2", "fact committed after restart")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["revision"], 2, "replay must advance to rev 2: {v}");
    let digest2 = v["state_digest"].as_str().unwrap().to_string();
    assert_ne!(digest1, digest2);

    // State holds BOTH facts — replay reproduced fact A, then B committed.
    let st = session_state(&api2, "s-restart").await;
    assert_eq!(st["state"]["revision"], 2, "{st}");
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(2),
        "{st}"
    );

    // Mirror head advanced to revision 2 carrying the new digest.
    let principal = api2
        .state
        .auth
        .authenticate(Some(format!("Bearer {TOKEN}").as_str()))
        .unwrap();
    let mut auth_ctx = api2.state.auth.auth_context(&principal);
    let mirror_branch = tameru_context_api::mirror_branch_name("main", "s-restart");
    auth_ctx.branch = mirror_branch.clone();
    let scope = tameru_store::types::ScopeKey {
        tenant: None,
        branch: mirror_branch,
        session: "s-restart".to_string(),
    };
    let heads = api2.state.store.heads(&auth_ctx, &scope).unwrap();
    let head = heads.values().next().expect("mirror head");
    assert_eq!(head.created_seq, 2, "{head:?}");
    assert_eq!(head.state_digest, digest2, "{head:?}");
}

#[tokio::test]
async fn frame_and_depth_limits_enforced() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // Seed one committed fact so we can prove the session survives the
    // rejected oversized/deep requests untouched.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-limits/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-l1", "limit test fact")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");

    // Body over the 2 MiB v4 frame cap → 413 request_too_large (the cap
    // counts the trailing newline the worker frame adds).
    let oversize = format!(
        "{{\"text\":\"{}\",\"query\":\"q\"}}",
        "x".repeat(2 * 1024 * 1024)
    );
    let (s, v) = call_raw(
        &api,
        "/v1/context/sessions/s-limits/compress",
        Some(TOKEN),
        oversize.into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{v}");
    assert_eq!(v["error"], "request_too_large", "{v}");

    // 70-deep nested JSON → 400 bad_request (v4 depth cap is 64).
    let mut deep = String::from("{\"text\":");
    deep.push_str(&"[".repeat(70));
    deep.push_str(&"]".repeat(70));
    deep.push_str(",\"query\":\"q\"}");
    let (s, v) = call_raw(
        &api,
        "/v1/context/sessions/s-limits/compress",
        Some(TOKEN),
        deep.into_bytes(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "bad_request", "{v}");

    // Session state is untouched: revision 1, the seeded fact intact.
    let st = session_state(&api, "s-limits").await;
    assert_eq!(st["state"]["revision"], 1, "{st}");
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(1),
        "{st}"
    );
}

#[tokio::test]
async fn unauthenticated_oversize_body_gets_401() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Auth runs BEFORE any body buffering: declare a >2 MiB body with
    // NO Authorization header and never send the payload — the server
    // must answer 401 off the headers alone. A raw stream keeps this
    // deterministic: a real client upload would race the early
    // response and can see a connection reset instead.
    let mut s = tokio::net::TcpStream::connect(api.addr).await.unwrap();
    let head = format!(
        "POST /v1/context/sessions/s1/compress HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        3 * 1024 * 1024
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = s.read(&mut chunk).await.unwrap();
            assert!(n > 0, "connection closed before response");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            assert!(buf.len() < 65536, "response headers too large");
        }
    })
    .await
    .expect("timed out waiting for 401");
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 401"), "{text}");
    assert!(text.contains("missing_credentials"), "{text}");
}

#[tokio::test]
async fn lone_surrogate_passes_through_byte_transparent() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // `\ud800` is a lone surrogate escape serde_json would reject; the
    // byte-transparent member scan must carry it to the worker raw, and
    // the engine reports it sanitized rather than erroring.
    let (s, v) = call_raw(
        &api,
        "/v1/context/sessions/s-surrogate/compress",
        Some(TOKEN),
        br#"{"text":"a\ud800b","query":"a"}"#.to_vec(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["sanitized"], true, "{v}");
}

#[tokio::test]
async fn duplicate_keys_rejected_and_warm_session_skips_reset() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // Duplicate top-level keys fail closed — v4's strict decoder
    // refuses them rather than silently keeping the last value.
    let (s, v) = call_raw(
        &api,
        "/v1/context/sessions/s-dup/compress",
        Some(TOKEN),
        br#"{"text":"a","text":"b","query":"q"}"#.to_vec(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "bad_request", "{v}");

    // Two consecutive committed ops on one session: the second must hit
    // the warm fast path — the first commit stamped hydrated_digest on
    // the binding, so no worker reset/replay happens in between.
    let r0 = api.state.pool.reset_count();
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-warm/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-w1", "warm path fact one")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["committed"], true, "{v}");
    let r1 = api.state.pool.reset_count();
    assert!(r1 > r0, "first op must build the session via reset");

    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-warm/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-w2", "warm path fact two")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["revision"].as_i64(), Some(2), "{v}");
    assert_eq!(
        api.state.pool.reset_count(),
        r1,
        "second committed op must hit the warm fast path — no reset"
    );

    let st = session_state(&api, "s-warm").await;
    assert_eq!(st["state"]["revision"], 2, "{st}");
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(2),
        "{st}"
    );
}

/// Unique temp dir for file-backed store tests; removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tameru-api-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn redacted_replay_frames_never_persist_secrets() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let tmp = TempDir::new("sec1");
    let db = tmp.0.join("store.db");
    let store = Arc::new(SqliteStore::open(&db).expect("store"));
    let pool = Pool::new(worker_config()).expect("pool");
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let api = build_api_with(pool, store.clone(), auth.clone())
        .await
        .expect("api");

    // Synthetic credential built dynamically — never a literal token
    // pattern in source (keeps the repo secret scan clean).
    let secret = format!("{}_{}", "ghp", "A".repeat(36));
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-sec1/ingest",
        Some(TOKEN),
        Some(ingest_body(
            "ev-sec1",
            &format!("deploy uses token {secret} for github"),
        )),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["committed"], true, "{v}");
    // The worker-internal replay frame must never reach HTTP callers.
    assert!(v.get("_replay_frame").is_none(), "{v}");

    // The durable store must contain ONLY the worker-redacted frame —
    // scan every SQLite file (db + WAL + SHM) for the raw secret.
    for suffix in ["", "-wal", "-shm"] {
        let path = tmp.0.join(format!("store.db{suffix}"));
        if let Ok(bytes) = std::fs::read(&path) {
            assert!(
                !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "raw secret leaked into {}",
                path.display()
            );
        }
    }

    // Restart over the same DB: rehydration replays the REDACTED frame,
    // reproducing the committed revision with the screened record.
    api._task.abort();
    drop(api);
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = build_api_with(pool2, store, auth).await.expect("api2");
    let (s, v) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-sec1/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-sec1b", "second fact after restart")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["revision"], 2, "replay must reach rev 2: {v}");
    let st = session_state(&api2, "s-sec1").await;
    assert_eq!(st["state"]["revision"], 2, "{st}");
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(2),
        "{st}"
    );
}

#[tokio::test]
async fn op_frames_store_once_linear_not_quadratic() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    // 10 × ~400 KiB payloads ≈ 4 MiB of replay frames. Under the old
    // scheme every manifest re-embedded ALL prior frames (~22 MiB
    // cumulative) and blew the 16 MiB quota; per-op frame blobs store
    // each frame exactly once.
    let api = build_api().await.expect("api");
    let payload = "x".repeat(400 * 1024);
    for i in 0..10 {
        let (s, v) = call(
            &api,
            Method::POST,
            "/v1/context/sessions/s-big/ingest",
            Some(TOKEN),
            Some(ingest_body(&format!("ev-big-{i}"), &payload)),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "ingest {i}: {v}");
        assert_eq!(v["ok"], true, "ingest {i}: {v}");
        assert_eq!(v["committed"], true, "ingest {i}: {v}");
        assert_eq!(v["revision"].as_i64(), Some(i + 1), "ingest {i}: {v}");
    }
}

#[tokio::test]
async fn durable_write_failure_fails_closed() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let tmp = TempDir::new("quota");
    let db = tmp.0.join("store.db");
    // Tiny quota: the signing key + a few op manifests fit, then
    // put_blob/commit must start rejecting with quota_exceeded.
    let clock: tameru_store::Clock = Arc::new(|| 1_700_000_000.0);
    let store = Arc::new(SqliteStore::open_with(&db, clock, 6 * 1024, 8, 4).expect("store"));
    let pool = Pool::new(worker_config()).expect("pool");
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let api = build_api_with(pool, store, auth).await.expect("api");

    // Ingest until the durable write is refused — must be a 429
    // quota_exceeded, NEVER a 200 committed:true.
    let mut committed = 0i64;
    let mut saw_quota = false;
    for i in 0..20 {
        let (s, v) = call(
            &api,
            Method::POST,
            "/v1/context/sessions/s-quota/ingest",
            Some(TOKEN),
            Some(ingest_body(
                &format!("ev-q-{i}"),
                &format!("quota fact {i}"),
            )),
        )
        .await;
        if s == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(v["error"], "quota_exceeded", "{v}");
            saw_quota = true;
            break;
        }
        assert_eq!(s, StatusCode::OK, "ingest {i}: {v}");
        assert_eq!(v["ok"], true, "ingest {i}: {v}");
        assert_eq!(v["committed"], true, "ingest {i}: {v}");
        committed = v["revision"].as_i64().unwrap();
    }
    assert!(saw_quota, "quota must be hit within 20 ingests");
    assert!(committed >= 1, "at least one op must persist first");

    // The failed op left the warm worker ahead of the durable head —
    // the next read self-heals by rehydrating from the store, so state
    // reports exactly the durably committed revision.
    let st = session_state(&api, "s-quota").await;
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(
        st["state"]["revision"], committed,
        "state must reflect the durable head {committed}: {st}"
    );
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(committed as usize),
        "{st}"
    );
}

#[tokio::test]
async fn step_evidence_survives_restart() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let pool1 = Pool::new(worker_config()).expect("pool1");
    let api1 = build_api_with(pool1, store.clone(), auth.clone())
        .await
        .expect("api1");

    // A lossy step on an EMPTY session pins the screened original in
    // the worker's MemoryStore and cites it in the receipt's `selected`
    // refs — committed:false and acted:false, yet durably meaningful
    // evidence that must survive restart.
    let build_log = (0..40)
        .map(|i| format!("[build {i:02}] rustc --crate-name crate{i} src/lib.rs"))
        .collect::<Vec<_>>()
        .join("\n");
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-step/step",
        Some(TOKEN),
        Some(json!({
            "lossy_compress": true,
            "original_input": build_log.as_str(),
            "query": "build failures",
            "event_kind": "optional",
            "cache_state": "unknown",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    // The served lossy step mints an opaque handle over the pinned
    // screened original — never the raw ref.
    let step_handle = v["handle"].as_str().expect("step handle").to_string();

    // Grab the pinned evidence ref from the receipts journal.
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-step/receipts",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let evidence_ref = v["receipts"]
        .as_array()
        .and_then(|rs| {
            rs.iter().find_map(|r| {
                r["selected"]
                    .as_array()
                    .and_then(|sel| sel.first())
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
            })
        })
        .expect("a receipt with a pinned selected ref");

    // Commit a record citing that evidence — revision 1.
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-step/ingest",
        Some(TOKEN),
        Some(json!({
            "event_id": "ev-step-1",
            "text": "build log evidence for the nightly failure",
            "kind": "fact",
            "evidence_refs": [evidence_ref],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["committed"], true, "{v}");
    assert_eq!(v["revision"], 1, "{v}");
    api1._task.abort();
    drop(api1);

    // Restart under a TIGHTER live budget: the logged step must still
    // re-pin under the budget it was committed with — carried on the
    // set_auth control channel — while live traffic keeps budget 1.
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = serve(Arc::new(ApiState::new(
        pool2,
        store,
        auth,
        SessionDefaults {
            budget_tokens: 1,
            ..SessionDefaults::default()
        },
    )))
    .await;
    let st = session_state(&api2, "s-step").await;
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["state"]["revision"], 1, "{st}");
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(1),
        "{st}"
    );

    // The step's opaque handle still resolves the pinned original
    // after the restart — rehydration re-pinned the same blob under the
    // re-derived session handle key.
    let (s, v) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-step/restore",
        Some(TOKEN),
        Some(json!({"handle": step_handle})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    use base64::Engine;
    let data = base64::engine::general_purpose::STANDARD
        .decode(v["data_b64"].as_str().expect("data_b64"))
        .expect("b64");
    assert_eq!(data, build_log.as_bytes());

    // The identical step as LIVE traffic runs under the tightened
    // budget and is refused honestly — the recorded budget never
    // leaks into the live policy.
    let (s, v) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-step/step",
        Some(TOKEN),
        Some(json!({
            "event_kind": "optional",
            "lossy_compress": true,
            "original_input": build_log.as_str(),
            "query": "build failures",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["reject_reason"], "budget_exceeded", "{v}");
    assert!(v.get("handle").is_none(), "{v}");
}

#[tokio::test]
async fn step_receipt_ids_preserved_across_recovery() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let tmp = TempDir::new("rcpt-ids");
    let db = tmp.0.join("store.db");
    let store = Arc::new(SqliteStore::open(&db).expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let pool1 = Pool::new(worker_config()).expect("pool1");
    let api1 = build_api_with(pool1, store.clone(), auth.clone())
        .await
        .expect("api1");

    // A non-lossy no-op step still mints a receipt (receipt ids derive
    // from the engine's receipt count), so it MUST be persisted —
    // skipping it would shift every later receipt id on replay.
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-rcpt/step",
        Some(TOKEN),
        Some(json!({
            "lossy_compress": false,
            "original_input": "noop check",
            "query": "q",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert!(v["reject_reason"].is_null(), "{v}");
    let rcpt1 = v["receipt_id"].as_str().expect("receipt_id").to_string();

    // A following lossy step mints the NEXT receipt id.
    let lossy = "line1\nline2\nERROR boom\n".repeat(20);
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-rcpt/step",
        Some(TOKEN),
        Some(json!({
            "lossy_compress": true,
            "original_input": lossy,
            "query": "boom",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    let rcpt2 = v["receipt_id"].as_str().expect("receipt_id").to_string();
    assert_ne!(rcpt1, rcpt2, "receipt ids must advance: {rcpt1} vs {rcpt2}");
    api1._task.abort();
    drop(api1);

    // After restart + op-log replay BOTH receipts must come back with
    // identical ids in identical order.
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = build_api_with(pool2, store, auth).await.expect("api2");
    let (s, v) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-rcpt/receipts",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ids: Vec<&str> = v["receipts"]
        .as_array()
        .expect("receipts array")
        .iter()
        .filter_map(|r| r["receipt_id"].as_str())
        .collect();
    assert_eq!(ids, vec![rcpt1.as_str(), rcpt2.as_str()], "{v}");
}

fn read_journal_specs() -> Vec<tameru_auth::PrincipalSpec> {
    vec![
        tameru_auth::PrincipalSpec {
            token: "tok-ro".into(),
            principal: "p-ro".into(),
            tenant: Some("acme".into()),
            branch: "main".into(),
            rights: vec!["read".into(), "journal".into()],
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access: false,
        },
        tameru_auth::PrincipalSpec {
            token: "tok-rw".into(),
            principal: "p-rw".into(),
            tenant: Some("acme".into()),
            branch: "main".into(),
            rights: vec![],
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access: false,
        },
    ]
}

#[tokio::test]
async fn fresh_session_step_receipts_survive_until_first_commit() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let tmp = TempDir::new("fresh-rcpt");
    let db = tmp.0.join("store.db");
    let store = Arc::new(SqliteStore::open(&db).expect("store"));
    // A read+journal principal can mint step receipts but can never
    // commit a durable op — the session head stays absent until a
    // writer first lands one.
    let auth = Arc::new(TokenRegistry::from_specs(&read_journal_specs()).expect("specs"));
    let pool1 = Pool::new(worker_config()).expect("pool1");
    let api1 = build_api_with(pool1, store.clone(), auth.clone())
        .await
        .expect("api1");

    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-fresh/step",
        Some("tok-ro"),
        Some(json!({
            "lossy_compress": false,
            "original_input": "ro note",
            "query": "q",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    let rcpt = v["receipt_id"].as_str().expect("receipt_id").to_string();

    // The confirmed-absent head must warm-bind the empty session:
    // rehydrating here would wipe the receipt the step just minted.
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-fresh/receipts",
        Some("tok-ro"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ids: Vec<&str> = v["receipts"]
        .as_array()
        .expect("receipts")
        .iter()
        .filter_map(|r| r["receipt_id"].as_str())
        .collect();
    assert!(ids.contains(&rcpt.as_str()), "{v}");

    // The first durable op commits the head; replay after a forced
    // worker restart must still reconstruct the committed state.
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-fresh/ingest",
        Some("tok-rw"),
        Some(ingest_body("ev-fresh-1", "first durable fact")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    api1._task.abort();
    drop(api1);
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = build_api_with(pool2, store, auth).await.expect("api2");
    let (s, v) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-fresh/state",
        Some("tok-rw"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["state"]["revision"], 1, "{v}");
    assert_eq!(
        v["state"]["records"].as_array().expect("records").len(),
        1,
        "{v}"
    );
}

#[tokio::test]
async fn legacy_non_oplog_head_still_takes_cold_path() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let tmp = TempDir::new("legacy-head");
    let db = tmp.0.join("store.db");
    let store = Arc::new(SqliteStore::open(&db).expect("store"));
    let auth = Arc::new(TokenRegistry::from_specs(&read_journal_specs()).expect("specs"));
    let pool = Pool::new(worker_config()).expect("pool");
    let api = build_api_with(pool, store.clone(), auth.clone())
        .await
        .expect("api");

    // Plant a pre-oplog-lineage head directly on the mirror scope: the
    // checkpoint id lacks the "oplog:" prefix, so the tip stays None
    // and every call must still rehydrate.
    let principal = auth.authenticate(Some("Bearer tok-rw")).expect("principal");
    let mut auth_ctx = auth.auth_context(&principal);
    let mirror_branch = tameru_context_api::mirror_branch_name("main", "s-legacy");
    auth_ctx.branch = mirror_branch.clone();
    let scope = tameru_store::types::ScopeKey {
        tenant: Some("acme".to_string()),
        branch: mirror_branch.clone(),
        session: "s-legacy".to_string(),
    };
    let lease = store.acquire_lease(&auth_ctx, &scope, 60.0).expect("lease");
    let cp = tameru_store::types::Checkpoint {
        checkpoint_id: "legacy-head-1".to_string(),
        branch: mirror_branch.clone(),
        state_digest: "ab".repeat(32),
        created_seq: 0,
        record_count: 0,
        parent: None,
        authority_floor: None,
    };
    let req = tameru_store::types::StoreCommitRequest {
        commit_id: "c-legacy-1".to_string(),
        idempotency_key: "k-legacy-1".to_string(),
        scope: scope.clone(),
        branch: mirror_branch,
        parent_revision: None,
        parent_digest: None,
        checkpoint: cp.clone(),
        payload_digest: cp.payload_digest(),
        lease_epoch: lease.epoch,
        policy_epoch: 1,
        referenced_blobs: vec![],
        is_fork: false,
        fork_parent_branch: None,
        merged_branches: vec![],
    };
    store.commit(&auth_ctx, &req).expect("legacy commit");

    // The step's receipt lives only in worker memory; the legacy head
    // keeps the tip None, so /receipts must rehydrate and come back
    // empty — the cold path is preserved for non-oplog heads.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-legacy/step",
        Some("tok-ro"),
        Some(json!({
            "lossy_compress": false,
            "original_input": "legacy note",
            "query": "q",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rcpt = v["receipt_id"].as_str().expect("receipt_id").to_string();
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-legacy/receipts",
        Some("tok-ro"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let receipts = v["receipts"].as_array().expect("receipts");
    assert!(
        !receipts
            .iter()
            .any(|r| r["receipt_id"].as_str() == Some(rcpt.as_str())),
        "{v}"
    );
}

#[tokio::test]
async fn pre_screened_redaction_bounds_and_receipt_digest_parity() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let tmp = TempDir::new("prescreen");
    let db = tmp.0.join("store.db");
    let store = Arc::new(SqliteStore::open(&db).expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let pool1 = Pool::new(worker_config()).expect("pool1");
    let api1 = build_api_with(pool1, store.clone(), auth.clone())
        .await
        .expect("api1");

    // 15 chars -> "[tameru:redacted]" (17): redaction EXPANDS by 2.
    // Built dynamically so no credential-shaped literal lands in git.
    let secret = format!("{}-{}", "xoxb", "a".repeat(10));
    assert_eq!(secret.len(), 15);

    // Case A: original_input at exactly _MAX_TEXT_CHARS (1_048_576)
    // containing the secret redacts to 1_048_578 — over the v4 cap —
    // so the LIVE request must be rejected invalid_request rather than
    // committing a replay frame the engine could never re-validate.
    let oversized = format!("{secret}\n{}", "x".repeat(1_048_560));
    assert_eq!(oversized.len(), 1_048_576);
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-prescreen/step",
        Some(TOKEN),
        Some(json!({
            "lossy_compress": false,
            "original_input": oversized,
            "query": "q",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "invalid_request", "{v}");

    // The rejected op wrote zero bytes — the mirror scope was never
    // even allocated.
    let scope = tameru_store::types::ScopeKey {
        tenant: None,
        branch: tameru_context_api::mirror_branch_name("main", "s-prescreen"),
        session: "s-prescreen".to_string(),
    };
    assert!(
        !api1.state.store.scope_exists(&scope).unwrap(),
        "rejected oversized step allocated a durable scope"
    );

    // Case B: a credential-shaped string in original_input is screened
    // BEFORE the engine hashes it — the live receipt's input_digest
    // must equal the post-restart replayed receipt's byte-for-byte.
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-prescreen/step",
        Some(TOKEN),
        Some(json!({
            "lossy_compress": false,
            "original_input": format!("build output with {secret} inside"),
            "query": "q",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    let live_receipt_id = v["receipt_id"].as_str().expect("receipt_id").to_string();

    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-prescreen/receipts",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let receipts = v["receipts"].as_array().expect("receipts");
    assert_eq!(receipts.len(), 1, "{v}");
    let live_digest = receipts[0]["input_digest"]
        .as_str()
        .expect("input_digest")
        .to_string();
    assert_eq!(
        receipts[0]["receipt_id"].as_str(),
        Some(live_receipt_id.as_str())
    );
    api1._task.abort();
    drop(api1);

    // Restart: replay must mint the identical receipt — same id, same
    // input_digest — proving live and replay hash the same screened
    // text and the plaintext secret never entered the digest.
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = build_api_with(pool2, store.clone(), auth.clone())
        .await
        .expect("api2");
    let (s, v) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-prescreen/receipts",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let receipts = v["receipts"].as_array().expect("receipts");
    assert_eq!(receipts.len(), 1, "{v}");
    assert_eq!(
        receipts[0]["receipt_id"].as_str(),
        Some(live_receipt_id.as_str()),
        "{v}"
    );
    assert_eq!(
        receipts[0]["input_digest"].as_str(),
        Some(live_digest.as_str()),
        "{v}"
    );

    // The plaintext secret never reached SQLite in any form.
    for suffix in ["", "-wal", "-shm"] {
        let path = tmp.0.join(format!("store.db{suffix}"));
        if let Ok(bytes) = std::fs::read(&path) {
            assert!(
                !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "secret leaked into {}",
                path.display()
            );
        }
    }
}

#[tokio::test]
async fn restore_handle_survives_restart() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let pool1 = Pool::new(worker_config()).expect("pool1");
    let api1 = build_api_with(pool1, store.clone(), auth.clone())
        .await
        .expect("api1");

    // A committed ingest mints an opaque restore handle over the
    // pinned payload blob — signed with the session's handle key.
    let fact = "the restore handle must survive a service restart 7f3a9c";
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-restore/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-restore-1", fact)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["committed"], true, "{v}");
    let handle = v["handle"].as_str().expect("restore handle").to_string();
    api1._task.abort();
    drop(api1);

    // After restart the per-session key is re-derived from the persisted
    // master key, so the SAME handle still verifies and resolves the
    // replayed blob.
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = build_api_with(pool2, store, auth).await.expect("api2");
    let (s, v) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-restore/restore",
        Some(TOKEN),
        Some(json!({"handle": handle})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    let data_b64 = v["data_b64"].as_str().expect("data_b64");
    use base64::Engine;
    let data = base64::engine::general_purpose::STANDARD
        .decode(data_b64)
        .expect("b64");
    let text = String::from_utf8_lossy(&data);
    assert!(text.contains(fact), "restored payload: {text}");
}

#[tokio::test]
async fn admission_permit_bounds_before_body() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    // A single-slot pool: drain its only admission permit, then prove a
    // request is refused BEFORE its body is even parsed — a malformed
    // body must yield 429 queue_saturated, not 400 bad_request.
    let mut cfg = worker_config();
    cfg.max_inflight = 1;
    let pool = Pool::new(cfg).expect("pool");
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let api = build_api_with(pool, store, auth).await.expect("api");

    let permit = api.state.pool.try_acquire_admission().expect("permit");
    let (s, v) = call_raw(
        &api,
        "/v1/context/sessions/s-q/compress",
        Some(TOKEN),
        b"{not json at all".to_vec(),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["error"], "queue_saturated", "{v}");

    drop(permit);
    // Permit released → the same request reaches normal validation.
    let (s, v) = call_raw(
        &api,
        "/v1/context/sessions/s-q/compress",
        Some(TOKEN),
        b"{not json at all".to_vec(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "bad_request", "{v}");
}

#[tokio::test]
async fn reads_do_not_allocate_scopes() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // `state` on sessions that have never committed must not leave
    // permanent scope rows in the CAS store.
    let sessions = ["s-none-1", "s-none-2", "s-none-3", "s-none-4", "s-none-5"];
    for sess in sessions {
        let st = session_state(&api, sess).await;
        assert_eq!(st["ok"], true, "{st}");
    }
    let principal = api
        .state
        .auth
        .authenticate(Some(format!("Bearer {TOKEN}").as_str()))
        .unwrap();
    let auth_ctx = api.state.auth.auth_context(&principal);
    for sess in sessions {
        let scope = tameru_store::types::ScopeKey {
            tenant: auth_ctx.tenant.clone(),
            branch: tameru_context_api::mirror_branch_name("main", sess),
            session: sess.to_string(),
        };
        assert!(
            !api.state.store.scope_exists(&scope).unwrap(),
            "read allocated a scope for {sess}"
        );
    }
}

#[tokio::test]
async fn unicode_emoji_ingest_survives_cold_recovery() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let pool1 = Pool::new(worker_config()).expect("pool1");
    let api1 = build_api_with(pool1, store.clone(), auth.clone())
        .await
        .expect("api1");

    // ~720 KiB of literal 4-byte UTF-8 emoji. An ensure_ascii=True
    // replay frame would inflate this to ~2.16 MiB — over the v4 frame
    // cap — so the durable frame MUST keep literal UTF-8.
    let text = "🚀".repeat(180_000);
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-emoji/ingest",
        Some(TOKEN),
        Some(ingest_body("ev-emoji-1", &text)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["committed"], true, "{v}");
    assert_eq!(v["revision"], 1, "{v}");
    api1._task.abort();
    drop(api1);

    // Cold recovery: the stored frame replays byte-exact and the
    // session comes back at revision 1.
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = build_api_with(pool2, store, auth).await.expect("api2");
    let st = session_state(&api2, "s-emoji").await;
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["state"]["revision"], 1, "{st}");
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(1),
        "{st}"
    );
}

#[tokio::test]
async fn credential_shaped_record_id_rejected_fail_closed() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let tmp = TempDir::new("cred-id");
    let db = tmp.0.join("store.db");
    let store = Arc::new(SqliteStore::open(&db).expect("store"));
    let pool = Pool::new(worker_config()).expect("pool");
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let api = build_api_with(pool, store, auth).await.expect("api");

    // A credential-shaped identifier can never be redacted without
    // diverging replay — the worker refuses it before the engine runs.
    let secret_id = format!("{}_{}", "ghp", "B".repeat(36));
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-credid/ingest",
        Some(TOKEN),
        Some(json!({
            "event_id": "ev-cred-1",
            "text": "a fact with a credential-shaped record id",
            "kind": "fact",
            "record_id": secret_id,
        })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "invalid_request", "{v}");

    // Same fail-closed rule inside nested lists: a credential-shaped
    // evidence ref is committed verbatim too, so it is refused the same
    // way — before the engine runs.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-credid/ingest",
        Some(TOKEN),
        Some(json!({
            "event_id": "ev-cred-2",
            "text": "a fact citing credential-shaped evidence",
            "kind": "fact",
            "evidence_refs": [secret_id],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "invalid_request", "{v}");

    // Nothing was committed: the session stays empty at revision 0.
    let st = session_state(&api, "s-credid").await;
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["state"]["revision"], 0, "{st}");

    // And the identifier never reached SQLite in any form.
    for suffix in ["", "-wal", "-shm"] {
        let path = tmp.0.join(format!("store.db{suffix}"));
        if let Ok(bytes) = std::fs::read(&path) {
            assert!(
                !bytes
                    .windows(secret_id.len())
                    .any(|w| w == secret_id.as_bytes()),
                "credential-shaped id leaked into {}",
                path.display()
            );
        }
    }
}

#[tokio::test]
async fn many_steps_grow_linearly_not_quadratically() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let tmp = TempDir::new("oplog3");
    let db = tmp.0.join("store.db");
    let clock: tameru_store::Clock = Arc::new(|| 1_700_000_000.0);
    // 512 KiB quota: 150 ops × ~1 KiB (frame + linked node) ≈ 150 KiB
    // fits; the old cumulative svc-oplog/2 manifests would need
    // ~4+ MiB and blow the quota — proving O(1) per-op metadata.
    let store = Arc::new(SqliteStore::open_with(&db, clock, 512 * 1024, 8, 4).expect("store"));
    let pool = Pool::new(worker_config()).expect("pool");
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let api = build_api_with(pool, store.clone(), auth.clone())
        .await
        .expect("api");

    for i in 0..150 {
        let (s, v) = call(
            &api,
            Method::POST,
            "/v1/context/sessions/s-linear/ingest",
            Some(TOKEN),
            Some(ingest_body(
                &format!("ev-lin-{i}"),
                &format!("linear fact {i}"),
            )),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "ingest {i}: {v}");
        assert_eq!(v["ok"], true, "ingest {i}: {v}");
        assert_eq!(v["committed"], true, "ingest {i}: {v}");
        assert_eq!(v["revision"].as_i64(), Some(i + 1), "ingest {i}: {v}");
    }

    // The 512 KiB quota IS the O(1) proof: it bounds live blob bytes,
    // and the old cumulative svc-oplog/2 manifests (~1 KiB per entry,
    // rewritten every op) would need ~11 MiB across 150 ops and hit
    // quota_exceeded around op ~30. Linked svc-oplog/3 nodes pin two
    // small blobs per commit, so all 150 fit under the quota. (Raw
    // file size is NOT asserted: WAL checkpointing makes it noisy.)

    // Restart: the linked chain must walk cleanly back to genesis and
    // rehydrate the full 150-op history.
    api._task.abort();
    drop(api);
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = build_api_with(pool2, store, auth).await.expect("api2");
    let st = session_state(&api2, "s-linear").await;
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["state"]["revision"], 150, "{st}");
    assert_eq!(
        st["state"]["records"].as_array().map(|r| r.len()),
        Some(150),
        "{st}"
    );
}

#[tokio::test]
async fn denied_step_does_not_write_to_store() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    // A principal with commit but no read right: the engine's step
    // read-gate denies it — a rejected decision must leave ZERO bytes
    // in the durable store.
    let specs = vec![tameru_auth::PrincipalSpec {
        token: "tok-noread".into(),
        principal: "p-noread".into(),
        tenant: None,
        branch: "main".into(),
        rights: vec!["commit".into()],
        epoch: 1,
        ingest_authority: "observation".into(),
        provider_access: false,
    }];
    let auth = Arc::new(TokenRegistry::from_specs(&specs).expect("specs"));
    let pool = Pool::new(worker_config()).expect("pool");
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let api = build_api_with(pool, store.clone(), auth)
        .await
        .expect("api");

    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-denied/step",
        Some("tok-noread"),
        Some(json!({
            "lossy_compress": false,
            "original_input": "some build output",
            "query": "q",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["committed"], false, "{v}");
    assert_eq!(v["reject_reason"], "unauthorised", "{v}");
    assert_eq!(v["security_reject"], true, "{v}");
    // A non-persistable step carries no replay material at all.
    assert!(v.get("_replay_frame").is_none(), "{v}");

    // Zero durable footprint: the mirror scope was never even created.
    let principal = api
        .state
        .auth
        .authenticate(Some("Bearer tok-noread"))
        .unwrap();
    let auth_ctx = api.state.auth.auth_context(&principal);
    let scope = tameru_store::types::ScopeKey {
        tenant: auth_ctx.tenant.clone(),
        branch: tameru_context_api::mirror_branch_name("main", "s-denied"),
        session: "s-denied".to_string(),
    };
    assert!(
        !api.state.store.scope_exists(&scope).unwrap(),
        "denied step allocated a durable scope"
    );
}

#[tokio::test]
async fn stalled_upload_times_out_and_releases_admission() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // One admission slot + a 150 ms body-read budget: a stalled
    // authenticated upload must 408 and release the permit.
    let mut cfg = worker_config();
    cfg.max_inflight = 1;
    let pool = Pool::new(cfg).expect("pool");
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let mut state = ApiState::new(pool, store, auth, SessionDefaults::default());
    state.body_read_timeout = Duration::from_millis(150);
    let api = serve(Arc::new(state)).await;

    // Headers only, then stall — never send the declared body.
    let mut s = tokio::net::TcpStream::connect(api.addr).await.unwrap();
    let head = format!(
        "POST /v1/context/sessions/s-stall/compress HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Authorization: Bearer {TOKEN}\r\n\
         Content-Length: 1024\r\n\
         Connection: close\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = s.read(&mut chunk).await.unwrap();
            assert!(n > 0, "connection closed before response");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            assert!(buf.len() < 65536, "response headers too large");
        }
    })
    .await
    .expect("timed out waiting for 408");
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 408"), "{text}");
    assert!(text.contains("request_timeout"), "{text}");

    // The permit was released: the single-slot pool still serves.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-after/compress",
        Some(TOKEN),
        Some(json!({"text": "hi", "query": "hi"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
}

#[tokio::test]
async fn duplicate_authorization_headers_rejected() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // Two Authorization headers are ambiguous — fail closed with 401
    // before any session work happens.
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "http://{}/v1/context/sessions/s-dup/state",
            api.addr
        ))
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn session_id_with_control_chars_rejected() {
    let Some(api) = build_api().await else {
        eprintln!("skip: no engine src");
        return;
    };
    // Percent-encoded control byte in the session path segment must be
    // refused as bad_session, not silently accepted.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s%01x/state",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "bad_session", "{v}");
}

#[tokio::test]
async fn none_and_default_tenant_sessions_are_isolated() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    if engine_src().is_none() {
        eprintln!("skip: no engine src");
        return;
    }
    // Two principals differing ONLY in tenant: None vs Some("default").
    // They must never share a worker session, lock, or handle key.
    let specs = vec![
        tameru_auth::PrincipalSpec {
            token: "tok-none".into(),
            principal: "pa".into(),
            tenant: None,
            branch: "main".into(),
            rights: vec![],
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access: false,
        },
        tameru_auth::PrincipalSpec {
            token: "tok-default".into(),
            principal: "pb".into(),
            tenant: Some("default".into()),
            branch: "main".into(),
            rights: vec![],
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access: false,
        },
    ];
    let auth = Arc::new(TokenRegistry::from_specs(&specs).unwrap());
    let pool = Pool::new(worker_config()).expect("pool");
    let store = SqliteStore::open_memory().expect("store");
    let Some(api) = build_api_with(pool, Arc::new(store), auth).await else {
        eprintln!("skip: no engine src");
        return;
    };

    // Principal A (tenant None) ingests into session "s-shared".
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-shared/ingest",
        Some("tok-none"),
        Some(json!({
            "event_id": "ev-a",
            "text": "tenant-none-only record",
            "kind": "fact",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, va) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-shared/state",
        Some("tok-none"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{va}");
    let a_records = va["state"]["records"]
        .as_array()
        .map(|r| r.len())
        .unwrap_or(0);
    assert!(a_records >= 1, "principal A should see its record: {va}");

    // Principal B (tenant Some("default")), same session name: must see
    // a DIFFERENT, empty session.
    let (s, vb) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-shared/state",
        Some("tok-default"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{vb}");
    let b_records = vb["state"]["records"]
        .as_array()
        .map(|r| r.len())
        .unwrap_or(0);
    assert_eq!(
        b_records, 0,
        "tenant-default session must be isolated: {vb}"
    );
}

#[tokio::test]
async fn ingest_authority_ceiling_bounds_roles_and_replays() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    // A user-ceiling principal and an observation-ceiling principal on
    // the SAME (tenant, branch, session): they share one worker session
    // and one durable op log — auth (including the ingest ceiling) is
    // re-minted per op via set_auth.
    let specs = vec![
        tameru_auth::PrincipalSpec {
            token: "tok-user".into(),
            principal: "p-user".into(),
            tenant: None,
            branch: "main".into(),
            rights: vec![],
            epoch: 1,
            ingest_authority: "user".into(),
            provider_access: false,
        },
        tameru_auth::PrincipalSpec {
            token: "tok-obs".into(),
            principal: "p-obs".into(),
            tenant: None,
            branch: "main".into(),
            rights: vec![],
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access: false,
        },
    ];
    let auth = Arc::new(TokenRegistry::from_specs(&specs).expect("specs"));
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let pool1 = Pool::new(worker_config()).expect("pool1");
    let api1 = build_api_with(pool1, store.clone(), auth.clone())
        .await
        .expect("api1");

    // The ceiling is NEVER settable from a client body — the closed v4
    // schema refuses the unknown field before the worker sees a byte.
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-ceiling/ingest",
        Some("tok-user"),
        Some(json!({
            "event_id": "e-bad", "role": "user",
            "text": "sneaky", "kind": "fact",
            "ingest_authority": "user",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "unknown_field", "{v}");

    // user-ceiling: role="user" mints a user-authority record; the same
    // caller's role="tool" text can never pose as a user instruction.
    for (event_id, role, text) in [
        ("e-user", "user", "USER-INSTRUCTION-ALPHA deploy on friday"),
        ("e-tool", "tool", "TOOL-OUTPUT-BETA stack trace noise"),
    ] {
        let (s, v) = call(
            &api1,
            Method::POST,
            "/v1/context/sessions/s-ceiling/ingest",
            Some("tok-user"),
            Some(json!({
                "event_id": event_id, "role": role,
                "text": text, "kind": "fact",
            })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["committed"], true, "{v}");
    }

    // A step's projection carries the user instruction rendered with
    // role "user"; the tool payload has no wire form — omitted, counted.
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-ceiling/step",
        Some("tok-user"),
        Some(json!({"event_kind": "turn", "cache_state": "unknown"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    let proj = &v["projection"];
    let messages = proj["messages"].as_array().expect("messages");
    let joined = messages
        .iter()
        .flat_map(|m| m["parts"].as_array().into_iter().flatten())
        .filter_map(|p| p["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("USER-INSTRUCTION-ALPHA"), "{v}");
    assert!(!joined.contains("TOOL-OUTPUT-BETA"), "{v}");
    assert!(
        messages.iter().any(|m| m["role"] == "user"
            && m["parts"]
                .as_array()
                .is_some_and(|ps| ps.iter().any(|p| p["text"]
                    .as_str()
                    .is_some_and(|t| t.contains("USER-INSTRUCTION-ALPHA"))))),
        "{v}"
    );
    assert_eq!(proj["omitted"], 1, "{v}");

    // The observation-ceiling principal shares the session but can never
    // mint user-authority records — its role="user" text screens at the
    // observation ceiling.
    let (s, v) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-ceiling/ingest",
        Some("tok-obs"),
        Some(json!({
            "event_id": "e-obs", "role": "user",
            "text": "OBS-CEILING-GAMMA plain observation",
            "kind": "fact",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["committed"], true, "{v}");

    // State proves the per-record authorities the ceilings produced.
    let (s, st) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-ceiling/state",
        Some("tok-user"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{st}");
    let auth_of = |records: &Value, id: &str| {
        records
            .as_array()
            .and_then(|rs| {
                rs.iter()
                    .find(|r| r["record_id"] == id)
                    .and_then(|r| r["authority"].as_str())
            })
            .unwrap_or("")
            .to_string()
    };
    let records = &st["state"]["records"];
    assert_eq!(auth_of(records, "e-user"), "user", "{st}");
    assert_eq!(auth_of(records, "e-tool"), "tool", "{st}");
    assert_eq!(auth_of(records, "e-obs"), "observation", "{st}");

    // The equivalent-state step digest on the warm worker — the replayed
    // session must reproduce this byte-identically.
    let (s, v1b) = call(
        &api1,
        Method::POST,
        "/v1/context/sessions/s-ceiling/step",
        Some("tok-user"),
        Some(json!({"event_kind": "turn", "cache_state": "unknown"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v1b}");
    assert_eq!(v1b["ok"], true, "{v1b}");
    let digest_late = v1b["projection"]["digest"].as_str().unwrap().to_string();

    // A fresh pool over the same store replays the MIXED-ceiling log:
    // each op re-runs under the ceiling it was committed with (set_auth
    // per op) — any divergence fails closed inside the pool.
    api1._task.abort();
    drop(api1);
    let pool2 = Pool::new(worker_config()).expect("pool2");
    let api2 = build_api_with(pool2, store.clone(), auth)
        .await
        .expect("api2");
    let (s, st2) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-ceiling/state",
        Some("tok-user"),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{st2}");
    assert_eq!(st2["state"]["revision"], st["state"]["revision"], "{st2}");
    let records2 = &st2["state"]["records"];
    assert_eq!(auth_of(records2, "e-user"), "user", "{st2}");
    assert_eq!(auth_of(records2, "e-tool"), "tool", "{st2}");
    assert_eq!(auth_of(records2, "e-obs"), "observation", "{st2}");

    // And the step projection reproduces byte-identically after replay —
    // tool AND observation payloads are both honestly omitted now.
    let (s, v2) = call(
        &api2,
        Method::POST,
        "/v1/context/sessions/s-ceiling/step",
        Some("tok-user"),
        Some(json!({"event_kind": "turn", "cache_state": "unknown"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v2}");
    assert_eq!(v2["ok"], true, "{v2}");
    assert_eq!(v2["projection"]["digest"], digest_late, "{v2}");
    assert_eq!(v2["projection"]["omitted"], 2, "{v2}");
}

#[tokio::test]
async fn new_v4_endpoints_end_to_end() {
    let Some(api) = build_api().await else {
        return;
    };

    // 1. Ingest + lossy step to create committed state and pinned evidence.
    let (s, ing) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/ingest",
        Some(TOKEN),
        Some(json!({"event_id": "e1", "text": "goal: ship protocol v4 endpoints"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ing}");
    assert_eq!(ing["committed"], true, "{ing}");

    let long_log: String = (1..=220)
        .map(|i| {
            if i == 77 {
                "line 77: ERROR circuit breaker tripped on pool-alpha".to_string()
            } else {
                format!("line {i}: worker tick ok")
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let (s, step) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/step",
        Some(TOKEN),
        Some(json!({
            "event_kind": "turn",
            "cache_state": "cold",
            "lossy_compress": true,
            "original_input": long_log,
            "query": "circuit breaker pool-alpha",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{step}");
    assert_eq!(step["ok"], true, "{step}");

    // 2. Projection endpoint.
    let (s, proj) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/projection",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{proj}");
    assert_eq!(proj["ok"], true, "{proj}");
    assert!(proj["projection"]["digest"].is_string(), "{proj}");

    // 3. Recall + Search endpoints.
    let (s, rec) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/recall",
        Some(TOKEN),
        Some(json!({"query": "circuit breaker", "limit": 5})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{rec}");
    let handle = rec["hits"][0]["handle"].as_str().unwrap().to_string();

    let (s, srch) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/search",
        Some(TOKEN),
        Some(json!({"handle": handle, "pattern": "pool-alpha", "context_lines": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{srch}");
    assert_eq!(srch["total_matches"], 1, "{srch}");

    // 4. FitSession endpoints (`fit` + `fit_admit`).
    let big_tool_output: String = (0..300)
        .map(|i| format!("row {i}: metric_value={}", i * 3))
        .collect::<Vec<_>>()
        .join("\n");
    let (s, fit) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/fit",
        Some(TOKEN),
        Some(json!({
            "parts": [
                128,
                {"key": "tr1", "text": big_tool_output, "ref": "r1", "tool": "query_db", "age": 2}
            ],
            "window": 600,
            "cold": true,
            "policy": {"activation": 0.1, "target": 0.05},
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{fit}");
    assert_eq!(fit["ok"], true, "{fit}");
    assert!(fit["shown"]["tr1"].is_object(), "{fit}");

    let (s, admit) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/fit_admit",
        Some(TOKEN),
        Some(json!({
            "result": {"key": "tr2", "text": big_tool_output, "ref": "r2", "tool": "query_db"},
            "policy": {"admit_max_chars": 200},
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{admit}");
    assert_eq!(admit["admitted"], true, "{admit}");

    // 5. Handoff bundle export + import across sessions.
    let (s, exp) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/export_handoff",
        Some(TOKEN),
        Some(json!({
            "pending_effects": [{"effect_id": "eff-1", "kind": "migrate", "status": "unknown"}],
            "workspace_refs": ["src/tameru/protocol/v4.py"],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{exp}");
    let bundle = exp["bundle"].clone();
    assert!(bundle["handoff_digest"].is_string(), "{exp}");

    let (s, imp) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/import_handoff",
        Some(TOKEN),
        Some(json!({
            "bundle": bundle,
            "effect_receipts": [{
                "effect_id": "eff-1",
                "observed_status": "completed",
                "host_confirmation_id": "conf-1",
            }],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{imp}");
    assert_eq!(imp["accepted"], true, "{imp}");
    assert_eq!(imp["committed"], true, "{imp}");

    // 6. Session measure + stateless POST /v1/context/measure.
    let (s, sm) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/measure",
        Some(TOKEN),
        Some(json!({"text": "draft prompt", "budget_tokens": 4000})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{sm}");
    assert!(sm["session"]["record_count"].as_u64().unwrap() >= 1, "{sm}");
    assert!(sm["total_tokens"].as_u64().unwrap() > 0, "{sm}");

    let (s, stateless_m) = call(
        &api,
        Method::POST,
        "/v1/context/measure",
        Some(TOKEN),
        Some(json!({"texts": ["hello world", "second chunk"], "budget_tokens": 1000})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{stateless_m}");
    assert!(stateless_m.get("session").is_none(), "{stateless_m}");
    assert_eq!(stateless_m["input"]["item_count"], 2, "{stateless_m}");

    // Unauthenticated POST /v1/context/measure fails closed with 401.
    let (s, _) = call(
        &api,
        Method::POST,
        "/v1/context/measure",
        None,
        Some(json!({"text": "nope"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // 7. GET /v1/sessions/{id}/stats and POST /v1/context/sessions/{id}/stats.
    let (s, gst) = call(
        &api,
        Method::GET,
        "/v1/sessions/s-v4/stats",
        Some(TOKEN),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{gst}");
    assert!(gst["revision"].as_u64().unwrap() >= 1, "{gst}");
    assert!(gst["cache"].is_object(), "{gst}");

    let (s, pst) = call(
        &api,
        Method::POST,
        "/v1/context/sessions/s-v4/stats",
        Some(TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{pst}");
    assert_eq!(pst["revision"], gst["revision"], "{pst}");

    // Unauthenticated GET /v1/sessions/{id}/stats fails closed with 401.
    let (s, _) = call(&api, Method::GET, "/v1/sessions/s-v4/stats", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn stateless_measure_admission_permit_bounds_before_body() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    // A single-slot pool: drain its only admission permit, then prove
    // /v1/context/measure refuses BEFORE body parsing — a malformed body
    // must yield 429 queue_saturated, not 400 bad_request.
    let mut cfg = worker_config();
    cfg.max_inflight = 1;
    let pool = Pool::new(cfg).expect("pool");
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let api = build_api_with(pool, store, auth).await.expect("api");

    let permit = api.state.pool.try_acquire_admission().expect("permit");
    let (s, v) = call_raw(
        &api,
        "/v1/context/measure",
        Some(TOKEN),
        b"{not json at all".to_vec(),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["error"], "queue_saturated", "{v}");

    drop(permit);
    // Permit released → malformed body now reaches validation.
    let (s, v) = call_raw(
        &api,
        "/v1/context/measure",
        Some(TOKEN),
        b"{not json at all".to_vec(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "bad_request", "{v}");

    // Valid measure succeeds on the single-slot pool (proving the handler
    // reuses its admission permit instead of double-acquiring max_inflight).
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/measure",
        Some(TOKEN),
        Some(json!({"text": "hello world"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert!(v["total_tokens"].as_u64().unwrap() >= 1, "{v}");
}

#[tokio::test]
async fn stateless_measure_stalled_upload_times_out_and_releases_admission() {
    let Some(_src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // One admission slot + a 150 ms body-read budget: a stalled
    // authenticated upload to /v1/context/measure must 408 and release
    // the permit.
    let mut cfg = worker_config();
    cfg.max_inflight = 1;
    let pool = Pool::new(cfg).expect("pool");
    let store = Arc::new(SqliteStore::open_memory().expect("store"));
    let auth = Arc::new(TokenRegistry::single_token(TOKEN).unwrap());
    let mut state = ApiState::new(pool, store, auth, SessionDefaults::default());
    state.body_read_timeout = Duration::from_millis(150);
    let api = serve(Arc::new(state)).await;

    // Headers only, then stall — never send the declared body.
    let mut s = tokio::net::TcpStream::connect(api.addr).await.unwrap();
    let head = format!(
        "POST /v1/context/measure HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Authorization: Bearer {TOKEN}\r\n\
         Content-Length: 1024\r\n\
         Connection: close\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = s.read(&mut chunk).await.unwrap();
            assert!(n > 0, "connection closed before response");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            assert!(buf.len() < 65536, "response headers too large");
        }
    })
    .await
    .expect("timed out waiting for 408");
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 408"), "{text}");
    assert!(text.contains("request_timeout"), "{text}");

    // The permit was released: the single-slot pool still serves.
    let (s, v) = call(
        &api,
        Method::POST,
        "/v1/context/measure",
        Some(TOKEN),
        Some(json!({"text": "hi"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
}
