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
    let state = Arc::new(ApiState::new(
        pool,
        Arc::new(store),
        auth,
        SessionDefaults::default(),
    ));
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
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{}{}", api.addr, path))
        .header(CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {t}"));
    }
    let bytes = match body {
        Some(v) => Bytes::from(serde_json::to_vec(&v).unwrap()),
        None => Bytes::new(),
    };
    let resp = client()
        .request(builder.body(Full::new(bytes)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or(json!({"raw": "unparseable"}));
    (status, v)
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
        let mirror_branch = tameru_context_api::mirror_branch_name("s-mirror");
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
