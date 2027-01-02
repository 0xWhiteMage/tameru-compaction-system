//! Gateway integration tests: byte-transparent forwarding, SSE
//! streaming + cancellation, credential isolation, auth, and body caps —
//! all against a local mock upstream (no external network).

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, AUTHORIZATION, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tameru_auth::upstream::Upstream;
use tameru_auth::{PrincipalSpec, TokenRegistry};
use tameru_gateway::{self, Gateway, GatewayConfig};

// ------------------------------------------------------------ mock upstream

type BoxBody = http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>;

#[derive(Clone, Default)]
struct Seen {
    requests: Arc<Mutex<Vec<(String, HeaderMap, Bytes)>>>,
}

/// Spawn a mock upstream on 127.0.0.1:0. `handler` sees each request's
/// (method+path, headers, body) and returns the response to send.
async fn mock_upstream<F, Fut>(handler: F) -> (SocketAddr, Seen)
where
    F: Fn(String, HeaderMap, Bytes) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<BoxBody>> + Send + 'static,
{
    let seen = Seen::default();
    let seen2 = seen.clone();
    let handler = Arc::new(handler);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let seen = seen2.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen = seen.clone();
                    let handler = handler.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let method_path = format!("{} {}", req.method(), path);
                        let headers = req.headers().clone();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        seen.requests.lock().unwrap().push((
                            method_path,
                            headers.clone(),
                            body.clone(),
                        ));
                        Ok::<_, Infallible>(handler(path, headers, body).await)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

fn full(bytes: Bytes) -> BoxBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn json_resp(status: StatusCode, v: &Value) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(full(Bytes::from(serde_json::to_vec(v).unwrap())))
        .unwrap()
}

// ------------------------------------------------------------ test gateway

struct TestGw {
    addr: SocketAddr,
    _task: tokio::task::JoinHandle<()>,
}

async fn serve_gateway(cfg: GatewayConfig) -> TestGw {
    let gateway = Gateway::new(cfg);
    let state = gateway.state();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = st.clone();
                    async move { tameru_gateway::handle(req, st).await }
                });
                let _ = http1::Builder::new()
                    .max_buf_size(64 * 1024 + 4096)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    TestGw { addr, _task: task }
}

fn client() -> Client<HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build(HttpConnector::new())
}

async fn post(
    client: &Client<HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
    path: &str,
    token: Option<&str>,
    body: Bytes,
) -> (StatusCode, HeaderMap, Bytes) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}{path}"))
        .header(CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = builder.body(Full::new(body)).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, bytes)
}

fn upstream_for(addr: SocketAddr, key: Option<&str>) -> Upstream {
    Upstream::new(
        "test",
        &format!("http://{addr}"),
        key.map(|s| s.to_string()),
    )
    .unwrap()
}

fn gw_config(openai: Option<Upstream>, anthropic: Option<Upstream>) -> GatewayConfig {
    GatewayConfig {
        openai,
        anthropic,
        auth: Arc::new(TokenRegistry::single_token("caller-token").unwrap()),
        context: None,
        max_body_bytes: tameru_gateway::MAX_BODY_BYTES,
        body_read_timeout: std::time::Duration::from_secs(30),
        upstream_timeout: std::time::Duration::from_secs(120),
    }
}

/// Registry from an explicit spec — `single_token` always grants
/// provider access, so grant tests need a hand-built principal.
fn spec_auth(provider_access: bool, rights: Vec<String>) -> Arc<TokenRegistry> {
    Arc::new(
        TokenRegistry::from_specs(&[tameru_auth::PrincipalSpec {
            token: "caller-token".into(),
            principal: "p".into(),
            tenant: None,
            branch: "main".into(),
            rights,
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access,
        }])
        .unwrap(),
    )
}

// ------------------------------------------------------------------ tests

#[tokio::test]
async fn chat_completions_byte_transparent() {
    // Payload deliberately contains an escaped lone surrogate, CJK, Arabic
    // and emoji — must arrive at the upstream byte-identical. Raw str keeps
    // the `\ud800` JSON escape literal while allowing the UTF-8 text.
    let payload = r#"{"model":"m","messages":[{"role":"user","content":"a\ud800b 漢字 عربي 😀"}],"stream":false}"#;
    let (up_addr, seen) = mock_upstream(|_p, _h, _b| async move {
        json_resp(StatusCode::OK, &json!({"id":"chatcmpl-1","echo":true}))
    })
    .await;
    let gw = serve_gateway(gw_config(
        Some(upstream_for(up_addr, Some("sk-provider"))),
        None,
    ))
    .await;

    let (status, h, body) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        Bytes::from(payload),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        h.get("x-tameru-status").is_none(),
        "omitting X-Tameru-Session-Id must remain header-transparent"
    );
    let got: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(got["id"], "chatcmpl-1");

    let reqs = seen.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let (path, headers, up_body) = &reqs[0];
    assert_eq!(path, "POST /v1/chat/completions");
    // Byte-identical request body upstream.
    assert_eq!(&up_body[..], payload.as_bytes());
    // Credential isolation: provider key injected, caller token stripped.
    assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer sk-provider");
}

#[tokio::test]
async fn responses_and_messages_routes() {
    let (up_addr, seen) = mock_upstream(|path, headers, _b| async move {
        if path == "/v1/responses" {
            assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer sk-provider");
            json_resp(StatusCode::OK, &json!({"object":"response"}))
        } else {
            // Anthropic: x-api-key style credential.
            assert_eq!(headers.get("x-api-key").unwrap(), "ant-key");
            assert!(headers.get(AUTHORIZATION).is_none());
            json_resp(StatusCode::OK, &json!({"type":"message"}))
        }
    })
    .await;
    let gw = serve_gateway(gw_config(
        Some(upstream_for(up_addr, Some("sk-provider"))),
        Some(upstream_for(up_addr, Some("ant-key"))),
    ))
    .await;

    let (s1, _, b1) = post(
        &client(),
        gw.addr,
        "/v1/responses",
        Some("caller-token"),
        Bytes::from_static(br#"{"input":"hi"}"#),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert!(String::from_utf8_lossy(&b1).contains("response"));

    let (s2, _, b2) = post(
        &client(),
        gw.addr,
        "/v1/messages",
        Some("caller-token"),
        Bytes::from_static(br#"{"model":"claude","messages":[]}"#),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert!(String::from_utf8_lossy(&b2).contains("message"));

    assert_eq!(seen.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn auth_required_and_credential_strip() {
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;
    let gw = serve_gateway(gw_config(
        Some(upstream_for(up_addr, Some("sk-provider"))),
        None,
    ))
    .await;

    // No token → 401, zero upstream contact.
    let (s, _, _) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        None,
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Wrong token → 401.
    let (s, _, _) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("wrong"),
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(seen.requests.lock().unwrap().is_empty());

    // Caller also sends x-api-key + cookie — must not reach upstream.
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/chat/completions", gw.addr))
        .header(AUTHORIZATION, "Bearer caller-token")
        .header("x-api-key", "caller-xkey")
        .header("cookie", "session=abc")
        .body(Full::new(Bytes::from_static(b"{\"a\":1}")))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let reqs = seen.requests.lock().unwrap();
    let (_, headers, _) = &reqs[0];
    assert!(headers.get("x-api-key").is_none());
    assert!(headers.get("cookie").is_none());
    assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer sk-provider");
}

#[tokio::test]
async fn sse_stream_passthrough_and_cancel() {
    let events: Vec<String> = (0..5).map(|i| format!("data: {{\"n\":{i}}}\n\n")).collect();
    let events2 = events.clone();
    let (up_addr, _seen) = mock_upstream(move |_p, _h, _b| {
        let evs = events2.clone();
        async move {
            let stream = futures_util::stream::iter(evs).then(|chunk| {
                let delay = Duration::from_millis(30);
                async move {
                    tokio::time::sleep(delay).await;
                    Ok::<_, std::io::Error>(hyper::body::Frame::data(Bytes::from(chunk)))
                }
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/event-stream")
                .body(StreamBody::new(stream).boxed_unsync())
                .unwrap()
        }
    })
    .await;
    let gw = serve_gateway(gw_config(Some(upstream_for(up_addr, None)), None)).await;

    // Full read: bytes arrive in order, SSE framing preserved.
    let (s, headers, body) = post(
        &client(),
        gw.addr,
        "/v1/responses",
        Some("caller-token"),
        Bytes::from_static(br#"{"input":"stream please","stream":true}"#),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(headers.get(CONTENT_TYPE).unwrap(), "text/event-stream");
    let text = String::from_utf8_lossy(&body).to_string();
    for i in 0..events.len() {
        assert!(text.contains(&format!("\"n\":{i}")), "missing event {i}");
    }

    // Cancellation: start an SSE request, drop the response body after the
    // first chunk, then confirm the gateway still serves a fresh request.
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/responses", gw.addr))
        .header(AUTHORIZATION, "Bearer caller-token")
        .body(Full::new(Bytes::from_static(br#"{"stream":true}"#)))
        .unwrap();
    let mut resp = client().request(req).await.unwrap();
    let _first = resp.body_mut().frame().await;
    drop(resp);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (s2, _, _) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        Bytes::from_static(b"{}"),
    )
    .await;
    // Upstream mock answers everything OK — service healthy post-cancel.
    assert_eq!(s2, StatusCode::OK);
}

#[tokio::test]
async fn unconfigured_upstream_503s() {
    let gw = serve_gateway(gw_config(None, None)).await;
    let (s, _, b) = post(
        &client(),
        gw.addr,
        "/v1/messages",
        Some("caller-token"),
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(String::from_utf8_lossy(&b).contains("upstream_not_configured"));
}

#[tokio::test]
async fn oversize_request_body_refused() {
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({})) }).await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, None)), None);
    cfg.max_body_bytes = 1024;
    let gw = serve_gateway(cfg).await;
    let big = vec![b'x'; 2048];
    let (s, _, _) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        Bytes::from(big),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(seen.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn non_post_and_unknown_path_refused() {
    let (up_addr, _seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({})) }).await;
    let gw = serve_gateway(gw_config(Some(upstream_for(up_addr, None)), None)).await;
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{}/v1/chat/completions", gw.addr))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/other", gw.addr))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn connection_named_headers_stripped_and_multi_value_preserved() {
    // `Connection: x-hop` must strip x-hop in BOTH directions, and a
    // repeated header must arrive upstream with every value intact.
    let (up_addr, seen) = mock_upstream(|_p, _h, _b| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .header("connection", "x-resp-hop")
            .header("x-resp-hop", "leak")
            .header("x-resp-multi", "r1")
            .header("x-resp-multi", "r2")
            .body(full(Bytes::from_static(b"{}")))
            .unwrap()
    })
    .await;
    let gw = serve_gateway(gw_config(Some(upstream_for(up_addr, None)), None)).await;
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/chat/completions", gw.addr))
        .header(AUTHORIZATION, "Bearer caller-token")
        .header("connection", "x-hop, keep-alive")
        .header("x-hop", "leak")
        .header("x-multi", "a")
        .header("x-multi", "b")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Upstream saw neither hop-by-hop nor connection-named headers, and
    // BOTH values of the repeated header.
    let seen_req = seen.requests.lock().unwrap();
    assert_eq!(seen_req.len(), 1);
    let up_headers = &seen_req[0].1;
    assert!(!up_headers.contains_key("x-hop"), "{up_headers:?}");
    let multi: Vec<_> = up_headers
        .get_all("x-multi")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(multi, vec!["a", "b"], "{up_headers:?}");
    drop(seen_req);

    // Downstream: the upstream's connection-named header is stripped,
    // its repeated header keeps both values.
    let resp_multi: Vec<_> = resp
        .headers()
        .get_all("x-resp-multi")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(resp_multi, vec!["r1", "r2"], "{:?}", resp.headers());
    assert!(
        !resp.headers().contains_key("x-resp-hop"),
        "{:?}",
        resp.headers()
    );
}

#[tokio::test]
async fn duplicate_authorization_rejected() {
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({})) }).await;
    let gw = serve_gateway(gw_config(Some(upstream_for(up_addr, None)), None)).await;
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/chat/completions", gw.addr))
        .header(AUTHORIZATION, "Bearer caller-token")
        .header(AUTHORIZATION, "Bearer caller-token")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(seen.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn upstream_timeout_returns_504() {
    // Upstream accepts but never answers within the configured deadline.
    let (up_addr, _seen) = mock_upstream(|_p, _h, _b| async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        json_resp(StatusCode::OK, &json!({}))
    })
    .await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, None)), None);
    cfg.upstream_timeout = Duration::from_millis(100);
    let gw = serve_gateway(cfg).await;
    let (s, _, b) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT, "{b:?}");
}

#[tokio::test]
async fn stalled_body_times_out() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (up_addr, _seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({})) }).await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, None)), None);
    cfg.body_read_timeout = Duration::from_millis(150);
    let gw = serve_gateway(cfg).await;

    // Valid headers declaring a body that never arrives.
    let mut s = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    let head = "POST /v1/chat/completions HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Authorization: Bearer caller-token\r\n\
         Content-Length: 4096\r\n\
         Connection: close\r\n\r\n"
        .to_string();
    s.write_all(head.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 8192];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("server must answer the stalled upload")
        .unwrap();
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(text.starts_with("HTTP/1.1 408"), "{text}");
    assert!(text.contains("request_timeout"), "{text}");
}

#[tokio::test]
async fn invalid_upstream_key_fails_closed_500() {
    // A key that cannot form a valid header value must 500 rather than
    // silently forward the request without credentials. Constructed
    // literally to bypass Upstream::new's startup validation.
    let (up_addr, _seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({})) }).await;
    let bad = Upstream {
        name: "bad".into(),
        base: format!("http://{up_addr}"),
        api_key: Some("bad\nkey".into()),
    };
    let gw = serve_gateway(gw_config(Some(bad), None)).await;
    let (s, _, b) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{b:?}");
}

#[tokio::test]
async fn missing_provider_grant_403s_all_routes() {
    // A valid token without the operator grant is refused on every
    // provider route — full rights (empty `rights`) and a narrow
    // `["read"]` grant alike — with zero bytes reaching the upstream.
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({})) }).await;
    for rights in [Vec::new(), vec!["read".to_string()]] {
        let mut cfg = gw_config(
            Some(upstream_for(up_addr, Some("sk-provider"))),
            Some(upstream_for(up_addr, Some("ant-key"))),
        );
        cfg.auth = spec_auth(false, rights);
        let gw = serve_gateway(cfg).await;
        for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
            let (s, _, b) = post(
                &client(),
                gw.addr,
                path,
                Some("caller-token"),
                Bytes::from_static(b"{}"),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{path}");
            assert!(
                String::from_utf8_lossy(&b).contains("missing_right"),
                "{path}: {b:?}"
            );
        }
    }
    assert!(seen.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn provider_grant_allows_gateway() {
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = spec_auth(true, Vec::new());
    let gw = serve_gateway(cfg).await;
    let (s, _, _) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(seen.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn missing_grant_beats_unconfigured_upstream() {
    // The grant check runs before the upstream-configured check: a
    // no-grant caller gets 403 missing_right, not 503.
    let mut cfg = gw_config(None, None);
    cfg.auth = spec_auth(false, Vec::new());
    let gw = serve_gateway(cfg).await;
    let (s, _, b) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b:?}");
    assert!(
        String::from_utf8_lossy(&b).contains("missing_right"),
        "{b:?}"
    );
}

// ------------------------------------------------ gateway compaction helpers

fn service_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap_or_else(|_| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))
}

fn engine_src() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("TAMERU_ENGINE_SRC") {
        let p = std::path::PathBuf::from(p);
        if p.is_dir() {
            return Some(p);
        }
    }
    let root = service_root();
    let parent = root.parent()?;
    [parent.join("src"), parent.join("Tameru/src")]
        .into_iter()
        .find(|p| p.join("tameru/protocol/v4.py").is_file())
}

fn build_api_state(auth: Arc<TokenRegistry>) -> Option<Arc<tameru_context_api::ApiState>> {
    let src = engine_src()?;
    let cfg = tameru_workers::WorkerConfig {
        python: std::path::PathBuf::from(
            std::env::var("TAMERU_PYTHON").unwrap_or_else(|_| "python".into()),
        ),
        run_worker: service_root().join("python/run_worker.py"),
        engine_src: src,
        request_timeout: Duration::from_secs(60),
        handshake_timeout: Duration::from_secs(60),
        ..tameru_workers::WorkerConfig::default()
    };
    let pool = tameru_workers::Pool::new(cfg).expect("pool");
    let store = Arc::new(tameru_store::SqliteStore::open_memory().expect("store"));
    Some(Arc::new(tameru_context_api::ApiState::new(
        pool,
        store,
        auth,
        tameru_context_api::SessionDefaults::default(),
    )))
}

async fn post_with_headers(
    client: &Client<HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
    path: &str,
    token: Option<&str>,
    extra: &[(&str, &str)],
    body: Bytes,
) -> (StatusCode, HeaderMap, Bytes) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}{path}"))
        .header(CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in extra {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(body)).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, bytes)
}

fn bulky_build_log() -> String {
    let mut lines: Vec<String> = (0..180)
        .map(|i| {
            format!(
                "2026-01-01T12:00:{:02}Z INFO  worker::scheduler: heartbeat ok queue_depth=0 active_tasks=1 batch={i}",
                i % 60
            )
        })
        .collect();
    lines.push(
        "2026-01-01T12:03:01Z ERROR tameru::gateway: error[E0308]: mismatched types in src/gateway.rs:42:12"
            .to_string(),
    );
    lines.join("\n")
}

fn sample_chat_payload(query: &str) -> Value {
    json!({
        "model": "gpt-4.1",
        "reasoning_effort": "medium",
        "parallel_tool_calls": true,
        "tool_choice": "auto",
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "run_build",
                    "parameters": {"type": "object", "properties": {}}
                }
            }
        ],
        "messages": [
            {"role": "system", "content": "You are a precise systems engineer."},
            {"role": "developer", "content": "Never drop error codes."},
            {"role": "user", "content": "Run the workspace build and diagnose failures."},
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "id": "call_build_1",
                        "type": "function",
                        "function": {"name": "run_build", "arguments": "{}"}
                    }
                ]
            },
            {
                "role": "tool",
                "tool_call_id": "call_build_1",
                "name": "run_build",
                "content": bulky_build_log()
            },
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "id": "call_status_2",
                        "type": "function",
                        "function": {"name": "run_build", "arguments": "{\"check\":true}"}
                    }
                ]
            },
            {
                "role": "tool",
                "tool_call_id": "call_status_2",
                "name": "run_build",
                "content": "recent tool output preserved verbatim"
            },
            {"role": "user", "content": query}
        ]
    })
}

// ------------------------------------------------ gateway compaction tests

#[tokio::test]
async fn chat_completions_compacts_bulky_older_tool_and_mints_receipt() {
    let auth = Arc::new(TokenRegistry::single_token("caller-token").unwrap());
    let Some(api_state) = build_api_state(auth.clone()) else {
        eprintln!("skip: no engine src");
        return;
    };
    let (up_addr, seen) = mock_upstream(|_p, _h, _b| async move {
        // Upstream attempts to spoof X-Tameru-Status — gateway must overwrite/strip it.
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .header("x-tameru-status", "spoofed-by-upstream")
            .body(full(Bytes::from(
                serde_json::to_vec(&json!({
                    "id": "chatcmpl-1",
                    "choices": [{"message": {"role": "assistant", "content": "E0308 in gateway.rs"}}]
                }))
                .unwrap(),
            )))
            .unwrap()
    })
    .await;

    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(api_state);
    let gw = serve_gateway(cfg).await;

    let raw_payload = serde_json::to_vec(&sample_chat_payload("Why did the build fail?")).unwrap();
    let raw_len = raw_payload.len();
    let (status, headers, _body) = post_with_headers(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[("x-tameru-session-id", "gw-sess-1")],
        Bytes::from(raw_payload),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("x-tameru-status").unwrap(), "compacted");
    assert_eq!(headers.get("x-tameru-session-id").unwrap(), "gw-sess-1");
    assert_eq!(headers.get("x-tameru-revision").unwrap(), "0");
    assert_eq!(headers.get("x-tameru-messages-compacted").unwrap(), "1");
    let receipt = headers
        .get("x-tameru-receipt-id")
        .and_then(|v| v.to_str().ok())
        .expect("receipt header");
    assert!(!receipt.is_empty(), "expected non-empty receipt id");
    let bytes_before: usize = headers
        .get("x-tameru-bytes-before")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let bytes_after: usize = headers
        .get("x-tameru-bytes-after")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(bytes_before, raw_len);
    assert!(
        bytes_after < bytes_before,
        "expected compacted payload ({bytes_after}) < original ({bytes_before})"
    );

    let reqs = seen.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let (_, up_headers, up_body) = &reqs[0];
    // Internal X-Tameru-* control headers must never leak to upstream.
    assert!(up_headers.get("x-tameru-session-id").is_none());
    assert_eq!(up_body.len(), bytes_after);

    let sent: Value = serde_json::from_slice(up_body).unwrap();
    assert_eq!(sent["model"], "gpt-4.1");
    assert_eq!(sent["reasoning_effort"], "medium");
    assert_eq!(sent["parallel_tool_calls"], true);
    assert_eq!(sent["tool_choice"], "auto");
    assert!(sent["tools"].is_array());
    let msgs = sent["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 8);
    assert_eq!(msgs[0]["content"], "You are a precise systems engineer.");
    assert_eq!(msgs[1]["content"], "Never drop error codes.");
    assert_eq!(msgs[3]["tool_calls"][0]["id"], "call_build_1");
    assert_eq!(msgs[4]["tool_call_id"], "call_build_1");
    assert!(
        msgs[4]["content"].as_str().unwrap().len() < bulky_build_log().len(),
        "older tool output must be compacted"
    );
    // Most recent tool output stays verbatim.
    assert_eq!(msgs[6]["content"], "recent tool output preserved verbatim");
    assert_eq!(msgs[7]["content"], "Why did the build fail?");
}

#[tokio::test]
async fn chat_completions_hybrid_revision_coordination_and_shared_receipts() {
    let auth = Arc::new(TokenRegistry::single_token("caller-token").unwrap());
    let Some(api_state) = build_api_state(auth.clone()) else {
        eprintln!("skip: no engine src");
        return;
    };

    // Mount the Context API sharing the exact same ApiState as the Gateway.
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_router = tameru_context_api::router(api_state.clone());
    let _api_task = tokio::spawn(async move {
        axum::serve(api_listener, api_router).await.unwrap();
    });

    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(api_state);
    let gw = serve_gateway(cfg).await;
    let cli = client();

    // 1. Native adapter commits revision 1 via Context API ingest.
    let (s, _, b) = post(
        &cli,
        api_addr,
        "/v1/context/sessions/hybrid-1/ingest",
        Some("caller-token"),
        Bytes::from(
            serde_json::to_vec(&json!({
                "event_id": "evt-1",
                "text": "remember the gateway build error",
                "kind": "fact"
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b:?}");
    let ingest_v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(ingest_v["revision"], 1, "{ingest_v}");

    // 2. Gateway call with stale X-Tameru-Revision: 0 fails CLOSED (409) without hitting upstream.
    let payload =
        Bytes::from(serde_json::to_vec(&sample_chat_payload("Why did the build fail?")).unwrap());
    let (s, h, b) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "hybrid-1"),
            ("x-tameru-revision", "0"),
        ],
        payload.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{b:?}");
    assert_eq!(h.get("x-tameru-revision").unwrap(), "1");
    assert!(String::from_utf8_lossy(&b).contains("stale_revision"));
    assert_eq!(seen.requests.lock().unwrap().len(), 0);

    // 3. Gateway call with matching X-Tameru-Revision: 1 succeeds and mints a durable receipt.
    let (s, h, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "hybrid-1"),
            ("x-tameru-revision", "1"),
        ],
        payload,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.get("x-tameru-status").unwrap(), "compacted");
    assert_eq!(h.get("x-tameru-revision").unwrap(), "1");
    let gw_receipt = h
        .get("x-tameru-receipt-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(seen.requests.lock().unwrap().len(), 1);

    // 4. Context API receipts endpoint sees the exact receipt minted by the gateway.
    let (s, _, b) = post(
        &cli,
        api_addr,
        "/v1/context/sessions/hybrid-1/receipts",
        Some("caller-token"),
        Bytes::from_static(b"{}"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b:?}");
    let rcpts: Value = serde_json::from_slice(&b).unwrap();
    let found = rcpts["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["receipt_id"].as_str() == Some(gw_receipt.as_str()));
    assert!(
        found,
        "gateway receipt {gw_receipt} missing from Context API receipts: {rcpts}"
    );
}

#[tokio::test]
async fn chat_completions_idempotency_key_deduplicates_and_rejects_conflict() {
    let auth = Arc::new(TokenRegistry::single_token("caller-token").unwrap());
    let Some(api_state) = build_api_state(auth.clone()) else {
        eprintln!("skip: no engine src");
        return;
    };
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(api_state);
    let gw = serve_gateway(cfg).await;
    let cli = client();

    let payload =
        Bytes::from(serde_json::to_vec(&sample_chat_payload("Why did the build fail?")).unwrap());
    let (s1, h1, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "idem-1"),
            ("x-tameru-idempotency-key", "req-42"),
        ],
        payload.clone(),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert!(h1.get("x-tameru-idempotent-replay").is_none());
    let rcpt1 = h1
        .get("x-tameru-receipt-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // Exact replay reuses compacted output and receipt without re-stepping.
    let (s2, h2, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "idem-1"),
            ("x-tameru-idempotency-key", "req-42"),
        ],
        payload,
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(h2.get("x-tameru-idempotent-replay").unwrap(), "true");
    assert_eq!(
        h2.get("x-tameru-receipt-id").unwrap().to_str().unwrap(),
        rcpt1
    );
    assert_eq!(seen.requests.lock().unwrap().len(), 2);

    // Reusing the same idempotency key with a DIFFERENT body fails CLOSED (409).
    let diff_payload =
        Bytes::from(serde_json::to_vec(&sample_chat_payload("Different question")).unwrap());
    let (s3, _, b3) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "idem-1"),
            ("x-tameru-idempotency-key", "req-42"),
        ],
        diff_payload,
    )
    .await;
    assert_eq!(s3, StatusCode::CONFLICT, "{b3:?}");
    assert!(String::from_utf8_lossy(&b3).contains("idempotency_conflict"));
    assert_eq!(seen.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn chat_completions_passthrough_mode_verbatim_intent_and_bad_headers() {
    let auth = Arc::new(TokenRegistry::single_token("caller-token").unwrap());
    let Some(api_state) = build_api_state(auth.clone()) else {
        eprintln!("skip: no engine src");
        return;
    };
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(api_state);
    let gw = serve_gateway(cfg).await;
    let cli = client();

    // 1. X-Tameru-Mode: passthrough forwards raw bytes byte-identical.
    let raw =
        Bytes::from(serde_json::to_vec(&sample_chat_payload("Why did the build fail?")).unwrap());
    let (s, h, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "pass-1"),
            ("x-tameru-mode", "passthrough"),
        ],
        raw.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.get("x-tameru-status").unwrap(), "passthrough");
    assert_eq!(seen.requests.lock().unwrap()[0].2, raw);

    // 2. User asking for verbatim output skips lossy compaction, forwards raw bytes, mints receipt.
    let verbatim_raw = Bytes::from(
        serde_json::to_vec(&sample_chat_payload("Show me the exact output verbatim")).unwrap(),
    );
    let (s, h, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[("x-tameru-session-id", "pass-1")],
        verbatim_raw.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.get("x-tameru-status").unwrap(), "unchanged");
    assert_eq!(h.get("x-tameru-messages-compacted").unwrap(), "0");
    assert!(h.get("x-tameru-receipt-id").is_some());
    assert_eq!(seen.requests.lock().unwrap()[1].2, verbatim_raw);

    // 3. Malformed Tameru headers fail CLOSED (400) before hitting upstream.
    for (k, v) in [
        ("x-tameru-mode", "invalid-mode"),
        ("x-tameru-revision", "-1"),
        ("x-tameru-revision", "abc"),
    ] {
        let (s, _, _) = post_with_headers(
            &cli,
            gw.addr,
            "/v1/chat/completions",
            Some("caller-token"),
            &[("x-tameru-session-id", "pass-1"), (k, v)],
            raw.clone(),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "expected 400 for {k}={v}");
    }
    assert_eq!(seen.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn chat_completions_fail_open_on_malformed_body_and_worker_outage() {
    let auth = Arc::new(TokenRegistry::single_token("caller-token").unwrap());
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;

    // 1. Broken worker pool (nonexistent python binary) triggers functional failure -> fail OPEN.
    let Some(src) = engine_src() else {
        eprintln!("skip: no engine src");
        return;
    };
    let broken_pool = tameru_workers::Pool::new(tameru_workers::WorkerConfig {
        python: std::path::PathBuf::from("/nonexistent/python-bin"),
        run_worker: service_root().join("python/run_worker.py"),
        engine_src: src,
        request_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(5),
        ..tameru_workers::WorkerConfig::default()
    })
    .expect("pool");
    let store = Arc::new(tameru_store::SqliteStore::open_memory().expect("store"));
    let broken_api = Arc::new(tameru_context_api::ApiState::new(
        broken_pool,
        store,
        auth.clone(),
        tameru_context_api::SessionDefaults::default(),
    ));
    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(broken_api);
    let gw = serve_gateway(cfg).await;
    let cli = client();

    let raw =
        Bytes::from(serde_json::to_vec(&sample_chat_payload("Why did the build fail?")).unwrap());
    let (s, h, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[("x-tameru-session-id", "failopen-1")],
        raw.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.get("x-tameru-status").unwrap(), "fallback-passthrough");
    assert_eq!(h.get("x-tameru-fallback-reason").unwrap(), "worker_failed");
    assert_eq!(seen.requests.lock().unwrap()[0].2, raw);

    // 2. Non-JSON body fails OPEN to raw passthrough so upstream returns native error.
    let bad_json = Bytes::from_static(b"not-valid-json");
    let (s, h, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[("x-tameru-session-id", "failopen-1")],
        bad_json.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.get("x-tameru-status").unwrap(), "fallback-passthrough");
    assert_eq!(
        h.get("x-tameru-fallback-reason").unwrap(),
        "non_object_body"
    );
    assert_eq!(seen.requests.lock().unwrap()[1].2, bad_json);
}

#[tokio::test]
async fn chat_completions_fail_closed_on_missing_read_right() {
    let auth = spec_auth(true, vec!["commit".to_string()]);
    let Some(api_state) = build_api_state(auth.clone()) else {
        eprintln!("skip: no engine src");
        return;
    };
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(api_state);
    let gw = serve_gateway(cfg).await;

    let raw =
        Bytes::from(serde_json::to_vec(&sample_chat_payload("Why did the build fail?")).unwrap());
    let (s, _, b) = post_with_headers(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[("x-tameru-session-id", "authz-1")],
        raw,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b:?}");
    assert_eq!(
        seen.requests.lock().unwrap().len(),
        0,
        "authz failure must fail closed and never hit upstream"
    );
}

#[tokio::test]
async fn chat_completions_sse_streaming_preserves_compaction_headers() {
    let auth = Arc::new(TokenRegistry::single_token("caller-token").unwrap());
    let Some(api_state) = build_api_state(auth.clone()) else {
        eprintln!("skip: no engine src");
        return;
    };
    let (up_addr, seen) = mock_upstream(|_p, _h, _b| async move {
        let stream = futures_util::stream::iter([
            Ok::<_, std::io::Error>(hyper::body::Frame::data(Bytes::from_static(
                b"data: {\"choices\":[{\"delta\":{\"content\":\"E0308\"}}]}\n\n",
            ))),
            Ok(hyper::body::Frame::data(Bytes::from_static(
                b"data: [DONE]\n\n",
            ))),
        ]);
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .body(StreamBody::new(stream).boxed_unsync())
            .unwrap()
    })
    .await;

    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(api_state);
    let gw = serve_gateway(cfg).await;

    let mut payload = sample_chat_payload("Why did the build fail?");
    payload["stream"] = json!(true);
    let raw = Bytes::from(serde_json::to_vec(&payload).unwrap());
    let (s, h, b) = post_with_headers(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[("x-tameru-session-id", "sse-1")],
        raw.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.get(CONTENT_TYPE).unwrap(), "text/event-stream");
    assert_eq!(h.get("x-tameru-status").unwrap(), "compacted");
    assert!(h.get("x-tameru-receipt-id").is_some());
    assert!(String::from_utf8_lossy(&b).contains("data: [DONE]"));
    assert!(seen.requests.lock().unwrap()[0].2.len() < raw.len());
}

#[tokio::test]
async fn chat_completions_idempotency_isolates_principals_and_enforces_revoked_rights() {
    // Three tokens in the SAME tenant ("t-shared") and branch ("main"):
    // - tok-alice: principal "alice", full rights (including read)
    // - tok-alice-revoked: SAME principal name "alice", epoch 1, but read right revoked
    // - tok-bob: DIFFERENT principal "bob", full rights
    // - tok-carol: DIFFERENT principal "carol", no read right
    let auth = Arc::new(
        TokenRegistry::from_specs(&[
            PrincipalSpec {
                token: "tok-alice".into(),
                principal: "alice".into(),
                tenant: Some("t-shared".into()),
                branch: "main".into(),
                rights: vec![],
                epoch: 1,
                ingest_authority: "observation".into(),
                provider_access: true,
            },
            PrincipalSpec {
                token: "tok-alice-revoked".into(),
                principal: "alice".into(),
                tenant: Some("t-shared".into()),
                branch: "main".into(),
                rights: vec!["commit".into()],
                epoch: 1,
                ingest_authority: "observation".into(),
                provider_access: true,
            },
            PrincipalSpec {
                token: "tok-bob".into(),
                principal: "bob".into(),
                tenant: Some("t-shared".into()),
                branch: "main".into(),
                rights: vec![],
                epoch: 1,
                ingest_authority: "observation".into(),
                provider_access: true,
            },
            PrincipalSpec {
                token: "tok-carol".into(),
                principal: "carol".into(),
                tenant: Some("t-shared".into()),
                branch: "main".into(),
                rights: vec!["commit".into()],
                epoch: 1,
                ingest_authority: "observation".into(),
                provider_access: true,
            },
        ])
        .unwrap(),
    );
    let Some(api_state) = build_api_state(auth.clone()) else {
        eprintln!("skip: no engine src");
        return;
    };
    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(api_state);
    let gw = serve_gateway(cfg).await;

    let raw =
        Bytes::from(serde_json::to_vec(&sample_chat_payload("Why did the build fail?")).unwrap());

    // 1. Alice compacts and caches under idempotency key "shared-key".
    let (s1, h1, _) = post_with_headers(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("tok-alice"),
        &[
            ("x-tameru-session-id", "idem-authz-1"),
            ("x-tameru-idempotency-key", "shared-key"),
        ],
        raw.clone(),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    let alice_receipt = h1
        .get("x-tameru-receipt-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(h1.get("x-tameru-idempotent-replay"), None);

    // 2. Same principal name ("alice") with revoked `read` right must fail
    // CLOSED with 403 and NEVER receive cached replay or receipt metadata.
    let (s_revoked, h_revoked, _) = post_with_headers(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("tok-alice-revoked"),
        &[
            ("x-tameru-session-id", "idem-authz-1"),
            ("x-tameru-idempotency-key", "shared-key"),
        ],
        raw.clone(),
    )
    .await;
    assert_eq!(s_revoked, StatusCode::FORBIDDEN);
    assert!(h_revoked.get("x-tameru-receipt-id").is_none());
    assert!(h_revoked.get("x-tameru-idempotent-replay").is_none());

    // 3. Different principal ("carol") in same tenant/branch without `read`
    // right must also fail CLOSED with 403.
    let (s_carol, h_carol, _) = post_with_headers(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("tok-carol"),
        &[
            ("x-tameru-session-id", "idem-authz-1"),
            ("x-tameru-idempotency-key", "shared-key"),
        ],
        raw.clone(),
    )
    .await;
    assert_eq!(s_carol, StatusCode::FORBIDDEN);
    assert!(h_carol.get("x-tameru-receipt-id").is_none());

    // 4. Different authorized principal ("bob") in same tenant/branch must NOT
    // receive Alice's cached replay; Bob executes under his own identity.
    let (s_bob, h_bob, _) = post_with_headers(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("tok-bob"),
        &[
            ("x-tameru-session-id", "idem-authz-1"),
            ("x-tameru-idempotency-key", "shared-key"),
        ],
        raw.clone(),
    )
    .await;
    assert_eq!(s_bob, StatusCode::OK);
    assert_eq!(h_bob.get("x-tameru-idempotent-replay"), None);
    let bob_receipt = h_bob
        .get("x-tameru-receipt-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_ne!(bob_receipt, alice_receipt);

    // Upstream saw Alice + Bob only (never revoked Alice or Carol).
    assert_eq!(seen.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn chat_completions_idempotency_enforces_revision_on_replay() {
    let auth = Arc::new(TokenRegistry::single_token("caller-token").unwrap());
    let Some(api_state) = build_api_state(auth.clone()) else {
        eprintln!("skip: no engine src");
        return;
    };
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_router = tameru_context_api::router(api_state.clone());
    let _api_task = tokio::spawn(async move {
        axum::serve(api_listener, api_router).await.unwrap();
    });

    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(api_state);
    let gw = serve_gateway(cfg).await;
    let cli = client();

    // Seed session at revision 1 via Context API ingest.
    let (si, _, bi) = post(
        &cli,
        api_addr,
        "/v1/context/sessions/idem-rev-1/ingest",
        Some("caller-token"),
        Bytes::from(
            serde_json::to_vec(&json!({
                "event_id": "evt-rev-1",
                "text": "initial fact at revision 1",
                "kind": "fact"
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(si, StatusCode::OK, "{bi:?}");

    let raw =
        Bytes::from(serde_json::to_vec(&sample_chat_payload("Why did the build fail?")).unwrap());

    // 1. Initial call with matching X-Tameru-Revision: 1 succeeds and caches.
    let (s1, h1, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "idem-rev-1"),
            ("x-tameru-revision", "1"),
            ("x-tameru-idempotency-key", "rev-key"),
        ],
        raw.clone(),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(h1.get("x-tameru-revision").unwrap(), "1");

    // 2. Exact retry with X-Tameru-Revision: 1 while live revision is still 1
    // returns idempotent replay.
    let (s2, h2, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "idem-rev-1"),
            ("x-tameru-revision", "1"),
            ("x-tameru-idempotency-key", "rev-key"),
        ],
        raw.clone(),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(h2.get("x-tameru-idempotent-replay").unwrap(), "true");

    // 3. Replay supplying a DIFFERENT mismatched X-Tameru-Revision (99) fails
    // CLOSED with 409 stale_revision instead of returning the cached 200.
    let (s3, h3, b3) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "idem-rev-1"),
            ("x-tameru-revision", "99"),
            ("x-tameru-idempotency-key", "rev-key"),
        ],
        raw.clone(),
    )
    .await;
    assert_eq!(s3, StatusCode::CONFLICT, "{b3:?}");
    assert_eq!(h3.get("x-tameru-revision").unwrap(), "1");

    // 4. Advance the session via Context API ingest (rev 1 -> rev 2).
    let (si2, _, bi2) = post(
        &cli,
        api_addr,
        "/v1/context/sessions/idem-rev-1/ingest",
        Some("caller-token"),
        Bytes::from(
            serde_json::to_vec(&json!({
                "event_id": "evt-rev-2",
                "text": "second fact advancing to revision 2",
                "kind": "fact"
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(si2, StatusCode::OK, "{bi2:?}");

    // 5. Replaying ("rev-key", X-Tameru-Revision: 1) now that live revision
    // moved to 2 must fail CLOSED with 409 stale_revision (actual: 2).
    let (s5, h5, b5) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "idem-rev-1"),
            ("x-tameru-revision", "1"),
            ("x-tameru-idempotency-key", "rev-key"),
        ],
        raw.clone(),
    )
    .await;
    assert_eq!(s5, StatusCode::CONFLICT, "{b5:?}");
    assert_eq!(h5.get("x-tameru-revision").unwrap(), "2");

    // Only calls 1 and 2 reached upstream; rejected calls 3 and 5 did not.
    assert_eq!(seen.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn chat_completions_oversized_candidates_skip_per_candidate_and_preserve_revision() {
    let auth = Arc::new(TokenRegistry::single_token("caller-token").unwrap());
    let Some(api_state) = build_api_state(auth.clone()) else {
        eprintln!("skip: no engine src");
        return;
    };
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_router = tameru_context_api::router(api_state.clone());
    let _api_task = tokio::spawn(async move {
        axum::serve(api_listener, api_router).await.unwrap();
    });

    let (up_addr, seen) =
        mock_upstream(|_p, _h, _b| async move { json_resp(StatusCode::OK, &json!({"ok": true})) })
            .await;
    let mut cfg = gw_config(Some(upstream_for(up_addr, Some("sk-provider"))), None);
    cfg.auth = auth;
    cfg.context = Some(api_state);
    let gw = serve_gateway(cfg).await;
    let cli = client();

    // Seed session at revision 1 via Context API ingest so non-zero revision
    // preservation is tested directly.
    let (si, _, bi) = post(
        &cli,
        api_addr,
        "/v1/context/sessions/oversize-1/ingest",
        Some("caller-token"),
        Bytes::from(
            serde_json::to_vec(&json!({
                "event_id": "evt-over-1",
                "text": "seed session at revision 1",
                "kind": "fact"
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(si, StatusCode::OK, "{bi:?}");

    // 1. Mixed request: one normal compressible tool + one near-limit tool
    // (> MAX_V4_TEXT_CHARS = 1,048,576 chars, < MAX_V4_FRAME_BYTES = 2 MiB)
    // + protected latest tool. Pre-validation skips ONLY the oversized tool
    // without aborting the batch or falling back to fallback-passthrough.
    let over_text_cap = "x".repeat(tameru_context_api::MAX_V4_TEXT_CHARS + 512);
    let mixed_payload = json!({
        "model": "gpt-4o-mini",
        "messages": [
            {"role": "system", "content": "You are concise."},
            {"role": "user", "content": "Why did the build fail?"},
            {"role": "tool", "tool_call_id": "call_ok", "content": bulky_build_log()},
            {"role": "tool", "tool_call_id": "call_huge", "content": over_text_cap},
            {"role": "tool", "tool_call_id": "call_latest", "content": "latest tool output"}
        ]
    });
    let mixed_raw = Bytes::from(serde_json::to_vec(&mixed_payload).unwrap());
    let (s1, h1, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "oversize-1"),
            ("x-tameru-revision", "1"),
        ],
        mixed_raw.clone(),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(h1.get("x-tameru-status").unwrap(), "compacted");
    assert_eq!(h1.get("x-tameru-messages-compacted").unwrap(), "1");
    assert_eq!(h1.get("x-tameru-revision").unwrap(), "1");

    let forwarded_mixed: Value =
        serde_json::from_slice(&seen.requests.lock().unwrap()[0].2).unwrap();
    assert_eq!(
        forwarded_mixed["messages"][3]["content"]
            .as_str()
            .unwrap()
            .len(),
        tameru_context_api::MAX_V4_TEXT_CHARS + 512,
        "oversized tool message must be skipped verbatim"
    );

    // 2. All-candidates-too-large request at matching X-Tameru-Revision: 1:
    // every candidate is skipped cleanly, original body forwards unchanged,
    // and X-Tameru-Revision reports the ACTUAL session revision (1, NOT 0).
    let over_frame_cap = "y".repeat(2 * 1024 * 1024 + 1024);
    let all_large_payload = json!({
        "model": "gpt-4o-mini",
        "messages": [
            {"role": "user", "content": "Summarize"},
            {"role": "tool", "tool_call_id": "call_too_big", "content": over_frame_cap},
            {"role": "tool", "tool_call_id": "call_latest", "content": "latest"}
        ]
    });
    let all_large_raw = Bytes::from(serde_json::to_vec(&all_large_payload).unwrap());
    let (s2, h2, _) = post_with_headers(
        &cli,
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        &[
            ("x-tameru-session-id", "oversize-1"),
            ("x-tameru-revision", "1"),
        ],
        all_large_raw.clone(),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(h2.get("x-tameru-status").unwrap(), "unchanged");
    assert_eq!(
        h2.get("x-tameru-revision").unwrap(),
        "1",
        "all-skipped request must report actual session revision (1), never 0"
    );
    assert_eq!(seen.requests.lock().unwrap()[1].2, all_large_raw);
}
