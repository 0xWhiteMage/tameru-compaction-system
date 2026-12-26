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
use tameru_auth::TokenRegistry;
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

    let (status, _h, body) = post(
        &client(),
        gw.addr,
        "/v1/chat/completions",
        Some("caller-token"),
        Bytes::from(payload),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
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
