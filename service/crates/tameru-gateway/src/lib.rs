//! Byte-transparent provider gateway.
//!
//! Fixed routes only — there is no arbitrary proxy surface:
//!
//! - `POST /v1/chat/completions` → OpenAI upstream `/v1/chat/completions`
//! - `POST /v1/responses`        → OpenAI upstream `/v1/responses`
//! - `POST /v1/messages`         → Anthropic upstream `/v1/messages`
//!
//! Request/response bodies are forwarded as raw bytes end-to-end (never
//! decoded or re-encoded — escaped lone surrogates, non-Latin scripts and
//! opaque provider items pass through byte-identical). SSE streams are
//! piped chunk-for-chunk; a client disconnect drops the upstream body,
//! which cancels the in-flight stream safely.
//!
//! Caps: request bodies ≤ `max_body_bytes` (enforced while reading,
//! before any upstream byte is sent), response bodies ≤ the same cap
//! (counted stream — oversize aborts mid-stream). The 64 KiB header cap
//! is enforced by the server's `hyper::server::conn::http1` read buffer,
//! which fronts every route uniformly.
//!
//! Credential isolation: the caller's `Authorization`, `x-api-key` and
//! `cookie` headers are stripped before forwarding; the configured
//! provider key is injected only toward its own upstream
//! (`Authorization: Bearer` for OpenAI routes, `x-api-key` for
//! Anthropic). Keys are never logged.

pub mod compact;

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE, HOST};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::collections::HashSet;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tameru_auth::upstream::Upstream;
use tameru_auth::TokenRegistry;
use tameru_context_api::ApiState;

pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Which configured upstream a provider route forwards to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    OpenAi,
    Anthropic,
}

/// One provider route: public path == upstream path suffix, plus the
/// header used to inject the provider credential.
struct Route {
    provider: Provider,
    upstream_path: &'static str,
    /// `authorization` (Bearer) vs `x-api-key`.
    cred_header: &'static str,
}

const ROUTES: &[Route] = &[
    Route {
        provider: Provider::OpenAi,
        upstream_path: "/v1/chat/completions",
        cred_header: "authorization",
    },
    Route {
        provider: Provider::OpenAi,
        upstream_path: "/v1/responses",
        cred_header: "authorization",
    },
    Route {
        provider: Provider::Anthropic,
        upstream_path: "/v1/messages",
        cred_header: "x-api-key",
    },
];

fn route_for(path: &str) -> Option<&'static Route> {
    ROUTES.iter().find(|r| r.upstream_path == path)
}

/// `true` when `path` is one of the three provider endpoints.
pub fn is_provider_path(path: &str) -> bool {
    route_for(path).is_some()
}

type BoxBody = http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>;
type Https = hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;
type ClientConn = Client<Https, Full<Bytes>>;

pub struct GatewayConfig {
    /// Validated OpenAI upstream; `None` → the two OpenAI routes 503.
    pub openai: Option<Upstream>,
    /// Validated Anthropic upstream; `None` → `/v1/messages` 503s.
    pub anthropic: Option<Upstream>,
    /// Shared caller-auth registry (same tokens as the Context API).
    pub auth: Arc<TokenRegistry>,
    /// Shared Context API state (`Pool`, `SqliteStore`, session locks) for
    /// gateway-mode Chat Completions compaction. `None` runs pure passthrough.
    pub context: Option<Arc<ApiState>>,
    /// Pass-through body cap both directions.
    pub max_body_bytes: usize,
    /// Deadline for reading the inbound request body.
    pub body_read_timeout: Duration,
    /// Deadline for the upstream round-trip (headers + body start).
    pub upstream_timeout: Duration,
}

pub struct Gateway {
    state: Arc<GatewayState>,
}

/// Shared gateway state handed to the server's connection tasks.
pub struct GatewayState {
    cfg: GatewayConfig,
    client: ClientConn,
    idempotency: compact::IdempotencyCache,
}

impl Gateway {
    pub fn new(cfg: GatewayConfig) -> Self {
        let https = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        let client = Client::builder(TokioExecutor::new()).build(https);
        Self {
            state: Arc::new(GatewayState {
                cfg,
                client,
                idempotency: compact::IdempotencyCache::default(),
            }),
        }
    }

    pub fn state(&self) -> Arc<GatewayState> {
        self.state.clone()
    }
}

fn full_body(bytes: Bytes) -> BoxBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn err_response(code: StatusCode, code_str: &str) -> Response<BoxBody> {
    err_response_with_revision(code, code_str, None)
}

fn err_response_with_revision(
    code: StatusCode,
    code_str: &str,
    actual_revision: Option<i64>,
) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(code)
        .header(CONTENT_TYPE, "application/json");
    if let Some(rev) = actual_revision {
        if let Ok(hv) = HeaderValue::from_str(&rev.to_string()) {
            builder = builder.header(compact::HEADER_REVISION, hv);
        }
    }
    builder
        .body(full_body(Bytes::from(
            serde_json::to_vec(
                &serde_json::json!({"error": {"type": "gateway_error", "code": code_str}}),
            )
            .unwrap_or_default(),
        )))
        .unwrap()
}

/// Read a request body with a hard byte cap — oversize is refused before
/// a single upstream byte is sent. The declared `Content-Length` is
/// checked up-front, the running total is checked BEFORE appending each
/// frame, and the whole read is bounded by `timeout`.
async fn read_body_capped(
    body: Incoming,
    cap: usize,
    headers: &HeaderMap,
    timeout: Duration,
) -> Result<Bytes, (StatusCode, &'static str)> {
    if let Some(cl) = headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
    {
        if cl > cap as u64 {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"));
        }
    }
    let read = async {
        let mut body = body;
        let mut out = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| (StatusCode::BAD_REQUEST, "bad_request"))?;
            if let Ok(d) = frame.into_data() {
                if out.len().saturating_add(d.len()) > cap {
                    return Err((StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"));
                }
                out.extend_from_slice(&d);
            }
        }
        Ok::<Bytes, (StatusCode, &'static str)>(Bytes::from(out))
    };
    match tokio::time::timeout(timeout, read).await {
        Ok(r) => r,
        Err(_) => Err((StatusCode::REQUEST_TIMEOUT, "request_timeout")),
    }
}

/// Hop-by-hop headers (RFC 9110 §7.6.1) plus caller credentials — the
/// isolation rule: caller auth material never reaches the provider.
const STRIP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "authorization",
    "x-api-key",
    "cookie",
    "content-length",
];

/// Header names a `Connection` header value declares as hop-by-hop —
/// they must be stripped wherever the message is forwarded.
fn connection_tokens(headers: &HeaderMap) -> HashSet<String> {
    let mut set = HashSet::new();
    for v in headers.get_all("connection") {
        if let Ok(s) = v.to_str() {
            for tok in s.split(',') {
                let t = tok.trim();
                if !t.is_empty() {
                    set.insert(t.to_ascii_lowercase());
                }
            }
        }
    }
    set
}

fn forwardable_headers(src: &HeaderMap) -> HeaderMap {
    let conn = connection_tokens(src);
    let mut out = HeaderMap::new();
    for (name, value) in src.iter() {
        let n = name.as_str();
        if STRIP_HEADERS.contains(&n) || conn.contains(n) || n.starts_with("x-tameru-") {
            continue;
        }
        if let Ok(hn) = HeaderName::from_bytes(n.as_bytes()) {
            // append (not insert): multi-value headers must survive
            // forwarding losslessly.
            out.append(hn, value.clone());
        }
    }
    out
}

fn authority_of(uri: &Uri) -> Option<String> {
    uri.authority().map(|a| a.as_str().to_string())
}

/// Dispatch one inbound request. Only the three provider paths are
/// routed here by the server; anything else 404s.
pub async fn handle(
    req: Request<Incoming>,
    st: Arc<GatewayState>,
) -> Result<Response<BoxBody>, Infallible> {
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|q| q.to_string());
    let Some(route) = route_for(&path) else {
        return Ok(err_response(StatusCode::NOT_FOUND, "not_found"));
    };
    if req.method() != Method::POST {
        return Ok(err_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
        ));
    }
    // Caller auth BEFORE any body byte is read — a rejected token means
    // zero payload bytes flow toward the provider. More than one
    // Authorization header is ambiguous: refuse rather than guess which
    // credential the caller meant.
    if req.headers().get_all(AUTHORIZATION).iter().count() > 1 {
        return Ok(err_response(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let auth_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let principal = match st.cfg.auth.authenticate(auth_header.as_deref()) {
        Ok(p) => p,
        Err(_) => return Ok(err_response(StatusCode::UNAUTHORIZED, "unauthorized")),
    };
    // Any valid token is not enough: spending the operator's provider
    // key needs the explicit provider_access grant — decided before the
    // upstream-configured check and before any body byte is read.
    if !principal.provider_access {
        return Ok(err_response(StatusCode::FORBIDDEN, "missing_right"));
    }
    let upstream = match route.provider {
        Provider::OpenAi => st.cfg.openai.as_ref(),
        Provider::Anthropic => st.cfg.anthropic.as_ref(),
    };
    let Some(upstream) = upstream else {
        return Ok(err_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream_not_configured",
        ));
    };

    let (parts, incoming) = req.into_parts();
    let tameru_headers = if route.upstream_path == "/v1/chat/completions" {
        match compact::parse_tameru_headers(&parts.headers) {
            Ok(h) => Some(h),
            Err(reject) => {
                return Ok(err_response_with_revision(
                    reject.status,
                    reject.code,
                    reject.actual_revision,
                ));
            }
        }
    } else {
        None
    };

    let body = match read_body_capped(
        incoming,
        st.cfg.max_body_bytes,
        &parts.headers,
        st.cfg.body_read_timeout,
    )
    .await
    {
        Ok(b) => b,
        Err((status, code)) => return Ok(err_response(status, code)),
    };

    let (body, compaction_headers) = if let Some(ref th) = tameru_headers {
        match compact::maybe_compact_chat_completions(
            st.cfg.context.as_deref(),
            &st.idempotency,
            &principal,
            th,
            body,
        )
        .await
        {
            Ok((b, meta)) => (b, Some(meta)),
            Err(reject) => {
                return Ok(err_response_with_revision(
                    reject.status,
                    reject.code,
                    reject.actual_revision,
                ));
            }
        }
    } else {
        (body, None)
    };

    // Upstream URI: configured base (SSRF-validated at startup) + fixed
    // route path + original query string.
    let mut uri_str = format!("{}{}", upstream.base, route.upstream_path);
    if let Some(q) = &query {
        uri_str.push('?');
        uri_str.push_str(q);
    }
    let uri: Uri = match uri_str.parse() {
        Ok(u) => u,
        Err(_) => return Ok(err_response(StatusCode::BAD_GATEWAY, "bad_upstream_uri")),
    };

    let mut headers = forwardable_headers(&parts.headers);
    // Inject the provider credential for THIS upstream only. A key that
    // cannot form a valid header value must fail loudly — silently
    // forwarding without it would leak the request unauthenticated.
    if let Some(key) = &upstream.api_key {
        let value = if route.cred_header == "authorization" {
            format!("Bearer {key}")
        } else {
            key.clone()
        };
        let Ok(hv) = HeaderValue::from_str(&value) else {
            return Ok(err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
            ));
        };
        if let Ok(hn) = HeaderName::from_bytes(route.cred_header.as_bytes()) {
            headers.insert(hn, hv);
        }
    }
    if let Some(auth) = authority_of(&uri) {
        if let Ok(hv) = HeaderValue::from_str(&auth) {
            headers.insert(HOST, hv);
        }
    }
    if !headers.contains_key(CONTENT_TYPE) {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }

    let mut up_req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .body(Full::new(body))
        .expect("upstream request build");
    *up_req.headers_mut() = headers;

    let up_resp =
        match tokio::time::timeout(st.cfg.upstream_timeout, st.client.request(up_req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => return Ok(err_response(StatusCode::BAD_GATEWAY, "upstream_error")),
            Err(_) => return Ok(err_response(StatusCode::GATEWAY_TIMEOUT, "gateway_timeout")),
        };
    Ok(stream_response(
        up_resp,
        st.cfg.max_body_bytes,
        compaction_headers.as_ref(),
    ))
}

/// Wrap the upstream response: status + headers pass through (minus
/// hop-by-hop, `content-length`, and any upstream-injected `x-tameru-*`
/// headers), body streams through a hard byte counter.
fn stream_response(
    up_resp: Response<Incoming>,
    max_body: usize,
    compaction_headers: Option<&compact::CompactionHeaders>,
) -> Response<BoxBody> {
    let (parts, up_body) = up_resp.into_parts();
    let conn = connection_tokens(&parts.headers);
    let mut headers = HeaderMap::new();
    for (name, value) in parts.headers.iter() {
        let n = name.as_str();
        if !STRIP_HEADERS.contains(&n)
            && !conn.contains(n)
            && n != "content-length"
            && !n.starts_with("x-tameru-")
        {
            if let Ok(hn) = HeaderName::from_bytes(n.as_bytes()) {
                headers.append(hn, value.clone());
            }
        }
    }
    if let Some(meta) = compaction_headers {
        meta.apply(&mut headers);
    }
    let counted = CountedBody {
        inner: Box::pin(
            up_body
                .into_data_stream()
                .map(|res| res.map(hyper::body::Frame::data)),
        ),
        remaining: max_body,
    };
    let stream_body = StreamBody::new(counted);
    let mut resp = Response::builder()
        .status(parts.status)
        .body(
            stream_body
                .map_err(|e| std::io::Error::other(e.to_string()))
                .boxed_unsync(),
        )
        .expect("response build");
    *resp.headers_mut() = headers;
    resp
}

/// Response body wrapper enforcing the pass-through cap: counts data-frame
/// bytes and fails the stream (aborting the response) past it.
struct CountedBody {
    inner: Pin<Box<dyn Stream<Item = Result<hyper::body::Frame<Bytes>, hyper::Error>> + Send>>,
    remaining: usize,
}

impl Stream for CountedBody {
    type Item = Result<hyper::body::Frame<Bytes>, std::io::Error>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            std::task::Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > self.remaining {
                        return std::task::Poll::Ready(Some(Err(std::io::Error::other(
                            "response_too_large",
                        ))));
                    }
                    self.remaining -= data.len();
                }
                std::task::Poll::Ready(Some(Ok(frame)))
            }
            std::task::Poll::Ready(Some(Err(e))) => {
                std::task::Poll::Ready(Some(Err(std::io::Error::other(e.to_string()))))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}
