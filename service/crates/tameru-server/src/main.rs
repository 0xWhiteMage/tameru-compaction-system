//! `tameru-server` — the Option A service-plane binary.
//!
//! One loopback listener fronting three surfaces:
//!
//! - `GET /healthz` + `/v1/context/sessions/{session}/{op}` — the
//!   authenticated Context API (tameru-context-api over tameru-workers).
//! - `POST /v1/chat/completions`, `/v1/responses`, `/v1/messages` — the
//!   byte-transparent provider gateway (tameru-gateway).
//! - Everything else — 404.
//!
//! Backed by the SQLite-WAL CAS store (`--db`) and the sandboxed Python
//! worker pool (`--engine-src` + `--worker-script`). Binds loopback only
//! unless `--allow-non-loopback` is passed; bearer auth is mandatory.
//!
//! Content-free by construction: the banner and all logs carry codes and
//! identifiers only — never payload text, tokens or provider keys.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tameru_auth::upstream::Upstream;
use tameru_auth::{ensure_bind_allowed, TokenRegistry};
use tameru_context_api::{router as context_router, ApiState, SessionDefaults};
use tameru_gateway::{self, Gateway, GatewayConfig};
use tameru_store::SqliteStore;
use tameru_workers::{ExpectedIdentity, Pool, WorkerConfig};
use tower_service::Service;

/// Header-section cap shared by every route (64 KiB + read slack).
const MAX_HEADER_BYTES: usize = 64 * 1024;

type BoxBody = http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>;

/// Resolves on the first shutdown signal for this platform: SIGINT or
/// SIGTERM on unix; any console control event on Windows (Ctrl+C,
/// Ctrl+Break, console close, logoff, shutdown).
#[cfg(unix)]
async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("sigterm handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(windows)]
async fn shutdown_signal() {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};
    let mut c = ctrl_c().expect("ctrl_c");
    let mut b = ctrl_break().expect("ctrl_break");
    let mut cl = ctrl_close().expect("ctrl_close");
    let mut lo = ctrl_logoff().expect("ctrl_logoff");
    let mut sh = ctrl_shutdown().expect("ctrl_shutdown");
    tokio::select! {
        _ = c.recv() => {}
        _ = b.recv() => {}
        _ = cl.recv() => {}
        _ = lo.recv() => {}
        _ = sh.recv() => {}
    }
}

#[cfg(not(any(unix, windows)))]
async fn shutdown_signal() {
    std::future::pending::<()>().await;
}

fn full_body(bytes: Bytes) -> BoxBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn json_err(code: StatusCode, err_code: &str) -> Response<BoxBody> {
    Response::builder()
        .status(code)
        .header(CONTENT_TYPE, "application/json")
        .body(full_body(Bytes::from(
            serde_json::to_vec(&serde_json::json!({"ok": false, "error": err_code}))
                .unwrap_or_default(),
        )))
        .unwrap()
}

// ------------------------------------------------------------------ args

/// CLI args. Manual `Debug` — secret-bearing fields (tokens, provider
/// keys) must never appear in a `{:?}` dump (logs, panic reports).
#[derive(Default)]
struct Args {
    bind: Option<String>,
    db: Option<String>,
    worker_script: Option<String>,
    engine_src: Option<String>,
    python: Option<String>,
    upstream_openai: Option<String>,
    upstream_anthropic: Option<String>,
    upstream_openai_key: Option<String>,
    upstream_anthropic_key: Option<String>,
    upstream_openai_key_file: Option<String>,
    upstream_anthropic_key_file: Option<String>,
    auth_token: Option<String>,
    auth_token_file: Option<String>,
    auth_tokens_file: Option<String>,
    allow_non_loopback: bool,
    tls_terminated_externally: bool,
    expected_bundle_digest: Option<String>,
    memory_limit_mb: Option<usize>,
}

impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Args")
            .field("bind", &self.bind)
            .field("db", &self.db)
            .field("worker_script", &self.worker_script)
            .field("engine_src", &self.engine_src)
            .field("python", &self.python)
            .field("upstream_openai", &self.upstream_openai)
            .field("upstream_anthropic", &self.upstream_anthropic)
            .field(
                "upstream_openai_key",
                &self.upstream_openai_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "upstream_anthropic_key",
                &self.upstream_anthropic_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("upstream_openai_key_file", &self.upstream_openai_key_file)
            .field(
                "upstream_anthropic_key_file",
                &self.upstream_anthropic_key_file,
            )
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("auth_token_file", &self.auth_token_file)
            .field("auth_tokens_file", &self.auth_tokens_file)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .field("tls_terminated_externally", &self.tls_terminated_externally)
            .field("expected_bundle_digest", &self.expected_bundle_digest)
            .field("memory_limit_mb", &self.memory_limit_mb)
            .finish()
    }
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I: Iterator<Item = String>>(args: I) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = args;
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (arg, None),
        };
        let mut take = |name: &str| -> Result<Option<String>, String> {
            if inline.is_some() {
                return Ok(inline.clone());
            }
            it.next()
                .map(Some)
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag.as_str() {
            "--bind" => a.bind = take("--bind")?,
            "--db" => a.db = take("--db")?,
            "--worker-script" => a.worker_script = take("--worker-script")?,
            "--engine-src" => a.engine_src = take("--engine-src")?,
            "--python" => a.python = take("--python")?,
            "--upstream-openai" => a.upstream_openai = take("--upstream-openai")?,
            "--upstream-anthropic" => a.upstream_anthropic = take("--upstream-anthropic")?,
            "--upstream-openai-key" => a.upstream_openai_key = take("--upstream-openai-key")?,
            "--upstream-anthropic-key" => {
                a.upstream_anthropic_key = take("--upstream-anthropic-key")?
            }
            "--upstream-openai-key-file" => {
                a.upstream_openai_key_file = take("--upstream-openai-key-file")?
            }
            "--upstream-anthropic-key-file" => {
                a.upstream_anthropic_key_file = take("--upstream-anthropic-key-file")?
            }
            "--auth-token" => a.auth_token = take("--auth-token")?,
            "--auth-token-file" => a.auth_token_file = take("--auth-token-file")?,
            "--auth-tokens-file" => a.auth_tokens_file = take("--auth-tokens-file")?,
            "--expected-bundle-digest" => {
                a.expected_bundle_digest = take("--expected-bundle-digest")?
            }
            "--memory-limit-mb" => {
                let v = take("--memory-limit-mb")?.ok_or("missing value for --memory-limit-mb")?;
                let mb = v.parse::<usize>().map_err(|_| "bad --memory-limit-mb")?;
                if !(32..=65536).contains(&mb) {
                    return Err("--memory-limit-mb must be in 32..=65536".to_string());
                }
                a.memory_limit_mb = Some(mb);
            }
            // Boolean flags take no value: `--flag=false` must fail
            // loudly instead of silently enabling the flag.
            "--allow-non-loopback" => {
                if inline.is_some() {
                    return Err("--allow-non-loopback takes no value".to_string());
                }
                a.allow_non_loopback = true;
            }
            "--tls-terminated-externally" => {
                if inline.is_some() {
                    return Err("--tls-terminated-externally takes no value".to_string());
                }
                a.tls_terminated_externally = true;
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(a)
}

fn print_usage() {
    eprintln!(
        "tameru-server [flags]\n\
         \x20 --bind <addr>               listen address (default 127.0.0.1:8787)\n\
         \x20 --db <path>                 SQLite CAS store path (default tameru.db)\n\
         \x20 --engine-src <dir>          verified tameru engine src/ tree (env TAMERU_ENGINE_SRC;\n\
         \x20                              auto-discovered: ./src, ../src, binary-relative)\n\
         \x20 --worker-script <path>      python/run_worker.py (env TAMERU_WORKER_SCRIPT;\n\
         \x20                              auto-discovered: service/python/, python/, binary-relative)\n\
         \x20 --python <path>             python interpreter (default python)\n\
         \x20 --upstream-openai <url>     OpenAI-compatible upstream base URL\n\
         \x20 --upstream-anthropic <url>  Anthropic upstream base URL\n\
         \x20 --upstream-openai-key <k>   provider key (env TAMERU_UPSTREAM_OPENAI_KEY;\n\
         \x20                              prefer --upstream-openai-key-file)\n\
         \x20 --upstream-anthropic-key <k> provider key (env TAMERU_UPSTREAM_ANTHROPIC_KEY;\n\
         \x20                              prefer --upstream-anthropic-key-file)\n\
         \x20 --upstream-openai-key-file <path>   read provider key from file\n\
         \x20 --upstream-anthropic-key-file <path> read provider key from file\n\
         \x20 --auth-token <token>        single bearer token (env TAMERU_AUTH_TOKEN;\n\
         \x20                              prefer --auth-token-file)\n\
         \x20 --auth-token-file <path>    read single bearer token from file\n\
         \x20 --auth-tokens-file <path>   JSON principal specs (env TAMERU_AUTH_TOKENS_FILE)\n\
         \x20 --expected-bundle-digest <sha256>  pin the engine bundle digest\n\
         \x20 --memory-limit-mb <n>       per-worker memory cap MiB (default 512)\n\
         \x20 --allow-non-loopback        permit non-loopback bind (auth still required)\n\
         \x20 --tls-terminated-externally attest TLS is terminated in front\n\
         \x20                              (env TAMERU_TLS_TERMINATED_EXTERNALLY=1);\n\
         \x20                              required for non-loopback binds"
    );
}

fn opt_env(flag: Option<String>, env: &str) -> Option<String> {
    flag.or_else(|| std::env::var(env).ok())
}

/// Read a single-secret file: contents trimmed of surrounding
/// whitespace; missing/unreadable/empty files are errors. Capped at
/// 64 KiB — a "secret" larger than that is a mistake, not a credential.
fn read_secret_file(path: &str) -> Result<String, String> {
    use std::io::Read;
    let mut buf = String::new();
    std::fs::File::open(path)
        .map_err(|e| format!("cannot read secret file {path}: {e}"))?
        .take(64 * 1024 + 1)
        .read_to_string(&mut buf)
        .map_err(|e| format!("cannot read secret file {path}: {e}"))?;
    if buf.len() > 64 * 1024 {
        return Err(format!("secret file {path} exceeds 64 KiB"));
    }
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        return Err(format!("secret file {path} is empty"));
    }
    Ok(trimmed.to_string())
}

/// Secret resolution order: direct CLI value, then `--*-file`, then the
/// env var. File contents are trimmed; a missing file fails closed.
fn resolve_secret(
    direct: Option<String>,
    file: Option<String>,
    env: &str,
) -> Result<Option<String>, String> {
    if let Some(v) = direct {
        return Ok(Some(v));
    }
    if let Some(f) = file {
        return read_secret_file(&f).map(Some);
    }
    Ok(std::env::var(env).ok())
}

/// Non-loopback binds serve plaintext HTTP — they may only run behind a
/// TLS-terminating proxy the operator explicitly attests to.
fn tls_guard_ok(bind: SocketAddr, tls_external: bool) -> bool {
    bind.ip().is_loopback() || tls_external
}

// ------------------------------------------------------- auto-discovery

fn exe_parent() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(Path::to_path_buf)
}

/// Engine `src/` trees probed in order: the unified repo's `src/` when
/// run from the repo root or `service/`, then layouts relative to the
/// running binary (`target/<profile>/` and `target/<profile>/deps/`).
fn engine_src_candidates(cwd: Option<&Path>, exe_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(4);
    if let Some(c) = cwd {
        out.push(c.join("src"));
        out.push(c.join("../src"));
    }
    if let Some(e) = exe_dir {
        out.push(e.join("../../../src"));
        out.push(e.join("../../../../src"));
    }
    out
}

/// Worker script candidates probed in order: `service/python/run_worker.py`
/// from the repo root, `python/run_worker.py` from `service/`, then the
/// same two layouts relative to the running binary.
fn worker_script_candidates(cwd: Option<&Path>, exe_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(4);
    if let Some(c) = cwd {
        out.push(c.join("service/python/run_worker.py"));
        out.push(c.join("python/run_worker.py"));
    }
    if let Some(e) = exe_dir {
        out.push(e.join("../../python/run_worker.py"));
        out.push(e.join("../../../python/run_worker.py"));
    }
    out
}

fn first_with_marker(candidates: Vec<PathBuf>, marker: &str) -> Option<PathBuf> {
    candidates.into_iter().find(|p| p.join(marker).is_file())
}

/// First candidate carrying the v4 protocol marker — auto-discovery for
/// `--engine-src`/`TAMERU_ENGINE_SRC`.
fn discover_engine_src() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok();
    first_with_marker(
        engine_src_candidates(cwd.as_deref(), exe_parent().as_deref()),
        "tameru/protocol/v4.py",
    )
}

/// First existing candidate — auto-discovery for
/// `--worker-script`/`TAMERU_WORKER_SCRIPT`.
fn discover_worker_script() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok();
    worker_script_candidates(cwd.as_deref(), exe_parent().as_deref())
        .into_iter()
        .find(|p| p.is_file())
}

/// Resolution order for path flags: explicit flag, then env var, then
/// auto-discovery.
fn resolve_path(
    flag: Option<String>,
    env: Option<String>,
    discovered: Option<PathBuf>,
) -> Option<String> {
    flag.or(env)
        .or_else(|| discovered.map(|p| p.display().to_string()))
}

// ------------------------------------------------------------------ main

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("tameru-server: {e}");
            print_usage();
            return std::process::ExitCode::from(2);
        }
    };

    // CLI secret warnings: argv is world-readable via process listings.
    if args.auth_token.is_some() {
        eprintln!(
            "tameru-server: warning: --auth-token exposes the credential in the \
             process list; prefer TAMERU_AUTH_TOKEN, --auth-token-file or \
             --auth-tokens-file"
        );
    }
    if args.upstream_openai_key.is_some() {
        eprintln!(
            "tameru-server: warning: --upstream-openai-key exposes the key in the \
             process list; prefer TAMERU_UPSTREAM_OPENAI_KEY or \
             --upstream-openai-key-file"
        );
    }
    if args.upstream_anthropic_key.is_some() {
        eprintln!(
            "tameru-server: warning: --upstream-anthropic-key exposes the key in \
             the process list; prefer TAMERU_UPSTREAM_ANTHROPIC_KEY or \
             --upstream-anthropic-key-file"
        );
    }

    // MiB → bytes once, with an overflow check (parse bounds the value
    // to 32..=65536, but keep the multiply honest on narrow usize).
    let worker_mem_bytes = match args.memory_limit_mb {
        Some(mb) => match mb.checked_mul(1024 * 1024) {
            Some(b) => Some(b),
            None => {
                eprintln!("tameru-server: --memory-limit-mb overflows usize");
                return std::process::ExitCode::from(2);
            }
        },
        None => None,
    };

    // ---- auth registry (mandatory) ----
    let auth = if let Some(file) = opt_env(args.auth_tokens_file.clone(), "TAMERU_AUTH_TOKENS_FILE")
    {
        match TokenRegistry::from_file(&PathBuf::from(&file)) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("tameru-server: auth tokens file rejected: {e}");
                return std::process::ExitCode::from(2);
            }
        }
    } else {
        let single = match resolve_secret(
            args.auth_token.clone(),
            args.auth_token_file.clone(),
            "TAMERU_AUTH_TOKEN",
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("tameru-server: {e}");
                return std::process::ExitCode::from(2);
            }
        };
        match single {
            Some(token) => match TokenRegistry::single_token(&token) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("tameru-server: auth config rejected: {e}");
                    return std::process::ExitCode::from(2);
                }
            },
            None => {
                eprintln!(
                    "tameru-server: no credentials configured — set --auth-token \
                     or --auth-tokens-file (or TAMERU_AUTH_TOKEN / \
                     TAMERU_AUTH_TOKENS_FILE)"
                );
                return std::process::ExitCode::from(2);
            }
        }
    };
    let auth = Arc::new(auth);

    // ---- bind guard ----
    let bind_str =
        opt_env(args.bind.clone(), "TAMERU_BIND").unwrap_or_else(|| "127.0.0.1:8787".to_string());
    let bind: SocketAddr = match bind_str.parse() {
        Ok(a) => a,
        Err(_) => {
            eprintln!("tameru-server: bad --bind address");
            return std::process::ExitCode::from(2);
        }
    };
    if let Err(e) = ensure_bind_allowed(bind, args.allow_non_loopback) {
        eprintln!("tameru-server: {e} — pass --allow-non-loopback to override");
        return std::process::ExitCode::from(2);
    }
    // Non-loopback binds serve plaintext HTTP: they may only run behind
    // an explicitly attested TLS-terminating proxy.
    let tls_external = args.tls_terminated_externally
        || std::env::var("TAMERU_TLS_TERMINATED_EXTERNALLY")
            .map(|v| matches!(v.trim(), "1" | "true"))
            .unwrap_or(false);
    if !tls_guard_ok(bind, tls_external) {
        eprintln!(
            "tameru-server: non-loopback bind {bind} serves plaintext HTTP — \
             pass --tls-terminated-externally (or \
             TAMERU_TLS_TERMINATED_EXTERNALLY=1) to attest a TLS-terminating \
             proxy fronts this listener"
        );
        return std::process::ExitCode::from(2);
    }
    if !bind.ip().is_loopback() {
        eprintln!(
            "tameru-server: non-loopback bind {bind} with external TLS \
             termination attested (--tls-terminated-externally)"
        );
    }

    // ---- CAS store ----
    let db_path = opt_env(args.db.clone(), "TAMERU_DB").unwrap_or_else(|| "tameru.db".to_string());
    if let Some(parent) = PathBuf::from(&db_path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let store = match SqliteStore::open(&PathBuf::from(&db_path)) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("tameru-server: store open failed: {e}");
            return std::process::ExitCode::from(1);
        }
    };

    // ---- worker pool ----
    let engine_src = resolve_path(
        args.engine_src.clone(),
        std::env::var("TAMERU_ENGINE_SRC").ok(),
        discover_engine_src(),
    );
    let worker_script = resolve_path(
        args.worker_script.clone(),
        std::env::var("TAMERU_WORKER_SCRIPT").ok(),
        discover_worker_script(),
    );
    let python =
        opt_env(args.python.clone(), "TAMERU_PYTHON").unwrap_or_else(|| "python".to_string());
    let engine_src = match engine_src {
        Some(s) => s,
        None => {
            eprintln!(
                "tameru-server: --engine-src (or TAMERU_ENGINE_SRC) is required \
                 for the Context API — no src/tameru/protocol/v4.py found \
                 by auto-discovery"
            );
            return std::process::ExitCode::from(2);
        }
    };
    let worker_script = match worker_script {
        Some(s) => s,
        None => {
            eprintln!(
                "tameru-server: --worker-script (or TAMERU_WORKER_SCRIPT) is required \
                 — no python/run_worker.py found by auto-discovery"
            );
            return std::process::ExitCode::from(2);
        }
    };
    let wcfg_base = WorkerConfig {
        python: PathBuf::from(&python),
        run_worker: PathBuf::from(&worker_script),
        engine_src: PathBuf::from(&engine_src),
        expected_bundle_digest: args.expected_bundle_digest.clone().unwrap_or_default(),
        expected_identity: ExpectedIdentity {
            engine_version: None,
            python_version: None,
            unidata_version: None,
        },
        memory_limit_bytes: worker_mem_bytes.unwrap_or(512 * 1024 * 1024),
        ..WorkerConfig::default()
    };
    #[cfg(unix)]
    let wcfg = {
        let mut c = wcfg_base;
        c.rlimit_as_bytes = Some(worker_mem_bytes.unwrap_or(1024 * 1024 * 1024));
        c
    };
    #[cfg(not(unix))]
    let wcfg = wcfg_base;
    let pool = match Pool::new(wcfg) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("tameru-server: worker pool init failed: {e}");
            return std::process::ExitCode::from(1);
        }
    };

    // ---- context API router ----
    let api_state = Arc::new(ApiState::new(
        pool.clone(),
        store.clone(),
        auth.clone(),
        SessionDefaults::default(),
    ));
    let context_app = context_router(api_state.clone());

    // ---- provider gateway ----
    let openai_key = match resolve_secret(
        args.upstream_openai_key.clone(),
        args.upstream_openai_key_file.clone(),
        "TAMERU_UPSTREAM_OPENAI_KEY",
    ) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("tameru-server: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let anthropic_key = match resolve_secret(
        args.upstream_anthropic_key.clone(),
        args.upstream_anthropic_key_file.clone(),
        "TAMERU_UPSTREAM_ANTHROPIC_KEY",
    ) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("tameru-server: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let openai = opt_env(args.upstream_openai.clone(), "TAMERU_UPSTREAM_OPENAI")
        .map(|u| Upstream::new("openai", &u, openai_key.clone()))
        .transpose();
    let anthropic = opt_env(args.upstream_anthropic.clone(), "TAMERU_UPSTREAM_ANTHROPIC")
        .map(|u| Upstream::new("anthropic", &u, anthropic_key.clone()))
        .transpose();
    let (openai, anthropic) = match (openai, anthropic) {
        (Ok(o), Ok(a)) => (o, a),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("tameru-server: upstream rejected: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let gateway = Gateway::new(GatewayConfig {
        openai,
        anthropic,
        auth: auth.clone(),
        context: Some(api_state),
        max_body_bytes: tameru_gateway::MAX_BODY_BYTES,
        body_read_timeout: Duration::from_secs(30),
        upstream_timeout: Duration::from_secs(120),
    });
    let gw_state = gateway.state();

    // ---- listener + unified dispatch ----
    let listener = match tokio::net::TcpListener::bind(bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("tameru-server: bind {bind} failed: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    let actual = listener.local_addr().unwrap_or(bind);
    eprintln!(
        "tameru-server 0.1.0 listening on http://{actual} \
         (context-api + provider-gateway; auth required)"
    );

    // Graceful shutdown: the platform signal set stops the accept loop;
    // the pool then shuts workers down before exit.
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    // Bound concurrent connections: each holds task + buffer memory, so
    // an unbounded accept loop is a memory-exhaustion vector. Saturated
    // connections are shed immediately (kernel backlog still applies).
    let conn_permits = Arc::new(tokio::sync::Semaphore::new(1024));

    loop {
        let (stream, _peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let permit = match conn_permits.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let gw = gw_state.clone();
        let app = context_app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let mut builder = http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .max_buf_size(MAX_HEADER_BYTES + 4096)
                .header_read_timeout(Duration::from_secs(10));
            let svc = service_fn(move |req: Request<Incoming>| {
                let gw = gw.clone();
                let mut app = app.clone();
                async move {
                    let path = req.uri().path().to_string();
                    if tameru_gateway::is_provider_path(&path) {
                        return tameru_gateway::handle(req, gw).await;
                    }
                    // Context API: the axum Router as a tower Service.
                    let (parts, body) = req.into_parts();
                    let axum_req = Request::from_parts(parts, axum::body::Body::new(body));
                    match app.call(axum_req).await {
                        Ok(res) => {
                            let (parts, body) = res.into_parts();
                            let boxed = body.map_err(std::io::Error::other).boxed_unsync();
                            Ok::<_, std::convert::Infallible>(Response::from_parts(parts, boxed))
                        }
                        Err(_) => Ok(json_err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                        )),
                    }
                }
            });
            let _ = builder.serve_connection(io, svc).await;
        });
    }

    tracing::info!("shutdown: draining worker pool");
    pool.shutdown().await;
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "tameru-server-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_engine_src(repo: &Path) {
        let d = repo.join("src/tameru/protocol");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("v4.py"), "").unwrap();
    }

    fn write_worker_script(repo: &Path) {
        let d = repo.join("service/python");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("run_worker.py"), "").unwrap();
    }

    #[test]
    fn resolve_path_prefers_flag_then_env_then_discovery() {
        let discovered = PathBuf::from("discovered-engine-src");
        assert_eq!(
            resolve_path(
                Some("flag".into()),
                Some("env".into()),
                Some(discovered.clone())
            ),
            Some("flag".to_string())
        );
        assert_eq!(
            resolve_path(None, Some("env".into()), Some(discovered.clone())),
            Some("env".to_string())
        );
        assert_eq!(
            resolve_path(None, None, Some(discovered.clone())),
            Some(discovered.display().to_string())
        );
        assert_eq!(resolve_path(None, None, None), None);
    }

    #[test]
    fn engine_src_discovery_finds_unified_repo_layouts() {
        let tmp = TempDir::new("engine");
        let repo = tmp.0.join("repo");
        write_engine_src(&repo);

        // cwd at the repo root: ./src hits first.
        let found = first_with_marker(
            engine_src_candidates(Some(&repo), None),
            "tameru/protocol/v4.py",
        )
        .expect("engine src from repo root");
        assert!(found.ends_with("src"));
        assert!(found.join("tameru/protocol/v4.py").is_file());

        // cwd inside service/: ../src resolves back to the repo engine.
        let svc = repo.join("service");
        fs::create_dir_all(&svc).unwrap();
        let found = first_with_marker(
            engine_src_candidates(Some(&svc), None),
            "tameru/protocol/v4.py",
        )
        .expect("engine src from service cwd");
        assert!(found.join("tameru/protocol/v4.py").is_file());

        // Release binary layout: service/target/release/tameru-server.
        let release = repo.join("service/target/release");
        fs::create_dir_all(&release).unwrap();
        let found = first_with_marker(
            engine_src_candidates(None, Some(&release)),
            "tameru/protocol/v4.py",
        )
        .expect("engine src from release exe dir");
        assert!(found.join("tameru/protocol/v4.py").is_file());

        // Test binary layout: service/target/debug/deps/<test>.
        let deps = repo.join("service/target/debug/deps");
        fs::create_dir_all(&deps).unwrap();
        let found = first_with_marker(
            engine_src_candidates(None, Some(&deps)),
            "tameru/protocol/v4.py",
        )
        .expect("engine src from deps exe dir");
        assert!(found.join("tameru/protocol/v4.py").is_file());
    }

    #[test]
    fn worker_script_discovery_finds_in_repo_layouts() {
        let tmp = TempDir::new("worker");
        let repo = tmp.0.join("repo");
        write_worker_script(&repo);

        // cwd at the repo root: service/python/run_worker.py hits first.
        let found = worker_script_candidates(Some(&repo), None)
            .into_iter()
            .find(|p| p.is_file())
            .expect("worker script from repo root");
        assert!(found.ends_with("run_worker.py"));

        // cwd inside service/: python/run_worker.py resolves.
        let svc = repo.join("service");
        fs::create_dir_all(&svc).unwrap();
        let found = worker_script_candidates(Some(&svc), None)
            .into_iter()
            .find(|p| p.is_file())
            .expect("worker script from service cwd");
        assert!(found.ends_with("run_worker.py"));

        // Release binary layout.
        let release = repo.join("service/target/release");
        fs::create_dir_all(&release).unwrap();
        let found = worker_script_candidates(None, Some(&release))
            .into_iter()
            .find(|p| p.is_file())
            .expect("worker script from release exe dir");
        assert!(found.ends_with("run_worker.py"));

        // Test binary layout.
        let deps = repo.join("service/target/debug/deps");
        fs::create_dir_all(&deps).unwrap();
        let found = worker_script_candidates(None, Some(&deps))
            .into_iter()
            .find(|p| p.is_file())
            .expect("worker script from deps exe dir");
        assert!(found.ends_with("run_worker.py"));
    }

    #[test]
    fn secret_file_reads_and_trims() {
        let tmp = TempDir::new("secret");
        let file = tmp.0.join("token.txt");
        fs::write(&file, "  s3cr3t-token\n\n").unwrap();
        assert_eq!(
            read_secret_file(file.to_str().unwrap()).unwrap(),
            "s3cr3t-token"
        );
        // Missing file and empty file both fail closed.
        assert!(read_secret_file(tmp.0.join("nope").to_str().unwrap()).is_err());
        let empty = tmp.0.join("empty.txt");
        fs::write(&empty, "  \n\t ").unwrap();
        assert!(read_secret_file(empty.to_str().unwrap()).is_err());
    }

    #[test]
    fn resolve_secret_prefers_direct_then_file_then_env() {
        let tmp = TempDir::new("secretord");
        let file = tmp.0.join("key.txt");
        fs::write(&file, "file-key\n").unwrap();
        let f = file.to_str().unwrap().to_string();
        // Direct CLI value wins over everything.
        assert_eq!(
            resolve_secret(Some("cli".into()), Some(f.clone()), "TAMERU_TEST_UNSET_XYZ").unwrap(),
            Some("cli".to_string())
        );
        // File beats env (env name guaranteed unset in test envs).
        assert_eq!(
            resolve_secret(None, Some(f.clone()), "TAMERU_TEST_UNSET_XYZ").unwrap(),
            Some("file-key".to_string())
        );
        // Env fallback: PATH is always set for a cargo test process.
        assert!(resolve_secret(None, None, "PATH").unwrap().is_some());
        // Neither flag nor file nor env → None; a missing file errors
        // rather than silently falling back.
        assert_eq!(
            resolve_secret(None, None, "TAMERU_TEST_UNSET_XYZ").unwrap(),
            None
        );
        assert!(resolve_secret(
            None,
            Some(tmp.0.join("missing").to_str().unwrap().to_string()),
            "TAMERU_TEST_UNSET_XYZ"
        )
        .is_err());
    }

    #[test]
    fn tls_guard_requires_attestation_for_non_loopback() {
        let loopback: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        let external: SocketAddr = "0.0.0.0:8787".parse().unwrap();
        // Loopback is always fine; non-loopback needs the attestation.
        assert!(tls_guard_ok(loopback, false));
        assert!(tls_guard_ok(loopback, true));
        assert!(!tls_guard_ok(external, false));
        assert!(tls_guard_ok(external, true));
    }

    #[test]
    fn discovery_fails_closed_when_nothing_exists() {
        let tmp = TempDir::new("empty");
        let nowhere = tmp.0.join("nowhere");
        assert!(first_with_marker(
            engine_src_candidates(Some(&nowhere), Some(&nowhere)),
            "tameru/protocol/v4.py",
        )
        .is_none());
        assert!(!worker_script_candidates(Some(&nowhere), Some(&nowhere))
            .into_iter()
            .any(|p| p.is_file()));
        // A src/ tree without the v4 marker is not an engine checkout.
        let fake = tmp.0.join("fake");
        fs::create_dir_all(fake.join("src/tameru")).unwrap();
        assert!(first_with_marker(
            engine_src_candidates(Some(&fake), None),
            "tameru/protocol/v4.py",
        )
        .is_none());
    }

    fn args_of(args: &[&str]) -> Result<Args, String> {
        parse_args_from(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn bool_flags_reject_inline_values() {
        // `--flag=false` must fail loudly — silently setting `true`
        // would defeat the operator's intent.
        for flag in ["--allow-non-loopback", "--tls-terminated-externally"] {
            assert!(
                args_of(&[&format!("{flag}=false")]).is_err(),
                "{flag}=false"
            );
            assert!(args_of(&[&format!("{flag}=true")]).is_err(), "{flag}=true");
            assert!(args_of(&[&format!("{flag}=1")]).is_err(), "{flag}=1");
            // Bare flag still works.
            let a = args_of(&[flag]).unwrap();
            match flag {
                "--allow-non-loopback" => assert!(a.allow_non_loopback),
                _ => assert!(a.tls_terminated_externally),
            }
        }
    }

    #[test]
    fn memory_limit_mb_bounds_and_inline_values() {
        for bad in ["16", "31", "65537", "0"] {
            assert!(args_of(&["--memory-limit-mb", bad]).is_err(), "{bad}");
            assert!(
                args_of(&[&format!("--memory-limit-mb={bad}")]).is_err(),
                "={bad}"
            );
        }
        assert!(args_of(&["--memory-limit-mb", "32"]).is_ok());
        assert!(args_of(&["--memory-limit-mb=65536"]).is_ok());
        assert!(args_of(&["--memory-limit-mb", "abc"]).is_err());
        // Value flags still accept = form.
        let a = args_of(&["--bind=127.0.0.1:9", "--db=/tmp/x.db"]).unwrap();
        assert_eq!(a.bind.as_deref(), Some("127.0.0.1:9"));
        assert_eq!(a.db.as_deref(), Some("/tmp/x.db"));
    }

    #[test]
    fn args_debug_never_prints_secrets() {
        let a = Args {
            upstream_openai_key: Some("sk-live-OPENAI".into()),
            upstream_anthropic_key: Some("sk-ant-SECRET".into()),
            auth_token: Some("tok-SECRET".into()),
            ..Args::default()
        };
        let dbg = format!("{a:?}");
        for secret in ["sk-live-OPENAI", "sk-ant-SECRET", "tok-SECRET"] {
            assert!(!dbg.contains(secret), "{dbg}");
        }
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        // Non-secret fields still show for operability.
        assert!(dbg.contains("memory_limit_mb"), "{dbg}");
    }

    #[test]
    fn secret_file_capped_at_64kib() {
        let tmp = TempDir::new("bigsecret");
        let file = tmp.0.join("big.txt");
        // 64 KiB + 1 byte of non-ws content must be refused.
        let mut data = vec![b'x'; 64 * 1024 + 1];
        data.push(b'\n');
        fs::write(&file, &data).unwrap();
        assert!(read_secret_file(file.to_str().unwrap()).is_err());
        // Exactly 64 KiB (trimmed) is fine.
        let ok = tmp.0.join("ok.txt");
        fs::write(&ok, "s".repeat(64 * 1024)).unwrap();
        assert_eq!(
            read_secret_file(ok.to_str().unwrap()).unwrap().len(),
            64 * 1024
        );
    }
}
