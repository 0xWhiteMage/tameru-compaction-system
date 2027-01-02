# tameru-service

Optional Rust HTTP service plane for the
[Tameru](https://github.com/0xWhiteMage/tameru-compaction-system) context
engine, living in `service/` on the `v2` branch. It exposes the engine's
session protocol over loopback HTTP while keeping every trust boundary the
engine defines: authority never comes from the wire, credentials never
leave their configured upstream, and the CAS store stays the durable
source of lineage.

The plane bundles four cooperating pieces: the Context API (session
ingest/step/compress/restore/state over HTTP), a byte-transparent
provider gateway (OpenAI Chat/Responses + Anthropic Messages, SSE-safe),
a SQLite WAL store (CAS commits, leases, idempotency, journal recovery),
and a sandboxed Python v4 worker pool that runs the engine itself.

## Layout

| Crate | Role |
|---|---|
| `tameru-wire` | Protocol v4 NDJSON codec — byte-transparent frames, lone-surrogate-safe scanning, closed-schema validation, canonical-JSON digests |
| `tameru-store` | Durable SQLite WAL `StoragePort` — CAS commits, lease fencing, idempotency dedup, content-addressed blobs, journal recovery, retention/GC |
| `tameru-workers` | Sandboxed Python worker pool — identity handshake, per-tenant binding, poison refusal, fail-closed commit re-check |
| `tameru-auth` | Bearer-token principal registry, loopback bind guard, SSRF-safe upstream validation |
| `tameru-context-api` | Axum session API — ingest/step/compress/restore/state/receipts/export/import |
| `tameru-gateway` | Byte-transparent provider gateway — OpenAI Chat/Responses + Anthropic Messages, SSE-safe |
| `tameru-server` | `tameru-server` binary — combined router, CLI config, graceful shutdown |

`python/run_worker.py` is the single-threaded v4 NDJSON worker the pool
spawns (`python -I -B run_worker.py --engine-src <tree>`; `-I` isolated
mode already drops the script dir and user site on Python 3.10+).
`python/tameru_intent/` is the optional C17 intent extractor — pure
stdlib, disabled by default, emits `model_proposal`-authority candidate
deltas only.

## Quickstart

From the repository root or from `service/` — `--engine-src` and
`--worker-script` auto-discover the in-repo `src/` engine tree and
`service/python/run_worker.py` when not passed explicitly:

```sh
cd service
cargo build --release
export TAMERU_AUTH_TOKEN=<caller-token>   # or --auth-tokens-file <path>
./target/release/tameru-server \
  --bind 127.0.0.1:8787 \
  --db tameru.db \
  --upstream-openai http://127.0.0.1:9100 \
  --upstream-anthropic http://127.0.0.1:9200
```

Prefer `TAMERU_AUTH_TOKEN` / `TAMERU_AUTH_TOKENS_FILE` (or the
`--auth-token-file` / `--auth-tokens-file` flags) over passing secrets on
the command line — CLI arguments are visible in process listings. The
same applies to `TAMERU_UPSTREAM_OPENAI_KEY` / `TAMERU_UPSTREAM_ANTHROPIC_KEY`
and their `--*-key-file` variants.

Non-loopback binds are refused unless `--allow-non-loopback` is passed;
with it, `--auth-token` (or `--auth-tokens-file`) is required AND the
deployment must terminate TLS in front of the server — pass
`--tls-terminated-externally` (or `TAMERU_TLS_TERMINATED_EXTERNALLY=1`)
to attest that, otherwise startup fails closed.

### Principal token files

`--auth-tokens-file` / `TAMERU_AUTH_TOKENS_FILE` take a JSON array of
principal specs — the per-caller identity every session op runs under:

```json
[
  {
    "token": "<bearer-secret>",
    "principal": "ci-deploy",
    "tenant": null,
    "branch": "main",
    "rights": ["read", "commit", "blob_write", "lease", "journal", "restore", "write"],
    "epoch": 1,
    "ingest_authority": "observation",
    "provider_access": false
  }
]
```

`ingest_authority` is an operator-granted ceiling on the authority wire
ingest content may claim: `observation` (the default when the field is
absent), `assistant`, or `user`. `system`/`developer` are never
grantable, the field is refused anywhere a client request body could
reach it, and a wire `role` can only lower the ceiling — never raise
it. Under `user`, that caller's `role="user"` text is treated as the
user's own instructions while `role="tool"`/`function` text stays
tool-level; grant `user` only to callers you would trust with the
user's voice. The honest default: with `observation` every ingest
screens at observation authority, which has no wire form — the session
projection renders an empty context until a ceiling is granted.

`provider_access` (default `false`) grants a token-file principal
permission to spend the operator's configured provider key through the
`/v1/chat/completions`, `/v1/responses` and `/v1/messages` gateway
routes — any valid bearer token alone is not enough, and storage
`rights` (including an empty list meaning all rights) never imply it.
Token files written before this field existed need
`"provider_access": true` added for callers that should reach the
gateway; `--auth-token` keeps access because it configures exactly one
caller together with the upstream key.

### Endpoints

- `GET /healthz` — liveness + store reachability.
- `POST /v1/context/sessions/{session}/{ingest,step,compress,restore,state,receipts,export,import}` — session ops, `Authorization: Bearer` required.
- `POST /v1/chat/completions`, `/v1/responses`, `/v1/messages` — provider gateway (byte- and header-transparent passthrough by default, SSE streaming preserved).

### OpenAI Chat Completions gateway compaction

`POST /v1/chat/completions` stays byte- and header-transparent when `X-Tameru-Session-Id` is omitted. Supplying explicit `X-Tameru-*` control headers opts the request into shared `ContextSession` compaction:

- **Request headers** (stripped before forwarding upstream):
  - `X-Tameru-Session-Id`: explicit session identity (never inferred from prompt prefixes).
  - `X-Tameru-Revision`: optional optimistic-concurrency guard (`409` on mismatch).
  - `X-Tameru-Mode`: `compact` (default) or `passthrough`.
  - `X-Tameru-Idempotency-Key`: optional principal- and revision-bound deduplication key (in-memory cache bounded to 1 MiB per entry / 16 MiB total; `409` on body conflict).
- **Response headers** (emitted authoritatively by the gateway; upstream `x-tameru-*` headers are stripped):
  - `X-Tameru-Status`: `compacted`, `unchanged`, `passthrough`, or `fallback-passthrough`.
  - `X-Tameru-Session-Id`, `X-Tameru-Revision`, `X-Tameru-Receipt-Id`, `X-Tameru-Bytes-Before`, `X-Tameru-Bytes-After`, `X-Tameru-Messages-Compacted`, `X-Tameru-Fallback-Reason`, `X-Tameru-Idempotent-Replay`.
- **Failure contract**: authz (`403`), malformed/duplicate headers (`400`), stale revision (`409`), and idempotency conflicts (`409`) fail **closed**; unparseable/unsupported payloads or worker/store outages fail **open** to raw passthrough (`fallback-passthrough`).

## Verification

From the repository root or `service/`:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
pytest service/python/tests -q   # or python/tests -q from service/
```

Engine-backed worker tests auto-discover the sibling `src/` checkout;
set `TAMERU_ENGINE_SRC` to override, or keep a `Tameru/src` checkout next
to the repository. Without an engine tree they skip.

See `COMPATIBILITY.md` in this directory and the repository-root
`CONTRIBUTING.md`, `SECURITY.md`.
