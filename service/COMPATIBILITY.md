# Compatibility

## Engine

The worker speaks **Protocol v4** (`tameru.protocol.v4`) against a
v4-capable Tameru engine checkout (`--engine-src`) or installed wheel.
The pool verifies the engine bundle SHA-256 plus the
`(engine_version, python_version, unidata_version)` identity handshake
before serving requests; mismatches refuse to spawn.

Stateless `compress` is byte-identical to the engine's
`compress_context` (verified by the conformance/parity suites upstream
of this repo). Session ops (`ingest`, `step`, `restore`,
`export_manifest`, `import_manifest`, `session_state`, `receipts`,
`projection`) delegate to the engine's `WorkerV4`/`ContextSession`
unchanged — this service adds transport and durability, not semantics.

## Provider APIs

The gateway is **byte-transparent**: it forwards request and response
bodies unmodified (raw bytes, no re-encode), so provider-specific items
— OpenAI encrypted/reasoning/compaction items, Anthropic
`cache_control`/`thinking`/`redacted_thinking` blocks — pass through
exactly. SSE streams are relayed chunk-for-chunk and cancellation-safe.

Supported routes:

- `POST /v1/chat/completions` — OpenAI Chat Completions (streaming + non-streaming)
- `POST /v1/responses` — OpenAI Responses API
- `POST /v1/messages` — Anthropic Messages API

## Python

`python/` targets CPython ≥ 3.10, standard library only (the engine
itself is stdlib-only). `tameru_intent` is optional and disabled by
default (`TAMERU_INTENT_EXTRACTOR=1` or explicit `enable=True`).

## Platforms

Windows (Job Objects) and Linux (process groups + `RLIMIT_AS` + cgroup
detection) are first-class; CI runs both. The unix sandbox path is
compile-verified on Linux CI.
