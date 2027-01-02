#!/usr/bin/env python3
"""Tameru service-plane worker — Protocol v4 NDJSON over stdio.

Spawned as ``python -I -B run_worker.py --engine-src <path>``. ``-I``
ignores PYTHONPATH/PYTHON* env vars and drops the script directory and
user site (Python 3.10+ isolated mode), so the verified engine bundle
path arrives as an explicit CLI arg and is inserted into ``sys.path``
here.

Ops: ``hello``/``version``/``capabilities`` (identity handshake),
``compress`` (v4 + v3 shapes), the v4 session ops (``ingest``, ``step``,
``restore``, ``export_manifest``, ``import_manifest``, ``session_state``,
``receipts``, ``projection``) delegated to ``WorkerV4`` once a
``session_config`` arrives via ``reset``, plus ``verify_prepare``
(fail-closed CommitRequest digest re-check), ``reset``
(``tameru.api.reset_process_state()`` + optional session (re)build),
``canary`` (env/socket/cwd/hashseed probes), ``ping``, ``shutdown``.

Every reply is ``{"id", "ok": true, ...}`` or ``{"id", "ok": false,
"error": <fixed code>}``; request text never appears in ``error``.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import json
import os
import platform
import socket
import sys
import unicodedata

PROTOCOL_V4 = 4
MAX_FRAME = 64 * 1024 * 1024

# Session ops delegated to WorkerV4 once a session_config has been
# installed by `reset`. Stateless ops (compress/verify_prepare/canary)
# never need one.
SESSION_OPS = frozenset({
    "ingest", "step", "restore", "export_manifest", "import_manifest",
    "session_state", "receipts", "projection",
})

# Ops whose frames the service plane durably replays. ``_replay_frame``
# is attached only when the op actually changed durable state: a commit,
# or a step that acted or pinned lossy evidence without rejection
# (denied/rejected/no-op steps persist nothing and must never diverge
# on replay).
_REPLAYABLE_OPS = frozenset({"ingest", "step", "import_manifest"})

# Version of the credential screen applied to replayable request fields
# before the engine sees them. Every durable op records the writer's
# screen version; rehydration refuses ops written under a different
# screen because replay re-screens the stored frame and could never
# reproduce the recorded digest. Bump when redaction output changes.
_SCREEN_VERSION = 1

# The exact top-level fields `ContextSession` itself redacts before
# writing — the ONLY places `_redact_value` may differ from the live
# request. Every other string is screened fail-closed instead, so live
# commit and replay can never diverge. `import_manifest` redacts
# nothing (its bundle is integrity-sealed), so ANY credential-shaped
# string in it refuses the request.
_REDACTABLE_FIELDS = {
    "ingest": frozenset({"text"}),
    "step": frozenset({"original_input", "query"}),
    "import_manifest": frozenset(),
}
_SECRET_SCAN_MAX_DEPTH = 64

# Bounds for the host-minted session_config — fail closed on anything
# outside them (the config is service-generated, so a violation is a bug,
# never client input).
_MAX_RIGHTS = 64
_MAX_RIGHT_CHARS = 64
_MAX_ID_CHARS = 256
_MAX_POLICY_STRATEGY_CHARS = 64

# ``ingest_authority`` ceiling vocabulary: the operator-granted maximum
# authority wire ingest content may claim. ``user`` means that caller's
# ``role="user"`` text is treated as the user's own instructions — grant
# it only to callers you would trust with the user's voice. Anything
# else (including ``system``/``developer``) is refused: the ceiling can
# never exceed what the engine's role map can express.
_INGEST_AUTHORITIES = frozenset({"observation", "assistant", "user"})


def bundle_digest(engine_src: str) -> str:
    """Deterministic SHA-256 over the engine tree: every ``.py``/``.json``
    file's ``relpath\\0sha256(file)\\n`` line, hashed in sorted order.
    The Rust pool computes the identical digest before spawn."""
    root = os.path.abspath(engine_src)
    lines = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if d != "__pycache__" and not d.startswith("."))
        for name in sorted(filenames):
            if not name.endswith((".py", ".json")):
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, "rb") as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()
            lines.append(f"{rel}\0{digest}\n")
    return hashlib.sha256("".join(sorted(lines)).encode("utf-8")).hexdigest()


def _error(req_id, code: str) -> dict:
    return {"id": req_id, "ok": False, "error": code}


def _encode_replay_frame(obj) -> str:
    """Serialize a replayable request for durable storage.

    ``ensure_ascii=False`` keeps multi-byte scalars (emoji, CJK) as
    literal UTF-8 — an ``ensure_ascii=True`` frame would inflate ~3x and
    can breach the 2 MiB v4 frame cap on replay. Lone surrogates cannot
    be UTF-8 encoded, so they are escaped explicitly as ``\\uXXXX``;
    ``decode_raw_json_frame`` restores them untouched on replay.
    """
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return "".join(
        ch if not 0xD800 <= ord(ch) <= 0xDFFF
        else f"\\u{ord(ch):04x}"
        for ch in text)


def _bounded_str(value, cap: int) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= cap else None


def _parse_session_config(raw) -> dict | None:
    """Strictly validate the host-minted session_config object.

    Returns the normalised config dict, or ``None`` when malformed —
    the caller turns that into an ``invalid_request`` error reply."""
    if not isinstance(raw, dict):
        return None
    tenant = raw.get("tenant")
    if tenant is not None and not isinstance(tenant, str):
        return None
    if tenant is not None and len(tenant) > _MAX_ID_CHARS:
        return None
    branch = _bounded_str(raw.get("branch"), _MAX_ID_CHARS)
    session_id = _bounded_str(raw.get("session_id"), _MAX_ID_CHARS)
    principal = _bounded_str(raw.get("principal"), _MAX_ID_CHARS)
    epoch = raw.get("epoch", 1)
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
        return None
    rights = raw.get("rights", [])
    if (not isinstance(rights, list) or len(rights) > _MAX_RIGHTS
            or any(not isinstance(r, str) or not r
                   or len(r) > _MAX_RIGHT_CHARS for r in rights)):
        return None
    policy = raw.get("policy")
    if not isinstance(policy, dict):
        return None
    strategy = _bounded_str(policy.get("strategy"), _MAX_POLICY_STRATEGY_CHARS)
    budget = policy.get("budget_tokens")
    pins = policy.get("pin_count", 0)
    pepoch = policy.get("policy_epoch", 1)
    wf = policy.get("workspace_fingerprint", "")
    if (strategy is None or not isinstance(budget, int)
            or isinstance(budget, bool) or budget < 0
            or not isinstance(pins, int) or isinstance(pins, bool)
            or pins < 0
            or not isinstance(pepoch, int) or isinstance(pepoch, bool)
            or pepoch < 1
            or not isinstance(wf, str) or len(wf) > _MAX_ID_CHARS):
        return None
    handle_key_hex = raw.get("handle_key_hex")
    if handle_key_hex is not None and (
            not isinstance(handle_key_hex, str)
            or len(handle_key_hex) != 64
            or any(c not in "0123456789abcdefABCDEF"
                   for c in handle_key_hex)):
        return None
    ingest_authority = raw.get("ingest_authority", "observation")
    if (not isinstance(ingest_authority, str)
            or ingest_authority not in _INGEST_AUTHORITIES):
        return None
    return {
        "tenant": tenant,
        "branch": branch,
        "session_id": session_id,
        "principal": principal,
        "rights": sorted(set(rights)),
        "epoch": epoch,
        "ingest_authority": ingest_authority,
        "policy": {
            "strategy": strategy,
            "budget_tokens": budget,
            "pin_count": pins,
            "policy_epoch": pepoch,
            "workspace_fingerprint": wf,
        },
        "handle_key_hex": handle_key_hex,
    }


class Worker:
    def __init__(self, engine_src: str) -> None:
        sys.path.insert(0, engine_src)
        # Engine imports happen after path insertion.
        from tameru.api import (
            AuthContext, ContextSession, MemoryStore, PolicySnapshot,
            ScopeKey, TrustedIngestMeta, reset_process_state,
        )
        from tameru.core.pipeline import compress_context
        from tameru.foundation.version import ENGINE_VERSION
        from tameru.model.authority import Authority
        from tameru.protocol.schema import (
            ProtocolError,
            request_was_sanitized,
            result_to_dict,
            validate_request,
        )
        from tameru.protocol.v4 import (
            capabilities_response,
            decode_raw_json_frame,
            encode_raw_json_frame,
            validate_v4_request,
        )
        from tameru.protocol.worker import WorkerV4
        from tameru.trust.secrets import (
            _env_key_is_sensitive,
            redact_secrets_in,
        )
        from tameru.trust.trust_lines import contains_secret

        self._protocol_error = ProtocolError
        self._reset_process_state = reset_process_state
        self._compress_context = compress_context
        self._engine_version = ENGINE_VERSION
        self._request_was_sanitized = request_was_sanitized
        self._result_to_dict = result_to_dict
        self._validate_request = validate_request
        self._capabilities_response = capabilities_response
        self._decode_raw_json_frame = decode_raw_json_frame
        self._encode_raw_json_frame = encode_raw_json_frame
        self._validate_v4_request = validate_v4_request
        self._WorkerV4 = WorkerV4
        self._contains_secret = contains_secret
        self._env_key_is_sensitive = _env_key_is_sensitive
        self._redact_secrets_in = redact_secrets_in
        self._AuthContext = AuthContext
        self._ContextSession = ContextSession
        self._MemoryStore = MemoryStore
        self._PolicySnapshot = PolicySnapshot
        self._ScopeKey = ScopeKey
        self._TrustedIngestMeta = TrustedIngestMeta
        self._Authority = Authority
        self._ingest_auth_map = {
            "observation": Authority.OBSERVATION,
            "assistant": Authority.ASSISTANT,
            "user": Authority.USER,
        }
        self._bundle_digest = bundle_digest(engine_src)
        self._python_version = platform.python_version()
        self._unidata_version = unicodedata.unidata_version
        # The live session worker, installed by `reset` + session_config.
        self._v4 = None
        # Durable replay countdown installed by `reset` (`replay_count`):
        # the next N replayable session ops re-run history — they re-pin
        # evidence and receipts but skip the live wire-fit reply cap and
        # never mint fresh handles or `_replay_frame`s.
        self._replay_remaining = 0
        # Commit-time budget_tokens carried on `set_auth` during replay:
        # a logged lossy step re-runs under the budget it was recorded
        # with, never the deployment's current (possibly smaller) one.
        self._replay_budget = None
        # Whether the active principal holds a write right — only then
        # may a non-committing step leave durable replay state.
        self._auth_can_write = False
        # Ops this worker actually dispatches — capabilities must not
        # advertise anything else.
        self._supported_ops = [
            "canary", "capabilities", "compress", "export_manifest",
            "hello", "import_manifest", "ingest", "ping", "projection",
            "receipts", "reset", "restore", "session_state", "set_auth",
            "shutdown", "step", "verify_prepare", "version",
        ]

    # ------------------------------------------------------- session build

    def _has_secret(self, s: str) -> bool:
        """Canonical ``_secret_line_hit`` parity for replay screening.

        ``contains_secret`` is only the value-shape regex scan; the
        canonical screen also normalises non-ASCII probes (NFKC) and
        applies the ``.env`` sensitivity test. This worker adds the
        NARROW key-sensitive half of that test — a credential-named
        assignment like ``DB_PASSWORD=correcthorse`` whose value is too
        short or too plain for the value shapes still trips — while the
        broad value-entropy clause stays out: it flags innocent
        identifiers like ``build=01234567890123456789`` and breaks
        replay of persisted sessions."""
        probe = s if s.isascii() else unicodedata.normalize("NFKC", s)
        return (self._contains_secret(s)
                or self._contains_secret(probe)
                or self._env_key_is_sensitive(probe))

    def _redact_value(self, val):
        """Deep-redact credential-shaped strings for durable replay.

        The service plane persists ``_replay_frame`` outside the engine's
        own screening, so every string that trips ``contains_secret`` is
        masked before it can reach the op log."""
        if isinstance(val, str):
            if self._has_secret(val):
                return self._redact_secrets_in(val)
            return val
        if isinstance(val, dict):
            return {k: self._redact_value(v) for k, v in val.items()}
        if isinstance(val, list):
            return [self._redact_value(v) for v in val]
        return val

    def _extract_step_result_text(self) -> str | None:
        """Return the transient lossy step result text from the last valid projection."""
        session = getattr(self._v4, "_session", None)
        proj = getattr(session, "_last_valid_projection", None)
        if proj is None:
            return None
        for msg in reversed(getattr(proj, "messages", ())):
            for part in getattr(msg, "parts", ()):
                if part.meta("tameru.step_result") == "1" and part.text is not None:
                    return part.text
        return None

    def _persistable(self, reply: dict, op: str) -> bool:
        """Whether an ok reply represents durable state worth replaying:
        a commit, or ANY non-rejected step by a principal with write
        rights. Receipt ids derive from the engine's receipt count, so
        skipping even a no-op step would shift every later receipt id
        on replay — every writer step must be replayed in order.
        Read-only principals and denied/rejected steps still persist
        nothing."""
        if reply.get("committed") is True:
            return True
        return (op == "step"
                and reply.get("reject_reason") is None
                and reply.get("security_reject") is not True
                and self._auth_can_write)

    def _contains_secret_deep(self, val, depth: int) -> bool:
        """Recursive credential screen over a request subtree.

        Fails CLOSED past ``_SECRET_SCAN_MAX_DEPTH`` — a payload nested
        too deep to screen must never slip credentials past the gate.
        Dict keys are screened too: ``import_manifest`` has no
        redactable fields, so a credential stuffed into a JSON key
        would otherwise commit verbatim."""
        if depth > _SECRET_SCAN_MAX_DEPTH:
            return True
        if isinstance(val, str):
            return self._has_secret(val)
        if isinstance(val, dict):
            return any(
                self._contains_secret_deep(k, depth + 1)
                or self._contains_secret_deep(v, depth + 1)
                for k, v in val.items())
        if isinstance(val, list):
            return any(
                self._contains_secret_deep(v, depth + 1) for v in val)
        return False

    def _has_unredactable_secret(self, request: dict, op: str) -> bool:
        """Fail-closed screen for every field the engine does NOT redact
        itself: record/event/delta ids, evidence refs, correlation ids,
        import bundles — anywhere a credential-shaped string would be
        committed verbatim and could never be masked without diverging
        the replay digest."""
        redactable = _REDACTABLE_FIELDS.get(op, frozenset())
        for key, val in request.items():
            if key in redactable:
                continue
            if self._contains_secret_deep(val, 0):
                return True
        return False

    def _build_session(self, cfg: dict) -> None:
        """(Re)build the engine ContextSession + WorkerV4 from a validated
        host-minted session_config. Ingest content is screened under the
        operator-granted ``ingest_authority`` ceiling (default OBSERVATION)
        — the worker can never launder client text into a higher authority
        by omission, and a wire role can only lower it further."""
        policy = self._PolicySnapshot(
            strategy=cfg["policy"]["strategy"],
            budget_tokens=cfg["policy"]["budget_tokens"],
            pin_count=cfg["policy"]["pin_count"],
            policy_epoch=cfg["policy"]["policy_epoch"],
            workspace_fingerprint=cfg["policy"]["workspace_fingerprint"],
        )
        auth = self._AuthContext(
            principal=cfg["principal"],
            rights=frozenset(cfg["rights"]),
            branch=cfg["branch"],
            epoch=cfg["epoch"],
            tenant=cfg["tenant"],
        )
        scope = self._ScopeKey(
            tenant=cfg["tenant"], branch=cfg["branch"],
            session=cfg["session_id"])
        session = self._ContextSession(
            self._MemoryStore(), auth, policy,
            session_id=cfg["session_id"], scope=scope)
        meta = self._TrustedIngestMeta(
            source_authority=self._ingest_auth_map[cfg["ingest_authority"]],
            branch=cfg["branch"],
            tenant=cfg["tenant"],
        )
        handle_key = None
        key_hex = cfg.get("handle_key_hex")
        if isinstance(key_hex, str) and key_hex:
            handle_key = bytes.fromhex(key_hex)
        self._v4 = self._WorkerV4(
            session, auth, trusted_meta=meta, trust_wire_auth=False,
            handle_key=handle_key)
        self._auth_can_write = any(
            r in ("blob_write", "commit") for r in cfg["rights"])

    # ------------------------------------------------------------ dispatch

    def handle(self, request: dict) -> dict:
        req_id = request.get("id") if isinstance(request, dict) else None
        try:
            if not isinstance(request, dict):
                return _error(req_id, "bad_request")
            op = request.get("op", "compress")
            if not isinstance(op, str):
                return _error(req_id, "bad_request")
            if op in SESSION_OPS:
                if self._v4 is None:
                    return _error(req_id, "no_session")
                replaying = (self._replay_remaining > 0
                             and op in _REPLAYABLE_OPS)
                if replaying:
                    self._replay_remaining -= 1
                screened_request = request
                if op in _REPLAYABLE_OPS:
                    if self._has_unredactable_secret(request, op):
                        # A credential-shaped string outside the fields
                        # the engine redacts itself can never be masked
                        # without diverging replay — refuse before the
                        # engine commits it to memory or storage.
                        return _error(req_id, "invalid_request")
                    # Redact the engine-redactable fields BEFORE the
                    # engine runs: live and replay then hash identical
                    # screened text (receipt input_digest parity, no
                    # plaintext secret ever hashed), and a redaction
                    # that expands a field past the v4 text cap is
                    # rejected live instead of committing a frame that
                    # replay could never reproduce.
                    screened_request = dict(request)
                    for key in _REDACTABLE_FIELDS.get(op, ()):
                        if key in screened_request:
                            screened_request[key] = self._redact_value(
                                screened_request[key])
                if replaying and op == "step":
                    # Replay under the budget this op was committed
                    # with (carried on set_auth), restored immediately —
                    # the worker is synchronous, one frame at a time.
                    session = self._v4._session
                    live = session.policy
                    try:
                        if self._replay_budget is not None:
                            session._policy = replace(
                                live, budget_tokens=self._replay_budget)
                        reply = self._v4._handle_v4(
                            screened_request, req_id, replay_step=True)
                    finally:
                        session._policy = live
                else:
                    reply = self._v4.handle_request(screened_request)
                if (not replaying and isinstance(reply, dict)
                        and reply.get("ok") is True
                        and op in _REPLAYABLE_OPS
                        and self._persistable(reply, op)):
                    # Non-lossy steps never read `query` — drop it so
                    # the persisted frame carries only what the engine
                    # consumed. screened_request is already fully
                    # redacted, so no second _redact_value pass.
                    replay_obj = screened_request
                    if (op == "step"
                            and screened_request.get("lossy_compress")
                            is not True
                            and "query" in screened_request):
                        replay_obj = {
                            k: v for k, v in screened_request.items()
                            if k != "query"}
                    # ensure_ascii=False keeps multibyte scalars literal
                    # (the frame must fit the 2 MiB v4 cap on replay);
                    # lone surrogates stay escaped.
                    reply["_replay_frame"] = _encode_replay_frame(replay_obj)
                    reply["_screen_version"] = _SCREEN_VERSION
                if (not replaying and op == "step"
                        and isinstance(reply, dict)
                        and reply.get("ok") is True
                        and screened_request.get("lossy_compress") is True
                        and reply.get("reject_reason") is None
                        and not reply.get("degraded")):
                    step_text = self._extract_step_result_text()
                    if step_text is not None:
                        reply["_step_result_text"] = step_text
            else:
                handler = {
                    "hello": self._hello,
                    "version": self._version,
                    "capabilities": self._capabilities,
                    "compress": self._compress,
                    "verify_prepare": self._verify_prepare,
                    "reset": self._reset,
                    "set_auth": self._set_auth,
                    "canary": self._canary,
                    "ping": self._ping,
                    "shutdown": self._shutdown,
                }.get(op)
                if handler is None:
                    return _error(req_id, "unknown_kind")
                reply = handler(request, req_id)
            # Echo correlation_id on successful replies (engine v4
            # convention) so the Rust pool can verify correlation.
            corr = request.get("correlation_id")
            if (isinstance(reply, dict) and reply.get("ok") is True
                    and isinstance(corr, str) and corr):
                reply["correlation_id"] = corr
            return reply
        except self._protocol_error as exc:
            return _error(req_id, exc.code)
        except Exception:
            return _error(req_id, "internal_error")

    # -------------------------------------------------------------- ops

    def _identity(self) -> dict:
        return {
            "engine_version": self._engine_version,
            "bundle_digest": self._bundle_digest,
            "screen_version": _SCREEN_VERSION,
            "python_version": self._python_version,
            "unidata_version": self._unidata_version,
            "protocol": PROTOCOL_V4,
            "pid": os.getpid(),
        }

    def _hello(self, req: dict, req_id) -> dict:
        return {"id": req_id, "ok": True, **self._identity()}

    def _version(self, req: dict, req_id) -> dict:
        return {"id": req_id, "ok": True, **self._identity()}

    def _capabilities(self, req: dict, req_id) -> dict:
        body = dict(self._capabilities_response())
        body["supported_ops"] = list(self._supported_ops)
        return {"id": req_id, "ok": True, **body}

    def _compress(self, req: dict, req_id) -> dict:
        # v4-marked requests (protocol:4 or v4 extra fields) go through the
        # engine's v4 validator; everything else is a v3 compress.
        v4_marked = (type(req.get("protocol")) is int
                     and req.get("protocol") == PROTOCOL_V4) or any(
            k in req for k in (
                "pinned_lines", "protected_errors", "auth_context",
                "delta_id", "correlation_id"))
        if v4_marked:
            validated = self._validate_v4_request(req)
            if validated["op"] != "compress":
                return _error(req_id, "unknown_kind")
            params = validated["params"]
            kwargs = dict(params["compress_kwargs"])
            preset = params.get("preset")
            extras = {k: params[k] for k in ("delta_id", "correlation_id")
                      if params.get(k) is not None}
        else:
            kwargs = self._validate_request(req)
            preset = req.get("preset") if isinstance(req.get("preset"), str) else None
            extras = {}
        if kwargs.pop("derive_selector_query", False):
            kwargs.setdefault("selector_query", kwargs["query"])
        result = self._compress_context(**kwargs)
        reply = {
            "id": req_id,
            "ok": True,
            **self._result_to_dict(
                result,
                sanitized=self._request_was_sanitized(req),
                preset=preset,
            ),
            **extras,
        }
        return reply

    def _verify_prepare(self, req: dict, req_id) -> dict:
        """Fail-closed CommitRequest re-check (digest side only): the Rust
        service re-validates scope/correlation/policy itself; the worker
        proves the payload digest binds the checkpoint bytes."""
        cr = req.get("commit_request")
        if not isinstance(cr, dict):
            return _error(req_id, "invalid_request")
        required = ("commit_id", "idempotency_key", "scope", "branch",
                    "checkpoint", "payload_digest", "lease_epoch",
                    "policy_epoch")
        missing = [k for k in required if k not in cr]
        if missing:
            return {"id": req_id, "ok": True, "valid": False,
                    "reason": "missing_fields"}
        cp = cr.get("checkpoint")
        if not isinstance(cp, dict):
            return {"id": req_id, "ok": True, "valid": False,
                    "reason": "bad_checkpoint"}
        try:
            canonical = json.dumps(
                cp, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                allow_nan=False).encode("utf-8")
        except (TypeError, ValueError):
            # NaN/Infinity or non-serialisable checkpoint content can
            # never bind a payload digest — fail closed, not crash.
            return {"id": req_id, "ok": True, "valid": False,
                    "reason": "bad_checkpoint"}
        digest = hashlib.sha256(canonical).hexdigest()
        scope = cr.get("scope")
        lease_epoch = cr.get("lease_epoch")
        policy_epoch = cr.get("policy_epoch")
        parent_revision = cr.get("parent_revision")
        declared = cr.get("payload_digest")
        valid = (
            isinstance(declared, str) and declared == digest
            and isinstance(cr.get("commit_id"), str) and cr["commit_id"]
            and isinstance(cr.get("idempotency_key"), str)
            and cr["idempotency_key"]
            and isinstance(cr.get("branch"), str) and cr["branch"]
            and isinstance(scope, dict)
            and scope.get("branch") == cr["branch"]
            and isinstance(lease_epoch, int)
            and not isinstance(lease_epoch, bool)
            and lease_epoch >= 1
            and isinstance(policy_epoch, int)
            and not isinstance(policy_epoch, bool)
            and policy_epoch >= 0
            and (parent_revision is None
                 or (isinstance(parent_revision, int)
                     and not isinstance(parent_revision, bool)
                     and parent_revision >= 0))
        )
        return {"id": req_id, "ok": True, "valid": valid,
                "payload_digest_match": valid,
                "computed_payload_digest": digest}

    def _reset(self, req: dict, req_id) -> dict:
        cleared = self._reset_process_state()
        self._replay_remaining = 0
        self._replay_budget = None
        replay_count = req.get("replay_count", 0)
        if (not isinstance(replay_count, int)
                or isinstance(replay_count, bool) or replay_count < 0):
            return _error(req_id, "invalid_request")
        cfg = req.get("session_config")
        if cfg is None:
            self._v4 = None
            self._auth_can_write = False
            return {"id": req_id, "ok": True, "cleared": cleared}
        parsed = _parse_session_config(cfg)
        if parsed is None:
            return _error(req_id, "invalid_request")
        self._build_session(parsed)
        self._replay_remaining = replay_count
        return {"id": req_id, "ok": True, "cleared": cleared,
                "session": parsed["session_id"]}

    def _set_auth(self, req: dict, req_id) -> dict:
        """Re-mint the open session's active AuthContext in place.

        Same-scope principals share one ``ContextSession`` — the pool
        calls this whenever the caller's (principal, rights, epoch)
        differs from what the worker last ran under. ``branch``/``tenant``
        must match the open session's scope exactly, so a frame can never
        rebind auth across sessions. The session, its MemoryStore and its
        committed state are untouched.
        """
        if self._v4 is None:
            return _error(req_id, "no_session")
        principal = req.get("principal")
        rights = req.get("rights")
        epoch = req.get("epoch")
        branch = req.get("branch")
        tenant = req.get("tenant")
        if (not isinstance(principal, str) or not principal
                or len(principal) > _MAX_ID_CHARS
                or not isinstance(rights, list) or len(rights) > _MAX_RIGHTS
                or any(not isinstance(r, str) or not r
                       or len(r) > _MAX_RIGHT_CHARS for r in rights)
                or not isinstance(epoch, int) or isinstance(epoch, bool)
                or epoch < 1
                or not isinstance(branch, str) or not branch
                or len(branch) > _MAX_ID_CHARS
                or (tenant is not None
                    and (not isinstance(tenant, str)
                         or len(tenant) > _MAX_ID_CHARS))):
            return _error(req_id, "invalid_request")
        budget = req.get("budget_tokens")
        if (budget is not None
                and (type(budget) is not int
                     or not 0 <= budget < (1 << 64))):
            return _error(req_id, "invalid_request")
        ingest_authority = req.get("ingest_authority", "observation")
        if (not isinstance(ingest_authority, str)
                or ingest_authority not in _INGEST_AUTHORITIES):
            return _error(req_id, "invalid_request")
        scope = self._v4._session._scope
        if branch != scope.branch or tenant != scope.tenant:
            return _error(req_id, "invalid_request")
        auth = self._AuthContext(
            principal=principal,
            rights=frozenset(rights),
            branch=branch,
            epoch=epoch,
            tenant=tenant,
        )
        self._v4._auth = auth
        self._v4._session._auth = auth
        # The ingest ceiling is part of the caller's committed identity:
        # rebind the worker's trusted_meta so replayed and live ingests
        # run under the ceiling this op was committed with.
        self._v4._trusted_meta = replace(
            self._v4._trusted_meta,
            source_authority=self._ingest_auth_map[ingest_authority])
        self._auth_can_write = any(
            r in ("blob_write", "commit") for r in rights)
        # Only a live replay window may carry a budget — outside it the
        # recorded value is cleared so it can never go stale.
        self._replay_budget = budget if self._replay_remaining else None
        return {"id": req_id, "ok": True}

    def _canary(self, req: dict, req_id) -> dict:
        probe = req.get("probe")
        if probe == "env":
            # Presence flags only — secret values never leave the worker.
            return {"id": req_id, "ok": True, "probe": "env", "flags": {
                "OPENAI_API_KEY": "OPENAI_API_KEY" in os.environ,
                "ANTHROPIC_API_KEY": "ANTHROPIC_API_KEY" in os.environ,
                "TAVILY_API_KEY": "TAVILY_API_KEY" in os.environ,
            }}
        if probe == "socket":
            # Loopback canary: a closed port must refuse; any successful
            # connect would indicate unexpected egress capability.
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            try:
                s.connect(("127.0.0.1", 9))  # discard port, normally closed
                reachable = True
            except OSError:
                reachable = False
            finally:
                s.close()
            return {"id": req_id, "ok": True, "probe": "socket",
                    "loopback_discard_reachable": reachable}
        if probe == "cwd":
            cwd = os.getcwd()
            try:
                empty = not os.listdir(cwd)
            except OSError:
                empty = False
            return {"id": req_id, "ok": True, "probe": "cwd",
                    "cwd": cwd, "empty": empty}
        if probe == "hashseed":
            return {"id": req_id, "ok": True, "probe": "hashseed",
                    "PYTHONHASHSEED": os.environ.get("PYTHONHASHSEED")}
        if probe == "breakaway":
            # CREATE_BREAKAWAY_FROM_JOB = 0x01000000. Inside a Job Object
            # without BREAKAWAY_OK this must fail; success would mean the
            # worker escaped its memory-kill job. Unix: setsid already
            # made us a session leader — a child can still setsid only if
            # it is not a group leader, which a fresh child is not, so
            # report n/a there.
            if os.name != "nt":
                return {"id": req_id, "ok": True, "probe": "breakaway",
                        "breakaway_denied": None, "platform": "unix"}
            import subprocess
            try:
                subprocess.run(
                    [sys.executable, "-c", "pass"],
                    creationflags=0x01000000,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15)
                denied = False
            except Exception:
                denied = True
            return {"id": req_id, "ok": True, "probe": "breakaway",
                    "breakaway_denied": denied}
        if probe == "hang":
            # Never replies — exercises the pool's request timeout kill.
            import time
            time.sleep(3600)
        if probe == "hog":
            # Commit memory until the confinement limit refuses
            # allocation. Windows job limits and unix RLIMIT_AS both fail
            # allocations rather than SIGKILL, so report how far we got.
            chunks = []
            total = 0
            try:
                while True:
                    b = bytearray(16 << 20)
                    chunks.append(b)
                    total += len(b)
            except MemoryError:
                return {"id": req_id, "ok": True, "probe": "hog",
                        "allocated_bytes": total, "memory_capped": True}
        if probe == "crash":
            # Immediate abnormal exit — exercises worker-death/poison paths.
            os._exit(42)
        if probe == "flood":
            # Reply far above the 32 MiB response cap — exercises OversizeResponse.
            return {"id": req_id, "ok": True, "probe": "flood",
                    "data": "x" * (40 << 20)}
        return _error(req_id, "invalid_request")

    def _ping(self, req: dict, req_id) -> dict:
        return {"id": req_id, "ok": True, "pong": True}

    def _shutdown(self, req: dict, req_id) -> dict:
        return {"id": req_id, "ok": True, "shutting_down": True}

    # ------------------------------------------------------------ frame IO

    def serve(self) -> None:
        decode = self._decode_raw_json_frame
        encode = self._encode_raw_json_frame
        inp = sys.stdin.buffer
        out = sys.stdout.buffer
        shutdown = False
        while not shutdown:
            line = inp.readline(MAX_FRAME + 2)
            if not line:
                break
            if len(line) > MAX_FRAME:
                # Drain the rest of the oversized line in bounded chunks
                # BEFORE replying — otherwise its tail is parsed as the
                # next request frame (stream desync / frame smuggling).
                while not line.endswith(b"\n"):
                    line = inp.readline(MAX_FRAME + 2)
                    if not line:
                        break
                out.write(encode(_error(None, "request_too_large")))
                out.flush()
                continue
            try:
                request = decode(line)
            except Exception as exc:
                code = getattr(exc, "code", "raw_json_invalid")
                out.write(encode(_error(None, code)))
                out.flush()
                continue
            reply = self.handle(request)
            if isinstance(request, dict) and request.get("op") == "shutdown":
                shutdown = True
            out.write(encode(reply))
            out.flush()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine-src", required=True)
    args = parser.parse_args()
    worker = Worker(args.engine_src)
    worker.serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
