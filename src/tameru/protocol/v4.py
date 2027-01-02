"""Protocol v4: negotiated capabilities, session ops and raw-JSON frames.

v4 sits beside the frozen v1/v2/v3 schema (``schema.py`` keeps
``PROTOCOL_VERSION = 3``): a v4 worker still answers v3 requests
byte-for-byte, while v4 adds a first-exchange ``capabilities`` negotiation,
session ops bound to ``ContextSession`` and an NDJSON frame codec that
preserves lone surrogates as ``\\uXXXX`` escapes instead of silently
replacing them.

Rules mirror the v3 contract:

* Every v4 request is a closed field set per ``op``; unknown fields are
  ``unknown_field``, unknown ops are ``unknown_kind``.
* ``ProtocolError.code`` is always a fixed identifier — never request text
  or a field name.
* ``delta_id``/``correlation_id`` are bounded idempotency/correlation keys
  (``invalid_idempotency_key``); client-supplied ``auth_context`` is only
  meaningful to a worker running trusted-host-forwarding mode.
* Control/identity fields (event and delta ids, correlation ids, roles,
  kinds, record ids, evidence refs) REJECT lone surrogates: silently
  rewriting them to U+FFFD would collapse distinct wire identities into
  one. Payload text (ingest ``text``, step ``original_input``/``query``,
  pin/protect lines) keeps the v3 ``clean_text`` U+FFFD replacement —
  explicit, deterministic, and content is not identity.
* Wire payloads are bounded before allocation-heavy parsing: one frame is
  at most ``_MAX_FRAME_BYTES`` with ``_MAX_JSON_DEPTH`` nesting; ingest
  text, step input/query and import manifests carry their own caps.
"""
from __future__ import annotations

import json
import math
import platform
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from ..evidence.recall import MAX_CONTEXT_LINES, MAX_LIMIT, MAX_QUERY_CHARS
from ..foundation.version import ENGINE_VERSION
from ..model.validate import ValidationFailure, load_schema, validate
from ..runtime.fitter import FitPolicy
from ..runtime.handoff import EFFECT_STATUSES, RECEIPT_STATUSES
from .schema import (
    ALL_FIELDS,
    MAX_PIN_CHARS,
    MAX_PIN_PATTERNS,
    PROTOCOL_VERSION,
    ProtocolError,
    clean_text,
    validate_plan_request,
    validate_request,
    validate_stats_request,
)

PROTOCOL_V4_VERSION = 4
CAPABILITIES_SCHEMA = "tameru.capabilities/1"

V4_OPS = frozenset({
    "capabilities", "compress", "plan", "stats", "ingest", "step",
    "restore", "recall", "search", "fit", "fit_admit",
    "export_manifest", "import_manifest", "export_handoff", "import_handoff",
    "session_state", "receipts", "projection", "measure",
})

# Fields that mark a compress request as v4 even when ``protocol`` is absent
# or lower — their presence routes the request to the v4 validator.
V4_COMPRESS_EXTRA_FIELDS = frozenset({
    "pinned_lines", "protected_errors", "auth_context", "delta_id",
    "correlation_id",
})
COMPRESS_V4_FIELDS = ALL_FIELDS | V4_COMPRESS_EXTRA_FIELDS

_MAX_ID_CHARS = 128
_MAX_PIN_LINE_CHARS = 4096
_MAX_HANDLE_CHARS = 1024
_MAX_EVIDENCE_REFS = 32
_MAX_PIN_LIST = 256
_MAX_FRAME_BYTES = 2 * 1024 * 1024
_MAX_JSON_DEPTH = 64
_MAX_TEXT_CHARS = 1_048_576
_MAX_IMPORT_RECORDS = 1024
_MAX_IMPORT_REFS = 4096
_MAX_RECALL_BYTES = 262_144
_MAX_EXCLUDE_REFS = 128
_MAX_FIT_PARTS = 512
_MAX_FIT_WINDOW = 100_000_000
_MAX_HANDOFF_EFFECTS = 128
_MAX_HANDOFF_REFS = 256
_MAX_HANDOFF_CAPS = 128
_MAX_MEASURE_ITEMS = 512

_DELTA_OPS = frozenset({
    "add", "update", "complete", "supersede", "retract", "invalidate",
    "reopen", "block",
})

CAPABILITIES_FIELDS = frozenset({"id", "op", "protocol"})
INGEST_FIELDS = frozenset({
    "id", "op", "protocol", "event_id", "delta_id", "correlation_id",
    "role", "text", "kind", "op_kind", "record_id", "pinned",
    "evidence_refs", "auth_context",
})
STEP_FIELDS = frozenset({
    "id", "op", "protocol", "event_kind", "cache_state", "lossy_compress",
    "original_input", "query", "correlation_id",
})
RESTORE_FIELDS = frozenset({
    "id", "op", "protocol", "handle", "ref_id", "start", "end",
    "correlation_id",
})
RECALL_FIELDS = frozenset({
    "id", "op", "protocol", "query", "limit", "max_bytes", "exclude_refs",
    "correlation_id", "auth_context",
})
SEARCH_FIELDS = frozenset({
    "id", "op", "protocol", "handle", "ref_id", "pattern", "regex",
    "case_sensitive", "start_line", "end_line", "context_lines",
    "limit", "max_bytes", "correlation_id", "auth_context",
})
FIT_FIELDS = frozenset({
    "id", "op", "protocol", "parts", "window", "cold", "policy", "notes",
    "correlation_id", "auth_context",
})
FIT_ADMIT_FIELDS = frozenset({
    "id", "op", "protocol", "result", "policy", "correlation_id",
    "auth_context",
})
EXPORT_HANDOFF_FIELDS = frozenset({
    "id", "op", "protocol", "pending_effects", "workspace_refs",
    "correlation_id", "auth_context",
})
IMPORT_HANDOFF_FIELDS = frozenset({
    "id", "op", "protocol", "bundle", "host_capabilities",
    "required_capabilities", "effect_receipts", "policy",
    "turns_since_last_handoff", "correlation_id", "auth_context",
})
MEASURE_FIELDS = frozenset({
    "id", "op", "protocol", "text", "texts", "messages", "budget_tokens",
    "correlation_id", "auth_context",
})
IMPORT_FIELDS = frozenset({
    "id", "op", "protocol", "bundle", "correlation_id",
})
BARE_SESSION_FIELDS = frozenset({
    "id", "op", "protocol", "correlation_id", "auth_context",
})

_FIT_POLICY_FIELDS = frozenset({
    "activation", "target", "retain", "urgent", "regrowth", "payback",
    "quiet", "min_chars", "brief_share", "min_saving", "calm",
    "density_weighted", "telegraphic_headers", "admit_ratio",
    "admit_max_chars",
})
_TOOL_RESULT_FIELDS = frozenset({
    "key", "text", "ref", "tool", "label", "call", "query", "age",
})
_FIT_NOTES_FIELDS = frozenset({"read_back", "host_compaction", "usage"})
_FIT_USAGE_FIELDS = frozenset({"estimated", "actual"})
_PENDING_EFFECT_FIELDS = frozenset({
    "effect_id", "kind", "status", "target_record_id",
})
_EFFECT_RECEIPT_FIELDS = frozenset({
    "effect_id", "observed_status", "host_confirmation_id",
})
_HANDOFF_POLICY_FIELDS = frozenset({
    "max_workspace_refs", "min_handoff_interval_turns",
})
_MEASURE_MESSAGE_FIELDS = frozenset({"role", "text", "content"})

_OP_FIELDS: dict[str, frozenset[str]] = {
    "capabilities": CAPABILITIES_FIELDS,
    "compress": COMPRESS_V4_FIELDS,
    "ingest": INGEST_FIELDS,
    "step": STEP_FIELDS,
    "restore": RESTORE_FIELDS,
    "recall": RECALL_FIELDS,
    "search": SEARCH_FIELDS,
    "fit": FIT_FIELDS,
    "fit_admit": FIT_ADMIT_FIELDS,
    "export_manifest": BARE_SESSION_FIELDS,
    "import_manifest": IMPORT_FIELDS,
    "export_handoff": EXPORT_HANDOFF_FIELDS,
    "import_handoff": IMPORT_HANDOFF_FIELDS,
    "session_state": BARE_SESSION_FIELDS,
    "receipts": BARE_SESSION_FIELDS,
    "projection": BARE_SESSION_FIELDS,
    "measure": MEASURE_FIELDS,
    "stats": BARE_SESSION_FIELDS,
}


# ------------------------------------------------------------ raw JSON frames


def encode_raw_json_frame(obj: Any) -> bytes:
    """One NDJSON frame: canonical-ordered JSON, ``ensure_ascii`` so lone
    surrogates travel as ``\\uXXXX`` escapes and the frame is always ASCII."""
    try:
        line = json.dumps(
            obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise ProtocolError("raw_json_invalid") from None
    return (line + "\n").encode("utf-8")


def _reject_constant(_: str) -> None:
    raise ProtocolError("raw_json_invalid")


def _exceeds_json_depth(text: str, limit: int) -> bool:
    """True when ``text`` nests objects/arrays deeper than ``limit``.

    A single O(n) scan over the raw frame — no allocation, string- and
    escape-aware — run BEFORE ``json.loads`` so a nesting bomb is rejected
    before the parser allocates for it.
    """
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}":
            depth -= 1
    return False


def decode_raw_json_frame(raw: bytes) -> Any:
    """Decode exactly one NDJSON frame.

    ``raw`` may carry surrounding whitespace and one trailing newline; any
    interior line break means multiple frames or pretty-printing — both are
    ``raw_json_invalid`` for a single-frame decode. ``NaN``/``Infinity``
    constants are rejected; ``\\ud800``-``\\udfff`` escapes decode to lone
    surrogates untouched (no U+FFFD replacement). Frames over
    ``_MAX_FRAME_BYTES`` or nested deeper than ``_MAX_JSON_DEPTH`` are
    rejected before parsing.
    """
    if len(raw) > _MAX_FRAME_BYTES:
        raise ProtocolError("raw_json_invalid")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ProtocolError("raw_json_invalid") from None
    stripped = text.strip()
    if not stripped or "\n" in stripped or "\r" in stripped:
        raise ProtocolError("raw_json_invalid")
    if _exceeds_json_depth(stripped, _MAX_JSON_DEPTH):
        raise ProtocolError("raw_json_invalid")
    try:
        return json.loads(stripped, parse_constant=_reject_constant)
    except ProtocolError:
        raise
    except (ValueError, RecursionError):
        raise ProtocolError("raw_json_invalid") from None


# ------------------------------------------------------------- v4 validation


def _require_v4_protocol(raw: Mapping[str, Any]) -> None:
    declared = raw.get("protocol")
    if (isinstance(declared, bool) or not isinstance(declared, int)
            or declared != PROTOCOL_V4_VERSION):
        raise ProtocolError("unsupported_protocol")


def _has_lone_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _opt_str(value: Any, cap: int, code: str) -> str | None:
    """A bounded control/identity string — lone surrogates are REJECTED,
    never U+FFFD-rewritten: two distinct wire identities must not collapse
    into one after cleaning."""
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > cap:
        raise ProtocolError(code)
    if _has_lone_surrogate(value):
        raise ProtocolError(code)
    return value


def _key_field(value: Any, code: str) -> str | None:
    """An idempotency/correlation key: bounded non-empty string."""
    return _opt_str(value, _MAX_ID_CHARS, code)


def _bool_field_opt(value: Any, default: bool, code: str) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ProtocolError(code)
    return value


def _int_field_opt(value: Any, default: int, code: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ProtocolError(code)
    return value


def _pin_line_list(value: Any, code: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_PIN_LIST:
        raise ProtocolError(code)
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item \
                or len(item) > _MAX_PIN_LINE_CHARS:
            raise ProtocolError(code)
        cleaned = clean_text(item)[0]
        # pins compile as escaped regex literals bounded by MAX_PIN_CHARS —
        # reject what the engine could never use instead of letting the
        # call fail open with unsafe_pin_patterns.
        if len(re.escape(cleaned)) > MAX_PIN_CHARS:
            raise ProtocolError(code)
        out.append(cleaned)
    return out


def _auth_context_field(raw: Mapping[str, Any]) -> Any:
    value = raw.get("auth_context")
    if value is not None and not isinstance(value, Mapping):
        raise ProtocolError("invalid_auth_context")
    return value


def _validate_v4_compress(raw: Mapping[str, Any]) -> dict[str, Any]:
    pinned = _pin_line_list(raw.get("pinned_lines"), "invalid_pinned_lines")
    protected = _pin_line_list(
        raw.get("protected_errors"), "invalid_protected_errors")
    auth_context = _auth_context_field(raw)
    delta_id = _key_field(raw.get("delta_id"), "invalid_idempotency_key")
    correlation_id = _key_field(
        raw.get("correlation_id"), "invalid_idempotency_key")
    # the v3 validator owns every pre-v4 field; strip the v4 envelope bits
    # (``protocol`` included — v4 supersedes its declared-version gate)
    v3_part = {
        k: v for k, v in raw.items()
        if k not in V4_COMPRESS_EXTRA_FIELDS and k != "protocol"
    }
    kwargs = validate_request(v3_part)
    pins = list(kwargs.get("pin_patterns") or [])
    # v4 is stricter than the legacy fail-open path: a pin whose compiled
    # form exceeds the engine's pattern bound is a wire rejection here,
    # not an unsafe_pin_patterns no-op downstream.
    if any(len(pattern) > MAX_PIN_CHARS for pattern in pins):
        raise ProtocolError("bad_pin_patterns")
    if len(pins) + len(pinned) + len(protected) > MAX_PIN_PATTERNS:
        raise ProtocolError(
            "invalid_pinned_lines" if pinned else "invalid_protected_errors")
    pins.extend(re.escape(line) for line in pinned)
    pins.extend(re.escape(line) for line in protected)
    if pins:
        kwargs["pin_patterns"] = pins
    preset = raw.get("preset")
    return {
        "compress_kwargs": kwargs,
        "delta_id": delta_id,
        "correlation_id": correlation_id,
        "auth_context": auth_context,
        "preset": preset if isinstance(preset, str) else None,
    }


def _bounded_text(value: Any, code: str) -> str:
    """Payload text: bounded, then the explicit v3 U+FFFD replacement —
    content is not identity, so cleaning cannot collapse two requests."""
    if not isinstance(value, str) or len(value) > _MAX_TEXT_CHARS:
        raise ProtocolError(code)
    return clean_text(value)[0]


def _validate_v4_ingest(raw: Mapping[str, Any]) -> dict[str, Any]:
    text = _bounded_text(raw.get("text"), "invalid_request")
    event_id = _opt_str(raw.get("event_id"), _MAX_ID_CHARS, "invalid_request")
    delta_id = _key_field(raw.get("delta_id"), "invalid_idempotency_key")
    correlation_id = _key_field(
        raw.get("correlation_id"), "invalid_idempotency_key")
    if event_id is None and delta_id is None:
        raise ProtocolError("invalid_request")
    # delta_id is the idempotent identity; event_id is the client alias —
    # when both are present the delta identity wins.
    effective_id = delta_id if delta_id is not None else event_id
    role = _opt_str(raw.get("role"), 64, "invalid_request") or "user"
    kind = _opt_str(raw.get("kind"), 64, "invalid_request") or "task"
    op_kind = raw.get("op_kind", "add")
    if not isinstance(op_kind, str) or op_kind not in _DELTA_OPS:
        raise ProtocolError("invalid_request")
    record_id = raw.get("record_id")
    if record_id is not None and (
            not isinstance(record_id, str) or not record_id
            or len(record_id) > _MAX_ID_CHARS
            or _has_lone_surrogate(record_id)):
        raise ProtocolError("invalid_request")
    pinned = _bool_field_opt(raw.get("pinned"), False, "invalid_request")
    evidence = raw.get("evidence_refs")
    if evidence is None:
        evidence = []
    if not isinstance(evidence, list) or len(evidence) > _MAX_EVIDENCE_REFS \
            or any(
                not isinstance(x, str) or not x or len(x) > _MAX_ID_CHARS
                or _has_lone_surrogate(x)
                for x in evidence):
        raise ProtocolError("invalid_request")
    auth_context = _auth_context_field(raw)
    return {
        "event_id": effective_id,
        "role": role,
        "text": text,
        "kind": kind,
        "record_id": record_id,
        "op_kind": op_kind,
        "pinned": pinned,
        "evidence_refs": list(evidence),
        "correlation_id": correlation_id,
        "auth_context": auth_context,
    }


def _validate_v4_step(raw: Mapping[str, Any]) -> dict[str, Any]:
    event_kind = _opt_str(
        raw.get("event_kind"), 64, "invalid_request") or "optional"
    cache_state = _opt_str(
        raw.get("cache_state"), 64, "invalid_request") or "unknown"
    lossy = _bool_field_opt(
        raw.get("lossy_compress"), False, "invalid_request")
    original = raw.get("original_input")
    if original is not None and not isinstance(original, str):
        raise ProtocolError("invalid_request")
    if original is not None and len(original) > _MAX_TEXT_CHARS:
        raise ProtocolError("invalid_request")
    query = raw.get("query", "")
    if not isinstance(query, str) or len(query) > _MAX_TEXT_CHARS:
        raise ProtocolError("invalid_request")
    correlation_id = _key_field(
        raw.get("correlation_id"), "invalid_idempotency_key")
    return {
        "event_kind": event_kind,
        "cache_state": cache_state,
        "lossy_compress": lossy,
        "original_input": (
            clean_text(original)[0] if original is not None else None),
        "query": clean_text(query)[0],
        "correlation_id": correlation_id,
    }


def _validate_v4_restore(raw: Mapping[str, Any]) -> dict[str, Any]:
    handle = raw.get("handle")
    ref_id = raw.get("ref_id")
    if (handle is None) == (ref_id is None):
        raise ProtocolError("invalid_request")  # exactly one required
    if handle is not None and (
            not isinstance(handle, str) or not handle
            or len(handle) > _MAX_HANDLE_CHARS):
        raise ProtocolError("invalid_request")
    if ref_id is not None and (
            not isinstance(ref_id, str) or not ref_id
            or len(ref_id) > _MAX_ID_CHARS):
        raise ProtocolError("invalid_request")
    start = _int_field_opt(raw.get("start"), 0, "invalid_request")
    end = raw.get("end")
    if end is not None:
        if isinstance(end, bool) or not isinstance(end, int) or end < 0:
            raise ProtocolError("invalid_request")
        if end < start:
            raise ProtocolError("invalid_request")
    correlation_id = _key_field(
        raw.get("correlation_id"), "invalid_idempotency_key")
    return {
        "handle": handle, "ref_id": ref_id, "start": start, "end": end,
        "correlation_id": correlation_id,
    }


def _validate_v4_import(raw: Mapping[str, Any]) -> dict[str, Any]:
    bundle = raw.get("bundle")
    if not isinstance(bundle, Mapping):
        raise ProtocolError("invalid_request")
    # structural caps before the session parses the manifest — the frame
    # byte cap bounds total size; these bound record/ref fan-out
    records = bundle.get("records")
    if isinstance(records, (list, tuple)) \
            and len(records) > _MAX_IMPORT_RECORDS:
        raise ProtocolError("invalid_request")
    refs = bundle.get("refs")
    if isinstance(refs, (list, tuple)) \
            and len(refs) > _MAX_IMPORT_REFS:
        raise ProtocolError("invalid_request")
    correlation_id = _key_field(
        raw.get("correlation_id"), "invalid_idempotency_key")
    return {
        "bundle": dict(bundle),
        "correlation_id": correlation_id,
    }


def _validate_v4_bare(raw: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "correlation_id": _key_field(
            raw.get("correlation_id"), "invalid_idempotency_key"),
        "auth_context": _auth_context_field(raw),
    }


def _str_list_id(
    value: Any, max_items: int, max_chars: int, code: str = "invalid_request"
) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > max_items:
        raise ProtocolError(code)
    out: list[str] = []
    for item in value:
        s = _opt_str(item, max_chars, code)
        if s is None:
            raise ProtocolError(code)
        out.append(s)
    return out


def _validate_v4_recall(raw: Mapping[str, Any]) -> dict[str, Any]:
    query = raw.get("query")
    if not isinstance(query, str) or not query or len(query) > MAX_QUERY_CHARS:
        raise ProtocolError("invalid_request")
    limit = _int_field_opt(raw.get("limit"), 5, "invalid_request")
    if not 1 <= limit <= MAX_LIMIT:
        raise ProtocolError("invalid_request")
    max_bytes = _int_field_opt(raw.get("max_bytes"), 16_384, "invalid_request")
    if not 1 <= max_bytes <= _MAX_RECALL_BYTES:
        raise ProtocolError("invalid_request")
    exclude_refs = _str_list_id(
        raw.get("exclude_refs"), _MAX_EXCLUDE_REFS, _MAX_ID_CHARS)
    return {
        "query": clean_text(query)[0],
        "limit": limit,
        "max_bytes": max_bytes,
        "exclude_refs": exclude_refs,
        "correlation_id": _key_field(
            raw.get("correlation_id"), "invalid_idempotency_key"),
        "auth_context": _auth_context_field(raw),
    }


def _validate_v4_search(raw: Mapping[str, Any]) -> dict[str, Any]:
    handle = raw.get("handle")
    ref_id = raw.get("ref_id")
    if (handle is None) == (ref_id is None):
        raise ProtocolError("invalid_request")
    if handle is not None:
        handle = _opt_str(handle, _MAX_HANDLE_CHARS, "invalid_request")
    if ref_id is not None:
        ref_id = _opt_str(ref_id, _MAX_ID_CHARS, "invalid_request")
    pattern = raw.get("pattern")
    if (not isinstance(pattern, str) or not pattern
            or len(pattern) > MAX_QUERY_CHARS):
        raise ProtocolError("invalid_request")
    regex = _bool_field_opt(raw.get("regex"), False, "invalid_request")
    case_sensitive = _bool_field_opt(
        raw.get("case_sensitive"), False, "invalid_request")
    start_line = _int_field_opt(raw.get("start_line"), 1, "invalid_request")
    if start_line < 1:
        raise ProtocolError("invalid_request")
    end_line = raw.get("end_line")
    if end_line is not None:
        if (isinstance(end_line, bool) or not isinstance(end_line, int)
                or end_line < start_line):
            raise ProtocolError("invalid_request")
    context_lines = _int_field_opt(
        raw.get("context_lines"), 0, "invalid_request")
    if not 0 <= context_lines <= MAX_CONTEXT_LINES:
        raise ProtocolError("invalid_request")
    limit = _int_field_opt(raw.get("limit"), MAX_LIMIT, "invalid_request")
    if not 1 <= limit <= MAX_LIMIT:
        raise ProtocolError("invalid_request")
    max_bytes = _int_field_opt(raw.get("max_bytes"), 16_384, "invalid_request")
    if not 1 <= max_bytes <= _MAX_RECALL_BYTES:
        raise ProtocolError("invalid_request")
    return {
        "handle": handle,
        "ref_id": ref_id,
        "pattern": clean_text(pattern)[0],
        "regex": regex,
        "case_sensitive": case_sensitive,
        "start_line": start_line,
        "end_line": end_line,
        "context_lines": context_lines,
        "limit": limit,
        "max_bytes": max_bytes,
        "correlation_id": _key_field(
            raw.get("correlation_id"), "invalid_idempotency_key"),
        "auth_context": _auth_context_field(raw),
    }


def _validate_fit_policy(raw_policy: Any) -> FitPolicy | None:
    if raw_policy is None:
        return None
    if not isinstance(raw_policy, Mapping):
        raise ProtocolError("invalid_request")
    if set(raw_policy) - _FIT_POLICY_FIELDS:
        raise ProtocolError("unknown_field")
    kwargs: dict[str, Any] = {}
    float_keys = {
        "activation", "target", "retain", "urgent", "regrowth", "payback",
        "brief_share", "min_saving",
    }
    int_keys = {"quiet", "min_chars", "calm"}
    bool_keys = {"density_weighted", "telegraphic_headers"}
    for key, val in raw_policy.items():
        if key in float_keys:
            if (isinstance(val, bool) or not isinstance(val, (int, float))
                    or not math.isfinite(val)):
                raise ProtocolError("invalid_request")
            kwargs[key] = float(val)
        elif key in int_keys:
            if isinstance(val, bool) or not isinstance(val, int):
                raise ProtocolError("invalid_request")
            kwargs[key] = val
        elif key in bool_keys:
            if not isinstance(val, bool):
                raise ProtocolError("invalid_request")
            kwargs[key] = val
        elif key == "admit_ratio":
            if val is not None:
                if (isinstance(val, bool) or not isinstance(val, (int, float))
                        or not math.isfinite(val)):
                    raise ProtocolError("invalid_request")
                kwargs[key] = float(val)
            else:
                kwargs[key] = None
        elif key == "admit_max_chars":
            if val is not None and (
                    isinstance(val, bool) or not isinstance(val, int)):
                raise ProtocolError("invalid_request")
            kwargs[key] = val
    try:
        return FitPolicy(**kwargs)
    except (TypeError, ValueError):
        raise ProtocolError("invalid_request") from None


def _validate_tool_result(
    item: Any, remaining_chars: int
) -> tuple[dict[str, Any], int]:
    if not isinstance(item, Mapping):
        raise ProtocolError("invalid_request")
    if set(item) - _TOOL_RESULT_FIELDS:
        raise ProtocolError("unknown_field")
    key = _opt_str(item.get("key"), _MAX_ID_CHARS, "invalid_request")
    ref = _opt_str(item.get("ref"), _MAX_HANDLE_CHARS, "invalid_request")
    if key is None or ref is None:
        raise ProtocolError("invalid_request")
    text = item.get("text")
    if not isinstance(text, str) or len(text) > remaining_chars:
        raise ProtocolError("invalid_request")
    cleaned_text = clean_text(text)[0]
    tool = item.get("tool", "")
    if not isinstance(tool, str) or len(tool) > 256:
        raise ProtocolError("invalid_request")
    label = item.get("label", "")
    if not isinstance(label, str) or len(label) > 256:
        raise ProtocolError("invalid_request")
    call = item.get("call", "")
    if not isinstance(call, str) or len(call) > 1024:
        raise ProtocolError("invalid_request")
    query = item.get("query", "")
    if not isinstance(query, str) or len(query) > MAX_QUERY_CHARS:
        raise ProtocolError("invalid_request")
    age = _int_field_opt(item.get("age"), 0, "invalid_request")
    return {
        "key": key,
        "text": cleaned_text,
        "ref": ref,
        "tool": clean_text(tool)[0],
        "label": clean_text(label)[0],
        "call": clean_text(call)[0],
        "query": clean_text(query)[0],
        "age": age,
    }, len(text)


def _validate_v4_fit(raw: Mapping[str, Any]) -> dict[str, Any]:
    parts_raw = raw.get("parts")
    if not isinstance(parts_raw, list) or len(parts_raw) > _MAX_FIT_PARTS:
        raise ProtocolError("invalid_request")
    parts: list[int | dict[str, Any]] = []
    seen_keys: set[str] = set()
    remaining = _MAX_TEXT_CHARS
    for item in parts_raw:
        if isinstance(item, int) and not isinstance(item, bool):
            if item < 0 or item > _MAX_FIT_WINDOW:
                raise ProtocolError("invalid_request")
            parts.append(item)
        elif isinstance(item, Mapping):
            tr, used = _validate_tool_result(item, remaining)
            if tr["key"] in seen_keys:
                raise ProtocolError("invalid_request")
            seen_keys.add(tr["key"])
            remaining -= used
            parts.append(tr)
        else:
            raise ProtocolError("invalid_request")
    window = raw.get("window")
    if (isinstance(window, bool) or not isinstance(window, int)
            or not 1 <= window <= _MAX_FIT_WINDOW):
        raise ProtocolError("invalid_request")
    cold = _bool_field_opt(raw.get("cold"), False, "invalid_request")
    policy = _validate_fit_policy(raw.get("policy"))
    notes_raw = raw.get("notes")
    notes: dict[str, Any] = {}
    if notes_raw is not None:
        if not isinstance(notes_raw, Mapping):
            raise ProtocolError("invalid_request")
        if set(notes_raw) - _FIT_NOTES_FIELDS:
            raise ProtocolError("unknown_field")
        if "read_back" in notes_raw:
            notes["read_back"] = _str_list_id(
                notes_raw["read_back"], 64, 256)
        if "host_compaction" in notes_raw:
            notes["host_compaction"] = _bool_field_opt(
                notes_raw["host_compaction"], False, "invalid_request")
        if "usage" in notes_raw and notes_raw["usage"] is not None:
            usage = notes_raw["usage"]
            if not isinstance(usage, Mapping):
                raise ProtocolError("invalid_request")
            if set(usage) - _FIT_USAGE_FIELDS:
                raise ProtocolError("unknown_field")
            est = usage.get("estimated")
            act = usage.get("actual")
            if (isinstance(est, bool) or not isinstance(est, int) or est < 1
                    or isinstance(act, bool) or not isinstance(act, int)
                    or act < 1):
                raise ProtocolError("invalid_request")
            notes["usage"] = {"estimated": est, "actual": act}
    return {
        "parts": parts,
        "window": window,
        "cold": cold,
        "policy": policy,
        "notes": notes,
        "correlation_id": _key_field(
            raw.get("correlation_id"), "invalid_idempotency_key"),
        "auth_context": _auth_context_field(raw),
    }


def _validate_v4_fit_admit(raw: Mapping[str, Any]) -> dict[str, Any]:
    tr, _ = _validate_tool_result(raw.get("result"), _MAX_TEXT_CHARS)
    policy = _validate_fit_policy(raw.get("policy"))
    return {
        "result": tr,
        "policy": policy,
        "correlation_id": _key_field(
            raw.get("correlation_id"), "invalid_idempotency_key"),
        "auth_context": _auth_context_field(raw),
    }


def _validate_v4_export_handoff(raw: Mapping[str, Any]) -> dict[str, Any]:
    effects_raw = raw.get("pending_effects")
    effects: list[dict[str, Any]] = []
    if effects_raw is not None:
        if (not isinstance(effects_raw, list)
                or len(effects_raw) > _MAX_HANDOFF_EFFECTS):
            raise ProtocolError("invalid_request")
        seen: set[str] = set()
        for item in effects_raw:
            if not isinstance(item, Mapping):
                raise ProtocolError("invalid_request")
            if set(item) - _PENDING_EFFECT_FIELDS:
                raise ProtocolError("unknown_field")
            eid = _opt_str(
                item.get("effect_id"), _MAX_ID_CHARS, "invalid_request")
            kind = _opt_str(
                item.get("kind"), _MAX_ID_CHARS, "invalid_request")
            if eid is None or kind is None or eid in seen:
                raise ProtocolError("invalid_request")
            seen.add(eid)
            status = item.get("status", "unknown")
            if not isinstance(status, str) or status not in EFFECT_STATUSES:
                raise ProtocolError("invalid_request")
            target = item.get("target_record_id")
            if target is not None:
                target = _opt_str(target, _MAX_ID_CHARS, "invalid_request")
            effects.append({
                "effect_id": eid,
                "kind": kind,
                "status": status,
                "target_record_id": target,
            })
    workspace_refs = _str_list_id(
        raw.get("workspace_refs"), _MAX_HANDOFF_REFS, _MAX_HANDLE_CHARS)
    return {
        "pending_effects": effects,
        "workspace_refs": workspace_refs,
        "correlation_id": _key_field(
            raw.get("correlation_id"), "invalid_idempotency_key"),
        "auth_context": _auth_context_field(raw),
    }


def _validate_v4_import_handoff(raw: Mapping[str, Any]) -> dict[str, Any]:
    bundle = raw.get("bundle")
    if not isinstance(bundle, Mapping):
        raise ProtocolError("invalid_request")
    records = bundle.get("records")
    if isinstance(records, (list, tuple)) \
            and len(records) > _MAX_IMPORT_RECORDS:
        raise ProtocolError("invalid_request")
    refs = bundle.get("refs")
    if isinstance(refs, (list, tuple)) and len(refs) > _MAX_IMPORT_REFS:
        raise ProtocolError("invalid_request")
    pe = bundle.get("pending_effects")
    if isinstance(pe, (list, tuple)) and len(pe) > _MAX_HANDOFF_EFFECTS:
        raise ProtocolError("invalid_request")
    wrefs = bundle.get("workspace_refs")
    if isinstance(wrefs, (list, tuple)) and len(wrefs) > _MAX_HANDOFF_REFS:
        raise ProtocolError("invalid_request")
    host_caps = _str_list_id(
        raw.get("host_capabilities"), _MAX_HANDOFF_CAPS, _MAX_ID_CHARS)
    req_caps = _str_list_id(
        raw.get("required_capabilities"), _MAX_HANDOFF_CAPS, _MAX_ID_CHARS)
    receipts_raw = raw.get("effect_receipts")
    receipts: list[dict[str, Any]] = []
    if receipts_raw is not None:
        if (not isinstance(receipts_raw, list)
                or len(receipts_raw) > _MAX_HANDOFF_EFFECTS):
            raise ProtocolError("invalid_request")
        for item in receipts_raw:
            if not isinstance(item, Mapping):
                raise ProtocolError("invalid_request")
            if set(item) - _EFFECT_RECEIPT_FIELDS:
                raise ProtocolError("unknown_field")
            eid = _opt_str(
                item.get("effect_id"), _MAX_ID_CHARS, "invalid_request")
            conf = _opt_str(
                item.get("host_confirmation_id"),
                _MAX_ID_CHARS, "invalid_request")
            obs = item.get("observed_status")
            if (eid is None or conf is None
                    or not isinstance(obs, str)
                    or obs not in RECEIPT_STATUSES):
                raise ProtocolError("invalid_request")
            receipts.append({
                "effect_id": eid,
                "observed_status": obs,
                "host_confirmation_id": conf,
            })
    policy_raw = raw.get("policy")
    policy: dict[str, int] | None = None
    if policy_raw is not None:
        if not isinstance(policy_raw, Mapping):
            raise ProtocolError("invalid_request")
        if set(policy_raw) - _HANDOFF_POLICY_FIELDS:
            raise ProtocolError("unknown_field")
        policy = {}
        if "max_workspace_refs" in policy_raw:
            mwr = policy_raw["max_workspace_refs"]
            if (isinstance(mwr, bool) or not isinstance(mwr, int)
                    or not 1 <= mwr <= 1024):
                raise ProtocolError("invalid_request")
            policy["max_workspace_refs"] = mwr
        if "min_handoff_interval_turns" in policy_raw:
            mhi = policy_raw["min_handoff_interval_turns"]
            if (isinstance(mhi, bool) or not isinstance(mhi, int)
                    or not 0 <= mhi <= 10_000):
                raise ProtocolError("invalid_request")
            policy["min_handoff_interval_turns"] = mhi
    turns = raw.get("turns_since_last_handoff")
    if turns is not None:
        if isinstance(turns, bool) or not isinstance(turns, int) or turns < 0:
            raise ProtocolError("invalid_request")
    return {
        "bundle": dict(bundle),
        "host_capabilities": host_caps,
        "required_capabilities": req_caps,
        "effect_receipts": receipts,
        "policy": policy,
        "turns_since_last_handoff": turns,
        "correlation_id": _key_field(
            raw.get("correlation_id"), "invalid_idempotency_key"),
        "auth_context": _auth_context_field(raw),
    }


def _validate_v4_measure(raw: Mapping[str, Any]) -> dict[str, Any]:
    remaining = _MAX_TEXT_CHARS
    text_raw = raw.get("text")
    text: str | None = None
    if text_raw is not None:
        if not isinstance(text_raw, str) or len(text_raw) > remaining:
            raise ProtocolError("invalid_request")
        remaining -= len(text_raw)
        text = clean_text(text_raw)[0]
    texts_raw = raw.get("texts")
    texts: list[str] | None = None
    if texts_raw is not None:
        if (not isinstance(texts_raw, list)
                or len(texts_raw) > _MAX_MEASURE_ITEMS):
            raise ProtocolError("invalid_request")
        texts = []
        for item in texts_raw:
            if not isinstance(item, str) or len(item) > remaining:
                raise ProtocolError("invalid_request")
            remaining -= len(item)
            texts.append(clean_text(item)[0])
    msgs_raw = raw.get("messages")
    messages: list[dict[str, str]] | None = None
    if msgs_raw is not None:
        if (not isinstance(msgs_raw, list)
                or len(msgs_raw) > _MAX_MEASURE_ITEMS):
            raise ProtocolError("invalid_request")
        messages = []
        for item in msgs_raw:
            if not isinstance(item, Mapping):
                raise ProtocolError("invalid_request")
            if set(item) - _MEASURE_MESSAGE_FIELDS:
                raise ProtocolError("unknown_field")
            role = _opt_str(
                item.get("role"), 64, "invalid_request") or "user"
            body = item.get("text")
            if body is None:
                body = item.get("content", "")
            elif item.get("content") is not None:
                raise ProtocolError("invalid_request")
            if not isinstance(body, str) or len(body) > remaining:
                raise ProtocolError("invalid_request")
            remaining -= len(body)
            messages.append({"role": role, "text": clean_text(body)[0]})
    budget_tokens = raw.get("budget_tokens")
    if budget_tokens is not None:
        if (isinstance(budget_tokens, bool)
                or not isinstance(budget_tokens, int)
                or not 0 <= budget_tokens <= _MAX_FIT_WINDOW):
            raise ProtocolError("invalid_request")
    return {
        "text": text,
        "texts": texts,
        "messages": messages,
        "budget_tokens": budget_tokens,
        "correlation_id": _key_field(
            raw.get("correlation_id"), "invalid_idempotency_key"),
        "auth_context": _auth_context_field(raw),
    }


_V4_VALIDATORS: dict[
    str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
    "compress": _validate_v4_compress,
    "ingest": _validate_v4_ingest,
    "step": _validate_v4_step,
    "restore": _validate_v4_restore,
    "recall": _validate_v4_recall,
    "search": _validate_v4_search,
    "fit": _validate_v4_fit,
    "fit_admit": _validate_v4_fit_admit,
    "import_manifest": _validate_v4_import,
    "export_handoff": _validate_v4_export_handoff,
    "import_handoff": _validate_v4_import_handoff,
    "measure": _validate_v4_measure,
    "stats": _validate_v4_bare,
    "capabilities": lambda raw: {},
    "export_manifest": _validate_v4_bare,
    "session_state": _validate_v4_bare,
    "receipts": _validate_v4_bare,
    "projection": _validate_v4_bare,
}


def validate_v4_request(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate one v4 request into ``{"op", "params"}``.

    ``plan`` and v3 ``stats`` stay v3-compatible: they validate through the
    v3 schema verbatim (``protocol`` 3 semantics) and return their v3
    payloads. ``stats`` with ``protocol: 4`` validates as a v4 session
    stats request. Every other op requires ``protocol: 4`` and a closed
    per-op field set. Raises ``ProtocolError`` with a fixed code only.
    """
    if not isinstance(raw, Mapping):
        raise ProtocolError("invalid_request")
    op = raw.get("op", "compress")
    if not isinstance(op, str):
        raise ProtocolError("invalid_request")
    if op not in V4_OPS:
        raise ProtocolError("unknown_kind")
    if op == "plan":
        return {"op": op, "params": {"plan_input": validate_plan_request(raw)}}
    if op == "stats" and raw.get("protocol") != PROTOCOL_V4_VERSION:
        validate_stats_request(raw)
        return {"op": op, "params": {}}
    allowed = _OP_FIELDS[op]
    if set(raw) - allowed:
        raise ProtocolError("unknown_field")
    _require_v4_protocol(raw)
    params = _V4_VALIDATORS[op](raw)
    return {"op": op, "params": params}


# ----------------------------------------------------------- capabilities


def capabilities_response() -> dict[str, Any]:
    """The schema-validated ``tameru.capabilities/1`` negotiation reply."""
    body = {
        "schema": CAPABILITIES_SCHEMA,
        "protocol_versions": [1, 2, PROTOCOL_VERSION, PROTOCOL_V4_VERSION],
        "supported_ops": sorted(V4_OPS),
        "engine_version": ENGINE_VERSION,
        "python_version": platform.python_version(),
        "unidata_version": unicodedata.unidata_version,
        "supports_raw_json_surrogates": True,
        "supports_idempotency": True,
    }
    validate(body, load_schema("capabilities/1"))
    return body


@dataclass(frozen=True)
class NegotiatedProtocol:
    """The outcome of v4 negotiation: version 4 with capabilities, or a
    clean fallback to version 3 against a worker that predates v4."""

    version: int
    capabilities: dict[str, Any] | None


_CAPABILITIES_REPLY_FIELDS = (
    "schema", "protocol_versions", "supported_ops", "engine_version",
    "python_version", "unidata_version",
    "supports_raw_json_surrogates", "supports_idempotency",
)


def negotiate_protocol(
    send: Callable[[dict[str, Any]], dict[str, Any]],
) -> NegotiatedProtocol:
    """Run the v4 first exchange through ``send``.

    A v3 worker answers ``capabilities`` with ``unknown_kind`` — that is the
    clean fallback signal, not an error. An ``ok`` reply is only accepted
    after validating the capabilities body against the closed
    ``tameru.capabilities/1`` schema; anything else unexpected fails closed
    as ``negotiation_failed``.
    """
    reply = send({"op": "capabilities", "protocol": PROTOCOL_V4_VERSION})
    if not isinstance(reply, Mapping):
        raise ProtocolError("negotiation_failed")
    if reply.get("ok") is False and reply.get("error") == "unknown_kind":
        return NegotiatedProtocol(version=PROTOCOL_VERSION, capabilities=None)
    if reply.get("ok") is not True \
            or reply.get("schema") != CAPABILITIES_SCHEMA:
        raise ProtocolError("negotiation_failed")
    # the capabilities body is closed: envelope fields (id/ok) aside, every
    # key must be a schema field and every schema field must validate
    if set(reply) - {"id", "ok"} - set(_CAPABILITIES_REPLY_FIELDS):
        raise ProtocolError("negotiation_failed")
    body = {k: reply.get(k) for k in _CAPABILITIES_REPLY_FIELDS}
    try:
        validate(body, load_schema("capabilities/1"))
    except ValidationFailure:
        raise ProtocolError("negotiation_failed") from None
    versions = body["protocol_versions"]
    if isinstance(versions, list) \
            and PROTOCOL_V4_VERSION in versions:
        return NegotiatedProtocol(
            version=PROTOCOL_V4_VERSION, capabilities=body)
    raise ProtocolError("negotiation_failed")
