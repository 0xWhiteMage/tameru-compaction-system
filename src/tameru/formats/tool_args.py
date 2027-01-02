"""Deterministic tool-call argument compaction (CliffCompaction, arXiv:2609.26779).

Coding agents accumulate huge prompt overhead not only from tool *outputs*
but also from historical tool-call *inputs* — e.g. ``write_file``,
``create_file``, ``edit_file`` or ``patch_file`` calls that inline entire
source files that already persist on disk or in the evidence store.

This module compacts oversized payload fields in historical tool-call
arguments deterministically (zero LLM calls, stdlib-only, fail-open):
  - preserves all short arguments and control/routing keys verbatim
    (``path``, ``file_path``, ``command``, ``cwd``, ``id``, etc.);
  - replaces oversized text payload fields (>= ``min_field_chars``) with a
    compact, verifiable receipt carrying exact ``sha256``, ``lines``,
    ``chars``, ``path`` hint, and bounded head/tail previews;
  - never mutates caller dicts, stays idempotent on already-compacted stubs,
    and fails open untouched on malformed JSON or non-mapping arguments.
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..foundation.digest import sha256_text

DEFAULT_MIN_FIELD_CHARS = 1024
DEFAULT_PREVIEW_CHARS = 160
_STUB_MARKER = "[tameru:tool_arg_compacted "

DEFAULT_PAYLOAD_FIELDS: frozenset[str] = frozenset({
    "content",
    "new_content",
    "old_content",
    "new_str",
    "old_str",
    "file_text",
    "text",
    "body",
    "patch",
    "diff",
    "code",
    "source",
    "script",
    "data",
    "input",
})

DEFAULT_PRESERVE_KEYS: frozenset[str] = frozenset({
    "path",
    "file_path",
    "filepath",
    "filename",
    "target",
    "destination",
    "dest",
    "command",
    "cmd",
    "cwd",
    "url",
    "uri",
    "id",
    "call_id",
    "ref",
    "mode",
    "encoding",
    "start_line",
    "end_line",
})

_PATH_HINT_KEYS: tuple[str, ...] = (
    "path", "file_path", "filepath", "filename", "target", "dest", "destination",
)


@dataclass(frozen=True)
class CompactedArgReceipt:
    """Deterministic provenance record for one compacted tool-call argument field."""

    field: str
    original_chars: int
    original_lines: int
    sha256: str
    path_hint: str
    compacted_chars: int


@dataclass(frozen=True)
class CompactedToolCall:
    """Result of compacting one tool call's argument mapping."""

    tool_name: str
    arguments: dict[str, Any]
    compacted_fields: tuple[CompactedArgReceipt, ...]
    chars_before: int
    chars_after: int
    changed: bool


def _path_hint(args: Mapping[str, Any]) -> str:
    for key in _PATH_HINT_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            # Keep single-line bounded path hint (no newline injection)
            return val.strip().replace("\r", " ").replace("\n", " ")[:160]
    return ""


def _build_stub(
    field: str,
    value: str,
    *,
    path_hint: str,
    preview_chars: int,
) -> tuple[str, CompactedArgReceipt]:
    digest = sha256_text(value)
    lines = value.count("\n") + 1
    orig_chars = len(value)
    loc = f" path={path_hint}" if path_hint else ""
    header = (
        f"{_STUB_MARKER}field={field}{loc} lines={lines} "
        f"chars={orig_chars} sha256={digest[:16]}]"
    )
    if preview_chars > 0:
        head = value[:preview_chars].rstrip("\r\n")
        tail = value[-preview_chars:].lstrip("\r\n") if orig_chars > preview_chars * 2 else ""
        parts = [header, head]
        if tail:
            parts.append("...")
            parts.append(tail)
        stub = "\n".join(parts)
    else:
        stub = header
    receipt = CompactedArgReceipt(
        field=field,
        original_chars=orig_chars,
        original_lines=lines,
        sha256=digest,
        path_hint=path_hint,
        compacted_chars=len(stub),
    )
    return stub, receipt


def compact_tool_call_args(
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    min_field_chars: int = DEFAULT_MIN_FIELD_CHARS,
    preview_chars: int = DEFAULT_PREVIEW_CHARS,
    payload_fields: frozenset[str] = DEFAULT_PAYLOAD_FIELDS,
    preserve_keys: frozenset[str] = DEFAULT_PRESERVE_KEYS,
) -> CompactedToolCall:
    """Deterministically compact oversized text payload fields in ``arguments``.

    Returns a fresh dict copy (never mutating ``arguments``).  Already-compacted
    stubs are left unchanged (strictly idempotent).  Fields whose replacement
    stub is not strictly shorter than the original value are kept verbatim.
    """
    if isinstance(min_field_chars, bool) or not isinstance(min_field_chars, int) or min_field_chars < 1:
        raise ValueError("min_field_chars must be a positive int")
    if isinstance(preview_chars, bool) or not isinstance(preview_chars, int) or preview_chars < 0:
        raise ValueError("preview_chars must be a non-negative int")

    hint = _path_hint(arguments)
    out: dict[str, Any] = {}
    receipts: list[CompactedArgReceipt] = []
    chars_before = 0
    chars_after = 0

    for key, val in arguments.items():
        if isinstance(val, str):
            chars_before += len(val)
            if (
                key not in preserve_keys
                and key in payload_fields
                and len(val) >= min_field_chars
                and not val.startswith(_STUB_MARKER)
            ):
                stub, receipt = _build_stub(
                    key, val, path_hint=hint, preview_chars=preview_chars
                )
                if len(stub) < len(val):
                    out[key] = stub
                    receipts.append(receipt)
                    chars_after += len(stub)
                    continue
            out[key] = val
            chars_after += len(val)
        else:
            out[key] = val

    return CompactedToolCall(
        tool_name=tool_name,
        arguments=out,
        compacted_fields=tuple(receipts),
        chars_before=chars_before,
        chars_after=chars_after,
        changed=bool(receipts),
    )


def compact_tool_call_json(
    tool_name: str,
    arguments_json: str,
    *,
    min_field_chars: int = DEFAULT_MIN_FIELD_CHARS,
    preview_chars: int = DEFAULT_PREVIEW_CHARS,
    payload_fields: frozenset[str] = DEFAULT_PAYLOAD_FIELDS,
    preserve_keys: frozenset[str] = DEFAULT_PRESERVE_KEYS,
) -> tuple[str, CompactedToolCall | None]:
    """Fail-open JSON wrapper around :func:`compact_tool_call_args`.

    Malformed JSON or non-object payloads return ``(arguments_json, None)``
    untouched.  When no field compacts, returns the original string untouched
    to avoid gratuitous whitespace/key-order churn that could invalidate
    downstream prefix caches.
    """
    try:
        parsed = json.loads(arguments_json)
    except Exception:
        return arguments_json, None
    if not isinstance(parsed, dict):
        return arguments_json, None
    result = compact_tool_call_args(
        tool_name,
        parsed,
        min_field_chars=min_field_chars,
        preview_chars=preview_chars,
        payload_fields=payload_fields,
        preserve_keys=preserve_keys,
    )
    if not result.changed:
        return arguments_json, result
    return json.dumps(result.arguments, ensure_ascii=False, separators=(",", ":")), result
