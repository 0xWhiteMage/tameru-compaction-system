"""Heuristic intent-candidate extractor (C17, optional).

Scans bounded text for explicit intent markers (``TODO:``, ``GOAL:``,
``DECISION:``, ``CONSTRAINT:``, ``NOTE:``/``FACT:`` line prefixes) and
emits ``tameru.state-delta/1`` candidate dicts with ``authority:
"assistant"`` — which the engine's provenance map resolves to
``model_proposal``. Candidates are proposals only: applying them goes
through the ordinary ``ingest``/delta path where authority, evidence
guards and dedup all apply.

Disabled by default: ``extract_candidates`` returns ``[]`` unless the
caller passes ``enable=True`` or ``TAMERU_INTENT_EXTRACTOR`` is set to a
truthy value. Every failure mode returns ``[]`` — the extractor can
never break the caller (fail-open on malformed input or internal error).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any

#: Hard caps — the extractor is a hint generator, never a parser.
MAX_INPUT_CHARS = 65_536
MAX_CANDIDATES = 8
MAX_OPS_PER_DELTA = 16
MAX_TARGET_CHARS = 128
MAX_LINE_CHARS = 4_096

_ENABLE_ENV = "TAMERU_INTENT_EXTRACTOR"
_TRUTHY = {"1", "true", "yes", "on"}

#: (compiled line pattern, state-delta kind). Order matters: first match
#: wins per line.
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^\s*(?:todo|task|fixme|action item)\s*[:\-–—]\s*(?P<text>.+)$",
                re.IGNORECASE), "task"),
    (re.compile(r"^\s*(?:goal|objective|aim|target outcome)\s*[:\-–—]\s*(?P<text>.+)$",
                re.IGNORECASE), "goal"),
    (re.compile(r"^\s*(?:decision|decided|ruling|resolution)\s*[:\-–—]\s*(?P<text>.+)$",
                re.IGNORECASE), "decision"),
    (re.compile(r"^\s*(?:constraint|must|requirement|invariant)\s*[:\-–—]\s*(?P<text>.+)$",
                re.IGNORECASE), "constraint"),
    (re.compile(r"^\s*(?:note|remember|fact|observation)\s*[:\-–—]\s*(?P<text>.+)$",
                re.IGNORECASE), "fact"),
)


def enabled() -> bool:
    """True when the extractor is switched on via the environment."""
    return os.environ.get(_ENABLE_ENV, "").strip().lower() in _TRUTHY


def _target_for(kind: str, text: str) -> str:
    """Deterministic target id — same (kind, text) always maps to the same
    target so replayed extraction is idempotent at the reducer."""
    # errors="replace": lone surrogates in caller text must not raise —
    # one bad line would otherwise void the whole extraction.
    digest = hashlib.sha256(
        f"{kind}\x00{text}".encode("utf-8", errors="replace")).hexdigest()
    return f"intent-{digest[:24]}"


def _delta_id_for(branch: str, base_seq: int, ops: list[dict]) -> str:
    canonical = json.dumps(
        {"branch": branch, "base_seq": base_seq, "ops": ops},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"extract-{digest[:32]}"


def extract_candidates(
    text: Any,
    *,
    branch: str = "main",
    base_seq: int = 0,
    enable: bool | None = None,
) -> list[dict[str, Any]]:
    """Return candidate ``state-delta/1`` dicts for ``text``.

    ``enable=None`` defers to :func:`enabled` (env); ``enable=True``
    forces on, ``enable=False`` forces off. Returns ``[]`` when disabled,
    when nothing matches, or on ANY internal error — never raises.
    """
    try:
        if enable is None:
            enable = enabled()
        if not enable:
            return []
        if not isinstance(text, str) or not text:
            return []
        if len(text) > MAX_INPUT_CHARS:
            return []
        if not isinstance(branch, str) or not branch or len(branch) > 128:
            return []
        if not isinstance(base_seq, int) or isinstance(base_seq, bool) \
                or base_seq < 0:
            return []

        ops: list[dict[str, Any]] = []
        # Repeated identical marker lines resolve to the same target —
        # emit each target at most once per delta.
        seen_targets: set[str] = set()
        for line in text.splitlines():
            if len(ops) >= min(MAX_CANDIDATES, MAX_OPS_PER_DELTA):
                break
            if len(line) > MAX_LINE_CHARS:
                continue
            for pattern, kind in _PATTERNS:
                m = pattern.match(line)
                if m is None:
                    continue
                body = m.group("text").strip()
                if not body:
                    break
                target = _target_for(kind, body)
                if len(target) > MAX_TARGET_CHARS or target in seen_targets:
                    break
                seen_targets.add(target)
                ops.append({
                    "op": "add",
                    "target": target,
                    "kind": kind,
                    # Bind the proposal to the exact matched text.
                    "payload_digest": hashlib.sha256(
                        body.encode("utf-8", errors="replace")).hexdigest(),
                })
                break
        if not ops:
            return []
        return [{
            "schema": "tameru.state-delta/1",
            "delta_id": _delta_id_for(branch, base_seq, ops),
            "branch": branch,
            "base_seq": base_seq,
            # "assistant" authority → engine provenance "model_proposal":
            # a candidate, never auto-applied, never host authority.
            "authority": "assistant",
            "operations": ops,
        }]
    except Exception:
        return []
