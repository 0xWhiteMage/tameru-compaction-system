"""Lexical verification — strangler S7 relocation (part 1).

Byte-identical move from compress_context: verification that the compressed
output preserves the evidence a reader needs — critical-line accounting,
source-key extraction, evidence blobs and verify_compression itself.
"""
from __future__ import annotations

import bisect
import unicodedata
import hashlib
import re
from typing import Any

from ..analysis.fingerprints import _COUNT_PREFIX_RE, _RX_LINE_CAP
from ..analysis.terms import _extract_entities, _extract_terms
from ..foundation.content_cache import _MEMO_MAX_CHARS, content_memo
from ..foundation.version import ENGINE_VERSION
from ..trust.trust_lines import (
    _TRUST_RISK_RE,
    _is_trust_risk_line,
    _neutralize_forged_markers,
    _normalise_instruction_text,
)
from .preprocess.quotes import _GUTTER_RE


def _match_fold(text: str) -> str:
    """The lower-cased NFKC view keys are looked up in (ASCII: plain ``lower``)."""
    return text.lower() if text.isascii() else unicodedata.normalize("NFKC", text).lower()
@content_memo("evidence_blob", max_chars=_MEMO_MAX_CHARS, version=lambda: ENGINE_VERSION)
def _evidence_blob(text: str) -> str:
    """``_match_fold(text)`` without its trust-risk lines. Injection-shaped text is never evidence: a key that only
    an instruction-override line holds is not present, and such a line never counts as kept."""
    folded = _match_fold(text)
    if _TRUST_RISK_RE.search(_normalise_instruction_text(folded)) is None:
        return folded
    return "\n".join(ln for ln in folded.split("\n") if not _is_trust_risk_line(ln))
def _source_keys(query: str, blob: str) -> list[str]:
    """The entities and terms of ``query`` that occur in ``blob`` (a folded source). Only these can count for or
    against recall: a query word the text never contains says nothing about what was kept."""
    keys: list[str] = []
    seen: set[str] = set()
    for item in _extract_entities(query) + _extract_terms(query):
        if item not in seen and item.lower() in blob:
            keys.append(item)
            seen.add(item)
    return keys
_CRITICAL_ERROR_RE = re.compile(
    r"\b(?:error|exception|traceback|fail|fatal|timeout|denied|invalid)\b", re.IGNORECASE
)
def _critical_kept(critical: list[str], compressed: str) -> int:
    """How many of the ``critical`` lines (stripped, original case) the compressed text still holds."""
    kept = 0
    # Perf (v1.4.0, E2): lowercase the compressed text ONCE. Lowering it inside
    # the per-line loop was O(lines x output) — 30 s of a 35 s run on a 650 KB
    # log (and ~10x worse again when the output holds a non-ASCII "[…]").
    compressed_lower = compressed.lower()
    # Collapse prefixes do not change a line's facts. Neither does forged-marker
    # neutralization: a kept line whose span was bracket-translated still counts
    # as kept — but only through its own neutralized form, so a genuinely
    # fullwidth lookalike cannot stand in for a different dropped line.
    out_lines: set[str] = set()
    for out_line in compressed_lower.split("\n"):
        out_line = out_line.strip()
        out_lines.add(out_line)
        bare = _COUNT_PREFIX_RE.sub("", out_line, count=1)
        if bare is not out_line:
            out_lines.add(bare)
    for line in critical:
        core = line.strip()
        # Neutralize BEFORE lowering: the marker patterns are case-sensitive
        # (e.g. CC-Retrieve), and Unicode lowering can push a marker body past
        # its length bound — either way a retained line would read as dropped.
        if core.lower() in out_lines or _neutralize_forged_markers(core).lower() in out_lines:
            kept += 1
    return kept
_KEY_LINE_MAX = 12  # a key found on more lines than this names a topic, not a line that must survive
def _verification_critical_lines(original: str, keys: list[str]) -> list[str]:
    """The lines whose loss the verifier counts (1.10.0): error lines, and the lines that hold a query key the
    source contains and that are rare (at most ``_KEY_LINE_MAX`` lines). A line with only a number or a
    ``key: value`` in it is not critical. Trust-risk lines never count; identical stripped lines count once."""
    lines = original.split("\n")
    flines = [ln.lower() for ln in lines] if original.isascii() else [_match_fold(ln) for ln in lines]
    key_hits: set[int] = set()
    wanted = [k.lower() for k in keys if len(k) >= 2]
    if wanted:
        # one pass per key over the folded text (C speed), then each hit position -> its line
        blob = "\n".join(flines)
        starts: list[int] = []
        pos = 0
        for fl in flines:
            starts.append(pos)
            pos += len(fl) + 1
        for key in wanted:
            found: set[int] = set()
            at = blob.find(key)
            while at >= 0 and len(found) <= _KEY_LINE_MAX:
                found.add(bisect.bisect_right(starts, at) - 1)
                at = blob.find(key, at + 1)
            if len(found) <= _KEY_LINE_MAX:
                key_hits |= found
    critical: list[str] = []
    seen: set[str] = set()
    for i, raw in enumerate(lines):
        t = raw.strip()
        if not t:
            continue
        scan = t[:_RX_LINE_CAP]
        if i not in key_hits and _CRITICAL_ERROR_RE.search(scan) is None:
            continue
        if _is_trust_risk_line(scan):
            continue
        shape = flines[i].strip()
        if shape in seen:
            continue
        seen.add(shape)
        critical.append(t)
    return critical
def verify_compression(
    original: str,
    compressed: str,
    query: str,
) -> dict[str, Any]:
    """Post-compression self-check, mirroring Baseline RAG's verifier object.

    Returns a dict with:
      entity_recall     — fraction of the query's entities/terms THE ORIGINAL CONTAINS that are in compressed
      keyword_recall    — the same over the query's terms alone (same source-present denominator)
      important_kept_pct — fraction of critical lines retained
      critical_lines_total / kept / dropped
      keys_total        — how many query keys the original contains (0: recall says nothing)
      risk              — "low" / "medium" / "high" based on recall thresholds
      score             — overall 0-1 quality score (weighted blend)

    1.10.0: a query word the text never contains no longer counts against recall (with a long tool-call
    query, confidence used to fall as savings rose for that reason alone); critical lines are error lines
    and the rare lines holding a query key, not every line with a number; trust-risk lines count for
    nothing. With no key in the text, recall is not evidence: the score is the critical-line retention.

    This is a diagnostic pass: it does NOT modify the compressed output.
    Callers can use the result to decide whether to re-compress with a
    different strategy, expand dropped blocks, or fail open.
    """
    source = _evidence_blob(original)
    kept_text = _evidence_blob(compressed)
    keys = _source_keys(query, source)
    if keys:
        entity_recall = sum(1 for k in keys if k.lower() in kept_text) / len(keys)
        query_terms = set(_extract_terms(query))
        term_keys = [k for k in keys if k in query_terms]
        keyword_recall = (
            sum(1 for k in term_keys if k.lower() in kept_text) / len(term_keys) if term_keys else entity_recall
        )
    else:
        entity_recall = keyword_recall = 1.0

    critical = _verification_critical_lines(original, keys)
    cl_total = len(critical)
    cl_kept = _critical_kept(critical, compressed) if critical else 0
    important_kept_pct = (cl_kept / cl_total) if cl_total > 0 else 1.0
    critical_lines_dropped = cl_total - cl_kept

    # Risk assessment: combine all three signals
    risk = "low"
    if keys:
        if entity_recall < 0.5:
            risk = "high"
        elif entity_recall < 0.8:
            risk = "medium"
        if keyword_recall < 0.5 and risk == "low":
            risk = "medium"
        elif keyword_recall < 0.3:
            risk = "high"
    if important_kept_pct < 0.5 and risk != "high":
        risk = "high" if important_kept_pct < 0.3 else "medium"

    # Overall score: weighted blend (entity recall matters most for
    # answer quality, keyword recall next, critical lines last). With no key
    # in the text there is no recall to blend.
    if keys:
        score = round(0.5 * entity_recall + 0.3 * keyword_recall + 0.2 * important_kept_pct, 3)
    else:
        score = round(important_kept_pct, 3)

    return {
        "entity_recall": round(entity_recall, 3),
        "keyword_recall": round(keyword_recall, 3),
        "important_kept_pct": round(important_kept_pct, 3),
        "critical_lines_total": cl_total,
        "critical_lines_kept": cl_kept,
        "critical_lines_dropped": critical_lines_dropped,
        "keys_total": len(keys),
        "risk": risk,
        "score": score,
    }
def _verify_and_adjust_risk(
    *,
    anchor_lines: Any,
    compressed: str,
    derived_terms: Any,
    fail_open: bool,
    original_tokens: int,
    query: str,
    recall: Any,
    risk: str,
    route_hint: Any,
    structural_exit: bool = False,
    text: str,
) -> tuple[Any, str, Any]:
    """Run the post-compression verifier (diagnostic only) and fold its risk and score in; a derived or error-anchored objective never rates 'low'. Returns (verifier, risk, recall).

    ``structural_exit`` (1.10.0): the result is the structural fold, which counts repeats instead of dropping them; the verifier's
    critical-line tally cannot read ``[×N]`` and would rate every folded log "high", so its risk does not raise the fold's own."""
    verifier = None
    if not fail_open and compressed and original_tokens > 50:
        if route_hint == "numbered_code":
            # the gutter ("12: ") is not content: it must not read as key: value
            verifier = verify_compression(
                "\n".join(_GUTTER_RE.sub("", ln, count=1) for ln in text.split("\n")),
                "\n".join(_GUTTER_RE.sub("", ln, count=1) for ln in compressed.split("\n")),
                query or "",
            )
        else:
            verifier = verify_compression(text, compressed, query or "")
        risk_order = {"low": 0, "medium": 1, "high": 2}
        verifier_risk = str(verifier.get("risk", "high"))
        if risk_order.get(verifier_risk, 2) > risk_order.get(risk, 2) and not structural_exit:
            risk = verifier_risk
        recall = min(recall, float(verifier.get("score", 0.0)))
    # An inferred objective is advisory context, not caller intent — a
    # derived query never earns a "low" compression-risk rating.
    if (derived_terms or anchor_lines) and risk == "low":
        risk = "medium"
    return verifier, risk, recall
