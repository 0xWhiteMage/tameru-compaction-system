"""Flat line-record detection and reduction — strangler S4 relocation.

Byte-identical move from compress_context: key/value and flat-record splitting.
"""
from __future__ import annotations

import re

from ...analysis.terms import distinctive_query_terms, query_has_distinctive_selectors

_FLAT_RECORD_RE = re.compile(r"^[^\s:#][^:\n]{0,200}:\s+\S.*$")

def preprocess_flat_records(text: str, query: str) -> str:
    """Select exact rows from a flat key/value record dump."""
    from ..fingerprints import _fact_protected_set
    from ..pipeline import _error_protected_set, _selector_patterns

    if not query_has_distinctive_selectors(query):
        return text
    lines = text.split("\n")
    if any(not line.strip() for line in lines):
        return text
    if len(lines) < 6 or not all(_FLAT_RECORD_RE.match(line) for line in lines):
        return text
    terms = [
        term
        for term in distinctive_query_terms(query)
        if not term.startswith("script:")
    ]
    selectors = _selector_patterns(terms)
    # 1.10.0 (S5): flat records are key/value facts — a row the selectors miss stays.
    # 1.10.0 (S5, E6): so does a protected error exemplar.
    fact_protected = (
        _fact_protected_set(lines) | _error_protected_set(lines)
    )
    kept = [
        line
        for index, line in enumerate(lines)
        if index in fact_protected or any(rx.search(line) for rx in selectors)
    ]
    if not kept or len(kept) == len(lines):
        return text
    return "\n".join(kept)

_GIT_ONELINE_RE = re.compile(r"^[0-9a-f]{7,40}\s+\d{4}-\d{2}-\d{2}\s")

_NPM_VERBOSE_RE = re.compile(
    r"^\d+\s+(verbose|info|silly|http|warn|error|timing)\b"
)

def _looks_like_line_records(lines: list[str]) -> bool:
    """Git oneline / npm verbose / key/value listings: one record per line.

    Covers sysctl-style and settings-table lines instead of 10-line chunks.
    """
    sample = [ln for ln in lines[:80] if ln.strip()]
    if len(sample) < 8:
        return False
    git_n = sum(1 for ln in sample if _GIT_ONELINE_RE.match(ln))
    npm_n = sum(1 for ln in sample if _NPM_VERBOSE_RE.match(ln))
    if git_n >= 6 or npm_n >= 6:
        return True
    if len(sample) >= 20:
        kv_n = sum(
            1
            for ln in sample
            if len(ln) <= 200 and _KV_RECORD_RE.match(ln)
        )
        if kv_n * 10 >= len(sample) * 9:
            return True
    return False

_KV_RECORD_RE = re.compile(r"^[A-Za-z_][\w.\-/]*\s*(?:=|\|)\s*\S")
