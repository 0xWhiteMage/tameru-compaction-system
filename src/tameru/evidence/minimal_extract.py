"""Deterministic source-bound minimal-evidence extractor (C07, X07 non-oracle Arm B).

Replaces oracle/hand-authored minimal values with a pure-stdlib,
zero-LLM-call extractor that surfaces high-signal verifiable facts from
raw tool outputs, bound to exact UTF-8 byte spans, 16-hex SHA-256 prefixes,
and an explicit omission receipt when any content is omitted.

Signals (strictly general, no corpus-specific hardcoding):
  1. Diagnostic/error lines (``is_diagnostic_line``, ``CRITICAL``, ``FAILED``,
     ``AssertionError``, non-zero ``exit_code``, ``CVE-``/``GHSA-`` findings).
  2. Authoritative / policy / lifecycle markers (prohibitions ``DO NOT``/
     ``MUST NOT``/``NEVER``, ``PINNED``, ``AUTHORITATIVE``, ``SUPERSEDED``,
     ``REVOKED``, ``replaces=``/``supersedes=``).
  3. Structural rarity inside homogeneous JSON/log streams: lines carrying
     keys/markers occurring in a small minority of records (e.g. an
     ``authoritative`` row or extra precision/rounding key buried inside
     hundreds of routine records).
  4. Unit/config precision contrasts (explicit ``KiB``/``KB``/``ms``/``bytes``
     definitions paired with config/limit or negation qualifiers).
  5. Optional caller ``query`` lexical match boost.

Every extracted line keeps its exact byte offset in the original UTF-8
payload so hosts can verify or expand any span losslessly.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

from ..analysis.fingerprints import is_diagnostic_line
from ..foundation.digest import sha256_text

_SECURITY_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CWE-\d+)\b", re.I)
_PROHIBITION_RE = re.compile(
    r"\b(?:DO\s+NOT|DO_NOT_USE|MUST\s+NOT|NEVER|FORBIDDEN|PROHIBITED|"
    r"POLICY_CONSTRAINT|REQUIRED_APPROVAL|PINNED|TLS_VERIFY)\b",
    re.I,
)
_LIFECYCLE_RE = re.compile(
    r"\b(?:AUTHORITATIVE|SUPERSEDED|REVOKED|INVALIDATED|EVIDENCE_NOTICE|"
    r"supersedes=|superseded_by=|replaces=|verdict=FAIL)\b",
    re.I,
)
_FAILURE_EXTRA_RE = re.compile(
    r"\b(?:CRITICAL|FAILED|AssertionError|Traceback|exit_code=[1-9]\d*|"
    r"OOM|overflowed|aborting build|expected\s+\S+,\s*got)\b"
    r"|^\s*-->\s+\S+:\d+",
    re.I,
)
_UNIT_CONFIG_RE = re.compile(
    r"(?:\b(?:CONFIG|limits|timeout|backoff|buffer|rounding|exact-\d+dp|do-not-round)\b.*"
    r"(?:\b\d+(?:\.\d+)?\s*(?:ms|s|KiB|KB|MiB|MB|GiB|GB|bytes|bps)\b|NOT\s+\d))"
    r"|\bdo-not-round\b|\bexact-\d+dp\b",
    re.I,
)
_JSON_KEY_RE = re.compile(r'^\s*"([A-Za-z0-9_.-]+)"\s*:')
_QUERY_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]{3,}")
_LINE_PREFIX_RE = re.compile(r"^\s*(?:20\d\d-\d\d-\d\d[ T]\d\d:\d\d:\d\d\s+)?([A-Z]{3,12}|#)\b")


@dataclass(frozen=True)
class SourceBoundFact:
    """One extracted fact anchored to its exact UTF-8 byte span in the source."""

    line_no: int        # 1-based physical line index
    byte_start: int
    byte_end: int
    sha256_prefix: str  # 16-hex SHA-256 of the exact extracted text
    category: str       # diagnostic | security | constraint | lifecycle | anomaly | query
    text: str


@dataclass(frozen=True)
class MinimalEvidenceExtract:
    """Compact, source-bound minimal projection with explicit omission accounting."""

    ref_id: str
    source_sha256: str
    total_chars: int
    total_lines: int
    facts: tuple[SourceBoundFact, ...]
    omitted_chars: int
    omitted_lines: int
    rendered: str


def _line_spans(raw_bytes: bytes) -> list[tuple[int, int, str]]:
    """Split raw UTF-8 bytes into ``(byte_start, byte_end, stripped_text)`` per line."""
    out: list[tuple[int, int, str]] = []
    pos = 0
    n = len(raw_bytes)
    while pos < n:
        nl = raw_bytes.find(b"\n", pos)
        stop = n if nl < 0 else nl + 1
        txt = raw_bytes[pos:stop].decode("utf-8", errors="replace").rstrip("\r\n")
        out.append((pos, stop, txt))
        pos = stop
    return out


def _rare_json_object_lines(lines: list[tuple[int, int, str]]) -> set[int]:
    """Identify line indices belonging to structurally rare JSON objects.

    When a JSON stream contains many repeated objects (e.g. 180 archived rows)
    plus 1–3 objects with unique keys (like ``margin_bps`` or ``rounding_policy``)
    or rare ``authoritative``/``FINAL`` values, return the 0-based line indices
    of those rare objects so the entire authoritative record stays intact.
    """
    key_counts: Counter[str] = Counter()
    line_keys: dict[int, str] = {}
    for idx, (_s, _e, txt) in enumerate(lines):
        m = _JSON_KEY_RE.match(txt)
        if m:
            k = m.group(1)
            key_counts[k] += 1
            line_keys[idx] = k

    if not key_counts or max(key_counts.values()) < 8:
        return set()

    # Rare keys: appear 1..3 times when dominant keys repeat >= 8 times
    rare_keys = {k for k, c in key_counts.items() if 1 <= c <= 3}
    seed_lines: set[int] = set()
    for idx, k in line_keys.items():
        if k in rare_keys:
            seed_lines.add(idx)
        elif re.search(r'"(?:authoritative|final|critical|failed|revoked)"', lines[idx][2], re.I):
            seed_lines.add(idx)

    if not seed_lines:
        return set()

    # Expand each seed line to its enclosing `{ ... }` object (bounded <= 20 lines)
    expanded: set[int] = set()
    n = len(lines)
    for seed in seed_lines:
        lo = seed
        while lo > 0 and seed - lo < 12 and "{" not in lines[lo][2]:
            lo -= 1
        hi = seed
        while hi + 1 < n and hi - seed < 12 and "}" not in lines[hi][2]:
            hi += 1
        if hi - lo <= 16:
            for j in range(lo, hi + 1):
                if lines[j][2].strip() not in ("{", "}", "},"):
                    expanded.add(j)
    return expanded


def _score_line(
    txt: str,
    *,
    is_rare_json: bool,
    prefix_tag: str,
    prefix_freq: int,
    total_lines: int,
    query_terms: frozenset[str],
) -> tuple[int, str]:
    """Return ``(score, category)``; score 0 means routine noise."""
    stripped = txt.strip()
    if not stripped or stripped in ("{", "}", "},", "[", "]"):
        return 0, ""

    score = 0
    category = ""

    if _SECURITY_ID_RE.search(stripped):
        score += 100
        category = "security"
    if _PROHIBITION_RE.search(stripped):
        score += 95
        category = category or "constraint"
    if _LIFECYCLE_RE.search(stripped):
        score += 90
        category = category or "lifecycle"
    if is_diagnostic_line(stripped) or _FAILURE_EXTRA_RE.search(stripped):
        # Demote repetitive lint/warning lines that share a high-frequency non-empty log prefix
        if (
            prefix_tag
            and prefix_freq > max(10, total_lines // 4)
            and "CRITICAL" not in stripped
            and not _SECURITY_ID_RE.search(stripped)
        ):
            score += 5
        else:
            score += 85
            category = category or "diagnostic"
    if _UNIT_CONFIG_RE.search(stripped):
        score += 80
        category = category or "constraint"
    if is_rare_json:
        score += 75
        category = category or "anomaly"

    if query_terms:
        low = stripped.lower()
        hits = sum(1 for t in query_terms if t in low)
        if hits >= 2 and prefix_freq <= max(5, total_lines // 10):
            score += 25 + 10 * min(hits, 4)
            category = category or "query"

    return score, category


def extract_minimal_evidence(
    text: str,
    *,
    ref_id: str,
    query: str = "",
    max_facts: int = 12,
    max_chars: int = 1200,
) -> MinimalEvidenceExtract:
    """Deterministically extract source-bound minimal facts + explicit omission receipt."""
    if not ref_id or not ref_id.strip():
        raise ValueError("ref_id must be a non-empty string")
    if isinstance(max_facts, bool) or not isinstance(max_facts, int) or max_facts < 1:
        raise ValueError("max_facts must be a positive int")
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 64:
        raise ValueError("max_chars must be an int >= 64")

    raw_bytes = text.encode("utf-8", errors="surrogatepass")
    source_sha = sha256_text(text)
    spans = _line_spans(raw_bytes)
    total_lines = len(spans)
    total_chars = len(text)

    if total_lines == 0:
        rendered = f"[ev:{ref_id} sha256={source_sha[:16]} empty]"
        return MinimalEvidenceExtract(
            ref_id=ref_id,
            source_sha256=source_sha,
            total_chars=0,
            total_lines=0,
            facts=(),
            omitted_chars=0,
            omitted_lines=0,
            rendered=rendered,
        )

    # Prefix-tag frequency helps suppress 300 identical WARN [lint] boilerplate lines
    prefix_counts: Counter[str] = Counter()
    line_prefixes: list[str] = []
    for _s, _e, txt in spans:
        m = _LINE_PREFIX_RE.match(txt)
        tag = m.group(1) if m else ""
        prefix_counts[tag] += 1
        line_prefixes.append(tag)

    rare_json = _rare_json_object_lines(spans)
    q_terms = frozenset(t.lower() for t in _QUERY_TOKEN_RE.findall(query)) if query else frozenset()

    scored: list[tuple[int, int, str]] = []  # (score, idx, category)
    for idx, (_s, _e, txt) in enumerate(spans):
        tag = line_prefixes[idx]
        sc, cat = _score_line(
            txt,
            is_rare_json=(idx in rare_json),
            prefix_tag=tag,
            prefix_freq=prefix_counts[tag] if tag else 0,
            total_lines=total_lines,
            query_terms=q_terms,
        )
        if sc >= 30:
            scored.append((sc, idx, cat))

    # Select top-scoring unique lines within max_facts & max_chars, then emit in
    # original document order to preserve causal/temporal sequence.
    scored.sort(key=lambda item: (-item[0], item[1]))
    chosen_indices: list[tuple[int, str]] = []
    seen_texts: set[str] = set()
    used_chars = 0
    for _sc, idx, cat in scored:
        if len(chosen_indices) >= max_facts:
            break
        line_txt = spans[idx][2].strip()
        if line_txt in seen_texts:
            continue
        if chosen_indices and used_chars + len(line_txt) > max_chars:
            continue
        seen_texts.add(line_txt)
        chosen_indices.append((idx, cat))
        used_chars += len(line_txt)

    chosen_indices.sort(key=lambda item: item[0])

    # Expand 1-line traceback/context continuation right after a high-signal failure
    # when space allows (e.g. AssertionError followed by file:line).
    facts: list[SourceBoundFact] = []
    kept_chars = 0
    for idx, cat in chosen_indices:
        b_start, b_end, txt = spans[idx]
        line_txt = txt.strip()
        facts.append(
            SourceBoundFact(
                line_no=idx + 1,
                byte_start=b_start,
                byte_end=b_end,
                sha256_prefix=sha256_text(line_txt)[:16],
                category=cat,
                text=line_txt,
            )
        )
        kept_chars += len(line_txt)

    omitted_lines = max(0, total_lines - len(facts))
    omitted_chars = max(0, total_chars - kept_chars)

    out_lines = [
        f"ev:{ref_id} sha256={source_sha[:16]} lines={total_lines} chars={total_chars}"
    ]
    for f in facts:
        out_lines.append(
            f"  @{f.byte_start}-{f.byte_end}#{f.sha256_prefix} [{f.category}] {f.text}"
        )
    if omitted_lines > 0 or omitted_chars > 0:
        out_lines.append(
            f"[omitted {omitted_chars} chars / {omitted_lines} lines — restore via {ref_id}]"
        )
    rendered = "\n".join(out_lines)

    return MinimalEvidenceExtract(
        ref_id=ref_id,
        source_sha256=source_sha,
        total_chars=total_chars,
        total_lines=total_lines,
        facts=tuple(facts),
        omitted_chars=omitted_chars,
        omitted_lines=omitted_lines,
        rendered=rendered,
    )
