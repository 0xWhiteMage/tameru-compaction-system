"""Deterministic span recall over stored payloads.

``rank_spans`` is a pure BM25 ranker: ``documents`` are ``(ref_id, bytes)``
pairs oldest-first. Each document is split into non-overlapping windows of
at most 12 lines and 2000 bytes that never split a UTF-8 sequence; terms
come from NFKC+casefold text — word runs, whole joined identifiers for
tokens joined by ``._:/-`` plus their parts, and CJK character bigrams.
Scores use BM25 (k1=1.2, b=0.75) rounded to integer milli-units; only
positive scores are returned, ties prefer the newer document then the
lower byte offset, and byte-identical windows keep only the newest copy.
Scanning is bounded to 16 MiB newest-first.
"""
from __future__ import annotations

import math
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass

SCAN_CAP_BYTES = 16 * 1024 * 1024
MAX_QUERY_CHARS = 2_000
MAX_QUERY_TERMS = 64
MAX_LIMIT = 20
WINDOW_MAX_LINES = 12
WINDOW_MAX_BYTES = 2_000
BM25_K1 = 1.2
BM25_B = 0.75
MAX_REGEX_CHARS = 256
MAX_CONTEXT_LINES = 5
SEARCH_LINE_CAP = 8_192

_UNSAFE_REGEX_RE = re.compile(
    r"\\[1-9]"                         # backreferences
    r"|\(\?(?:=|!|<=|<!)"              # lookarounds
    r"|\([^()]*[+*][^()]*\)[+*{]"      # nested quantifiers e.g. (a+)+
)

_CJK_RANGES = (
    (0x3040, 0x30FF),    # hiragana, katakana
    (0x3400, 0x4DBF),    # CJK unified ideographs extension A
    (0x4E00, 0x9FFF),    # CJK unified ideographs
    (0xF900, 0xFAFF),    # CJK compatibility ideographs
    (0xAC00, 0xD7AF),    # hangul syllables
    (0x20000, 0x2FA1F),  # CJK unified ideographs extension B and later
)
_JOINERS = frozenset("._:/-")
_JOINER_CHARS = "._:/-"

# One linear pass over normalized text reproduces ``_terms``' token
# boundaries: a CJK run, or a maximal run of word/joiner characters.
# ``\w`` is exactly ``str.isalnum`` plus ``_`` in CPython's ``re``, so
# the lookahead excludes ``_`` and the CJK ranges to leave
# ``isalnum() and not _is_cjk()`` — ``_is_word`` — unchanged.
_CJK_CLASS = (
    "\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff"
    "\uac00-\ud7af\U00020000-\U0002fa1f")
_TOKEN_RE = re.compile(
    rf"(?P<cjk>[{_CJK_CLASS}]+)"
    rf"|(?P<tok>(?:(?![_{_CJK_CLASS}])\w|[._:/-])+)")
_JOINER_RE = re.compile(r"[._:/-]")
_JOINER_SPLIT_RE = re.compile(r"[._:/-]+")


@dataclass(frozen=True)
class RecallSpan:
    """One ranked window: byte offsets into the document's payload."""

    ref_id: str
    start: int
    end: int
    score: int  # BM25 in integer milli-units


@dataclass(frozen=True)
class RecallRanking:
    spans: tuple[RecallSpan, ...]
    scanned_bytes: int
    truncated: bool
    # Scored query terms (post-cap, sorted) with document frequency 0
    # across the scanned windows — they matched nothing that was read.
    unmatched_terms: tuple[str, ...] = ()


def _is_cjk(ch: str) -> bool:
    o = ord(ch)
    return any(lo <= o <= hi for lo, hi in _CJK_RANGES)


def _is_word(ch: str) -> bool:
    return ch.isalnum() and not _is_cjk(ch)


def _split_joiners(token: str) -> list[str]:
    # Splitting on joiner runs and dropping empties yields the same
    # non-empty non-joiner runs as a per-character scan.
    return [p for p in _JOINER_SPLIT_RE.split(token) if p]


def _terms(text: str) -> list[str]:
    """Term stream for one text: NFKC+casefold, then word runs, joined
    identifiers with their parts, and CJK character bigrams."""
    text = unicodedata.normalize("NFKC", text).casefold()
    terms: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if _is_cjk(ch):
            j = i + 1
            while j < n and _is_cjk(text[j]):
                j += 1
            run = text[i:j]
            if len(run) == 1:
                terms.append(run)
            else:
                terms.extend(run[k] + run[k + 1] for k in range(len(run) - 1))
            i = j
            continue
        if _is_word(ch) or ch in _JOINERS:
            j = i + 1
            while j < n and (_is_word(text[j]) or text[j] in _JOINERS):
                j += 1
            token = text[i:j]
            if any(_is_word(c) for c in token):
                terms.append(token)
                if any(c in _JOINERS for c in token):
                    terms.extend(_split_joiners(token))
            i = j
            continue
        i += 1
    return terms


def _window_stats(
    text: str,
    qset: frozenset[str],
    cjk_terms: bool,
) -> tuple[int, dict[str, int]]:
    """``(term_count, {query_term: tf})`` for one window's text.

    Emits exactly the multiset ``_terms`` would — whole word tokens,
    their joiner-separated parts and CJK singles/bigrams — but only
    query terms are materialised; every other term contributes just to
    the length count. ``cjk_terms`` is false when no query term can
    match a CJK emission, letting CJK runs skip string building.
    """
    text = unicodedata.normalize("NFKC", text).casefold()
    dl = 0
    tf: dict[str, int] = {}
    for m in _TOKEN_RE.finditer(text):
        if m.lastgroup == "cjk":
            run = m.group()
            n = len(run)
            dl += 1 if n == 1 else n - 1
            if cjk_terms:
                emitted: tuple[str, ...]
                if n == 1:
                    emitted = (run,)
                else:
                    emitted = tuple(
                        run[k] + run[k + 1] for k in range(n - 1))
                for term in emitted:
                    if term in qset:
                        tf[term] = tf.get(term, 0) + 1
            continue
        token = m.group()
        if not token.strip(_JOINER_CHARS):
            continue  # joiner-only run emits no terms
        dl += 1
        if token in qset:
            tf[token] = tf.get(token, 0) + 1
        if _JOINER_RE.search(token) is not None:
            parts = _split_joiners(token)
            dl += len(parts)
            for part in parts:
                if part in qset:
                    tf[part] = tf.get(part, 0) + 1
    return dl, tf


def _byte_len(s: str) -> int:
    return len(s.encode("utf-8", errors="surrogateescape"))


def _windows(data: bytes) -> list[tuple[int, int, str]]:
    """Non-overlapping ``(byte_start, byte_end, text)`` windows of at most
    12 lines and 2000 bytes; long lines split at character boundaries so a
    UTF-8 sequence is never divided."""
    text = data.decode("utf-8", errors="surrogateescape")
    out: list[tuple[int, int, str]] = []
    byte_pos = 0
    cur_parts: list[str] = []
    cur_bytes = 0
    cur_start = 0
    cur_count = 0

    def close() -> None:
        nonlocal cur_parts, cur_bytes, cur_count
        if cur_parts:
            out.append((cur_start, byte_pos, "".join(cur_parts)))
        cur_parts, cur_bytes, cur_count = [], 0, 0

    for line in text.splitlines(keepends=True):
        lb = _byte_len(line)
        if lb > WINDOW_MAX_BYTES:
            close()
            cstart = byte_pos
            cbytes = 0
            cparts: list[str] = []
            for ch in line:
                cb = _byte_len(ch)
                if cbytes + cb > WINDOW_MAX_BYTES and cparts:
                    out.append((cstart, cstart + cbytes, "".join(cparts)))
                    cstart += cbytes
                    cbytes = 0
                    cparts = []
                cparts.append(ch)
                cbytes += cb
            if cparts:
                out.append((cstart, cstart + cbytes, "".join(cparts)))
            byte_pos += lb
            continue
        if cur_parts and (cur_count >= WINDOW_MAX_LINES
                          or cur_bytes + lb > WINDOW_MAX_BYTES):
            close()
        if not cur_parts:
            cur_start = byte_pos
        cur_parts.append(line)
        cur_bytes += lb
        cur_count += 1
        byte_pos += lb
    close()
    return out


def rank_spans(
    documents: Sequence[tuple[str, bytes]],
    query: str,
    *,
    limit: int = 5,
) -> RecallRanking:
    """Rank payload windows against ``query`` (see module docstring)."""
    if not isinstance(query, str):
        raise ValueError("query must be a string")
    if len(query) > MAX_QUERY_CHARS:
        raise ValueError("query exceeds 2000 characters")
    if isinstance(limit, bool) or not isinstance(limit, int) \
            or not 1 <= limit <= MAX_LIMIT:
        raise ValueError("limit must be an int in 1..20")
    # A caller-supplied query may carry more than MAX_QUERY_TERMS
    # distinct terms: score only the first ones in query order instead
    # of raising — rank_spans never rejects caller text.
    qterms = sorted(list(dict.fromkeys(_terms(query)))[:MAX_QUERY_TERMS])

    docs = list(documents)
    scanned = 0
    truncated = False
    # (doc_index, start, end, ref_id, window_text); doc_index counts from
    # the oldest document so a higher index is newer.
    candidates: list[tuple[int, int, int, str, str]] = []
    seen_windows: set[bytes] = set()
    for idx in range(len(docs) - 1, -1, -1):
        ref_id, data = docs[idx]
        if scanned + len(data) > SCAN_CAP_BYTES:
            truncated = True
            break
        scanned += len(data)
        for start, end, wtext in _windows(data):
            key = data[start:end]
            if key in seen_windows:
                continue
            seen_windows.add(key)
            candidates.append((idx, start, end, ref_id, wtext))

    if not candidates or not qterms:
        return RecallRanking(
            spans=(), scanned_bytes=scanned, truncated=truncated,
            # nothing was scored: every query term is unmatched, and an
            # empty query has no terms to report
            unmatched_terms=tuple(qterms) if not candidates else ())

    qset = frozenset(qterms)
    cjk_terms = any(_is_cjk(t[0]) for t in qset)
    stats = [_window_stats(w[4], qset, cjk_terms) for w in candidates]
    df: dict[str, int] = {}
    for _dl, tfmap in stats:
        for term in qterms:
            if tfmap.get(term):
                df[term] = df.get(term, 0) + 1
    lengths = [dl for dl, _tf in stats]
    n_windows = len(candidates)
    avgdl = sum(lengths) / n_windows

    scored: list[tuple[int, int, int, int, str]] = []
    for (idx, start, end, ref_id, _wt), (dl, tfmap) in zip(
            candidates, stats):
        total = 0.0
        norm = dl / avgdl if avgdl else 0.0
        for term in qterms:
            tf = tfmap.get(term, 0)
            if not tf:
                continue
            d = df[term]
            idf = math.log(1.0 + (n_windows - d + 0.5) / (d + 0.5))
            denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * norm)
            total += idf * (tf * (BM25_K1 + 1.0)) / denom
        if total > 0.0:
            # A positive score rounding below one milli-unit still
            # ranks — clamp to 1 instead of dropping the hit.
            milli = max(1, int(round(total * 1000)))
            scored.append((milli, idx, start, end, ref_id))

    scored.sort(key=lambda s: (-s[0], -s[1], s[2]))
    spans = tuple(
        RecallSpan(ref_id=ref_id, start=start, end=end, score=milli)
        for milli, _idx, start, end, ref_id in scored[:limit]
    )
    return RecallRanking(
        spans=spans, scanned_bytes=scanned, truncated=truncated,
        unmatched_terms=tuple(t for t in qterms if not df.get(t)))


@dataclass(frozen=True)
class SearchMatch:
    """One scoped-search line hit or surrounding context line."""

    line_number: int  # 1-based physical line number
    start: int        # byte offset in source payload
    end: int          # exclusive byte offset in source payload
    matched: bool     # False for context-only lines


@dataclass(frozen=True)
class ScopedSearchResult:
    """Bounded result of literal or safe-regex line search on one payload."""

    matches: tuple[SearchMatch, ...]
    total_matches: int
    line_count: int
    truncated: bool


def _compile_search_regex(pattern: str, case_sensitive: bool) -> re.Pattern[str]:
    if len(pattern) > MAX_REGEX_CHARS:
        raise ValueError(f"regex pattern exceeds {MAX_REGEX_CHARS} characters")
    if _UNSAFE_REGEX_RE.search(pattern) is not None:
        raise ValueError("unsafe regex pattern")
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"invalid regex pattern: {exc}") from exc


def search_lines(
    data: bytes,
    pattern: str,
    *,
    regex: bool = False,
    case_sensitive: bool = False,
    start_line: int = 1,
    end_line: int | None = None,
    context_lines: int = 0,
    limit: int = MAX_LIMIT,
    max_bytes: int = 16_384,
) -> ScopedSearchResult:
    """Search lines in one stored payload by literal substring or safe regex.

    Returns exact 1-based line numbers and byte offsets into ``data`` without
    splitting UTF-8 sequences. Literal search uses NFKC+casefold matching when
    ``case_sensitive=False``; regex search refuses backreferences, lookarounds,
    nested quantifiers and patterns over 256 characters, skips lines longer
    than ``SEARCH_LINE_CAP`` (marking ``truncated=True`` instead of matching
    against a synthetic cutoff), and is intended for trusted host callers —
    the model-facing ``context.search`` tool accepts literal patterns only.
    """
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("pattern must be a non-empty string")
    if len(pattern) > MAX_QUERY_CHARS:
        raise ValueError(f"pattern exceeds {MAX_QUERY_CHARS} characters")
    if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
        raise ValueError("start_line must be an int >= 1")
    if end_line is not None and (
        isinstance(end_line, bool) or not isinstance(end_line, int) or end_line < start_line
    ):
        raise ValueError("end_line must be an int >= start_line")
    if (
        isinstance(context_lines, bool)
        or not isinstance(context_lines, int)
        or not 0 <= context_lines <= MAX_CONTEXT_LINES
    ):
        raise ValueError(f"context_lines must be an int in 0..{MAX_CONTEXT_LINES}")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
        raise ValueError(f"limit must be an int in 1..{MAX_LIMIT}")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive int")

    compiled = _compile_search_regex(pattern, case_sensitive) if regex else None
    needle = (
        pattern if case_sensitive else unicodedata.normalize("NFKC", pattern).casefold()
    )

    # Split into exact byte spans preserving physical line indices (1-based).
    spans: list[tuple[int, int]] = []
    pos = 0
    total_len = len(data)
    while pos < total_len:
        nl = data.find(b"\n", pos)
        stop = total_len if nl < 0 else nl + 1
        spans.append((pos, stop))
        pos = stop
    line_count = len(spans)
    lo_idx = min(start_line - 1, line_count)
    hi_idx = line_count if end_line is None else min(end_line, line_count)

    matched_indices: list[int] = []
    all_matched_indices: set[int] = set()
    total_matches = 0
    truncated = False
    for idx in range(lo_idx, hi_idx):
        s, e = spans[idx]
        text = data[s:e].decode("utf-8", errors="replace").rstrip("\r\n")
        if compiled is not None:
            if len(text) > SEARCH_LINE_CAP:
                truncated = True
                continue
            hit = compiled.search(text) is not None
        elif case_sensitive:
            hit = needle in text
        else:
            hit = needle in unicodedata.normalize("NFKC", text).casefold()
        if hit:
            total_matches += 1
            all_matched_indices.add(idx)
            if len(matched_indices) < limit:
                matched_indices.append(idx)

    truncated = truncated or (total_matches > len(matched_indices))
    selected: dict[int, bool] = {}
    for idx in matched_indices:
        c_lo = max(lo_idx, idx - context_lines)
        c_hi = min(hi_idx - 1, idx + context_lines)
        for j in range(c_lo, c_hi + 1):
            if j == idx:
                selected[j] = True
            elif j not in all_matched_indices:
                # Never emit overflow matches beyond limit as nonmatching context.
                selected.setdefault(j, False)

    # Reserve bytes for matching lines first so oversized context never hides hits.
    chosen: set[int] = set()
    used = 0
    for idx in matched_indices:
        s, e = spans[idx]
        size = e - s
        if used + size <= max_bytes:
            chosen.add(idx)
            used += size
        else:
            truncated = True
    for idx in sorted(selected):
        if selected[idx]:
            continue
        s, e = spans[idx]
        size = e - s
        if used + size <= max_bytes:
            chosen.add(idx)
            used += size
        else:
            truncated = True

    matches: list[SearchMatch] = [
        SearchMatch(
            line_number=idx + 1,
            start=spans[idx][0],
            end=spans[idx][1],
            matched=selected[idx],
        )
        for idx in sorted(chosen)
    ]
    return ScopedSearchResult(
        matches=tuple(matches),
        total_matches=total_matches,
        line_count=line_count,
        truncated=truncated,
    )
