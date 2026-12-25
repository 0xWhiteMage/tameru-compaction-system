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
import unicodedata
from collections import Counter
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

_CJK_RANGES = (
    (0x3040, 0x30FF),    # hiragana, katakana
    (0x3400, 0x4DBF),    # CJK unified ideographs extension A
    (0x4E00, 0x9FFF),    # CJK unified ideographs
    (0xF900, 0xFAFF),    # CJK compatibility ideographs
    (0xAC00, 0xD7AF),    # hangul syllables
    (0x20000, 0x2FA1F),  # CJK unified ideographs extension B and later
)
_JOINERS = frozenset("._:/-")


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


def _is_cjk(ch: str) -> bool:
    o = ord(ch)
    return any(lo <= o <= hi for lo, hi in _CJK_RANGES)


def _is_word(ch: str) -> bool:
    return ch.isalnum() and not _is_cjk(ch)


def _split_joiners(token: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    for ch in token:
        if ch in _JOINERS:
            if cur:
                parts.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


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


def _term_counts(text: str) -> Counter[str]:
    counts: Counter[str] = Counter()
    counts.update(_terms(text))
    return counts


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
        return RecallRanking(spans=(), scanned_bytes=scanned,
                             truncated=truncated)

    window_counts = [_term_counts(w[4]) for w in candidates]
    df: dict[str, int] = {}
    for wc in window_counts:
        for term in wc:
            df[term] = df.get(term, 0) + 1
    lengths = [sum(wc.values()) for wc in window_counts]
    n_windows = len(candidates)
    avgdl = sum(lengths) / n_windows

    scored: list[tuple[int, int, int, int, str]] = []
    for (idx, start, end, ref_id, _wt), wc, dl in zip(
            candidates, window_counts, lengths):
        total = 0.0
        norm = dl / avgdl if avgdl else 0.0
        for term in qterms:
            tf = wc.get(term, 0)
            if not tf:
                continue
            d = df[term]
            idf = math.log(1.0 + (n_windows - d + 0.5) / (d + 0.5))
            denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * norm)
            total += idf * (tf * (BM25_K1 + 1.0)) / denom
        milli = int(round(total * 1000))
        if milli > 0:
            scored.append((milli, idx, start, end, ref_id))

    scored.sort(key=lambda s: (-s[0], -s[1], s[2]))
    spans = tuple(
        RecallSpan(ref_id=ref_id, start=start, end=end, score=milli)
        for milli, _idx, start, end, ref_id in scored[:limit]
    )
    return RecallRanking(spans=spans, scanned_bytes=scanned,
                         truncated=truncated)
