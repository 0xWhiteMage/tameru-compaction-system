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
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

if sys.version_info >= (3, 11):
    from re import _parser as _re_parser  # type: ignore[attr-defined]
else:
    import sre_parse as _re_parser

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

_ATOMIC_GROUP = getattr(_re_parser, "ATOMIC_GROUP", None)
_POSSESSIVE_REPEAT = getattr(_re_parser, "POSSESSIVE_REPEAT", None)
_REPEAT_OPS = frozenset(
    op for op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT, _POSSESSIVE_REPEAT)
    if op is not None
)
_FORBIDDEN_OPS = frozenset((
    _re_parser.GROUPREF,
    _re_parser.GROUPREF_EXISTS,
    _re_parser.ASSERT,
    _re_parser.ASSERT_NOT,
))
_DIGIT_CATS = frozenset((_re_parser.CATEGORY_DIGIT, _re_parser.CATEGORY_UNI_DIGIT))
_WORD_CATS = frozenset((
    _re_parser.CATEGORY_WORD,
    _re_parser.CATEGORY_UNI_WORD,
    _re_parser.CATEGORY_LOC_WORD,
))
_SPACE_CATS = frozenset((_re_parser.CATEGORY_SPACE, _re_parser.CATEGORY_UNI_SPACE))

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


@dataclass(frozen=True)
class _FirstSet:
    """Conservative over-approximation of characters that can start a match."""

    wildcard: bool = False
    categories: frozenset[str] = frozenset()
    ranges: tuple[tuple[int, int], ...] = ()


_WILDCARD = _FirstSet(wildcard=True)
_EMPTY_FIRST = _FirstSet()


def _merge_ranges(ranges: Sequence[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    if not ranges:
        return ()
    ordered = sorted(ranges)
    merged: list[tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi + 1:
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))
    return tuple(merged)


def _union_first(a: _FirstSet, b: _FirstSet) -> _FirstSet:
    if a.wildcard or b.wildcard:
        return _WILDCARD
    if not a.categories and not a.ranges:
        return b
    if not b.categories and not b.ranges:
        return a
    return _FirstSet(
        wildcard=False,
        categories=a.categories | b.categories,
        ranges=_merge_ranges(a.ranges + b.ranges),
    )


def _first_from_literal(cp: int, ignorecase: bool) -> _FirstSet:
    if not ignorecase:
        return _FirstSet(ranges=((cp, cp),))
    ch = chr(cp)
    cps = {cp}
    for variant in (ch.lower(), ch.upper(), ch.casefold()):
        if len(variant) == 1:
            cps.add(ord(variant))
    return _FirstSet(ranges=_merge_ranges([(c, c) for c in cps]))


def _first_from_range(lo: int, hi: int, ignorecase: bool) -> _FirstSet:
    if not ignorecase:
        return _FirstSet(ranges=((lo, hi),))
    parts: list[tuple[int, int]] = [(lo, hi)]
    if lo <= 90 and hi >= 65:
        parts.append((max(lo, 65) + 32, min(hi, 90) + 32))
    if lo <= 122 and hi >= 97:
        parts.append((max(lo, 97) - 32, min(hi, 122) - 32))
    if hi > 127:
        start = max(lo, 128)
        if hi - start > 64:
            return _WILDCARD
        for cp in range(start, hi + 1):
            ch = chr(cp)
            for variant in (ch.lower(), ch.upper(), ch.casefold()):
                if len(variant) == 1:
                    vc = ord(variant)
                    parts.append((vc, vc))
    return _FirstSet(ranges=_merge_ranges(parts))


def _first_from_in(items: Sequence[tuple[Any, Any]], ignorecase: bool) -> _FirstSet:
    if items and items[0][0] == _re_parser.NEGATE:
        return _WILDCARD
    acc = _EMPTY_FIRST
    for op, av in items:
        if op == _re_parser.LITERAL:
            acc = _union_first(acc, _first_from_literal(int(av), ignorecase))
        elif op == _re_parser.RANGE:
            lo, hi = av
            acc = _union_first(acc, _first_from_range(int(lo), int(hi), ignorecase))
        elif op == _re_parser.CATEGORY:
            if av in _DIGIT_CATS:
                acc = _union_first(acc, _FirstSet(categories=frozenset(("digit",))))
            elif av in _WORD_CATS:
                acc = _union_first(acc, _FirstSet(categories=frozenset(("word",))))
            elif av in _SPACE_CATS:
                acc = _union_first(acc, _FirstSet(categories=frozenset(("space",))))
            else:
                return _WILDCARD
        else:
            return _WILDCARD
    return acc


def _ranges_overlap(
    a: tuple[tuple[int, int], ...],
    b: tuple[tuple[int, int], ...],
) -> bool:
    i = 0
    j = 0
    while i < len(a) and j < len(b):
        if a[i][1] < b[j][0]:
            i += 1
        elif b[j][1] < a[i][0]:
            j += 1
        else:
            return True
    return False


def _range_hits_category(lo: int, hi: int, cat: str) -> bool:
    if cat == "digit":
        if lo <= 57 and hi >= 48:
            return True
    elif cat == "word":
        if (
            (lo <= 57 and hi >= 48)
            or (lo <= 90 and hi >= 65)
            or (lo <= 122 and hi >= 97)
            or (lo <= 95 <= hi)
        ):
            return True
    elif cat == "space":
        if (lo <= 13 and hi >= 9) or (lo <= 32 <= hi):
            return True
    if hi > 127:
        start = max(lo, 128)
        if hi - start > 256:
            return True
        for cp in range(start, hi + 1):
            ch = chr(cp)
            if cat == "digit" and ch.isdigit():
                return True
            if cat == "word" and (ch == "_" or ch.isalnum()):
                return True
            if cat == "space" and ch.isspace():
                return True
    return False


def _first_sets_overlap(a: _FirstSet, b: _FirstSet) -> bool:
    if a.wildcard or b.wildcard:
        return True
    if a.categories & b.categories:
        return True
    if (
        ("digit" in a.categories and "word" in b.categories)
        or ("word" in a.categories and "digit" in b.categories)
    ):
        return True
    if _ranges_overlap(a.ranges, b.ranges):
        return True
    for cat in b.categories:
        if any(_range_hits_category(lo, hi, cat) for lo, hi in a.ranges):
            return True
    for cat in a.categories:
        if any(_range_hits_category(lo, hi, cat) for lo, hi in b.ranges):
            return True
    return False


def _first_set(sub: Any, flags: int) -> tuple[bool, _FirstSet]:
    """Return ``(nullable, first_set)`` for a parsed regex subpattern."""
    ignorecase = bool(flags & re.IGNORECASE)
    acc = _EMPTY_FIRST
    for op, av in sub:
        if op == _re_parser.AT:
            continue
        if op == _re_parser.LITERAL:
            return False, _union_first(acc, _first_from_literal(int(av), ignorecase))
        if op in (_re_parser.NOT_LITERAL, _re_parser.ANY):
            return False, _WILDCARD
        if op == _re_parser.IN:
            return False, _union_first(acc, _first_from_in(av, ignorecase))
        if op == _re_parser.SUBPATTERN:
            _gid, add_flags, del_flags, inner = av
            inner_flags = (flags | add_flags) & ~del_flags
            sub_null, sub_first = _first_set(inner, inner_flags)
            acc = _union_first(acc, sub_first)
            if not sub_null:
                return False, acc
        elif _ATOMIC_GROUP is not None and op == _ATOMIC_GROUP:
            sub_null, sub_first = _first_set(av, flags)
            acc = _union_first(acc, sub_first)
            if not sub_null:
                return False, acc
        elif op == _re_parser.BRANCH:
            _none, branches = av
            any_null = False
            for branch in branches:
                b_null, b_first = _first_set(branch, flags)
                acc = _union_first(acc, b_first)
                if b_null:
                    any_null = True
            if not any_null:
                return False, acc
        elif op in _REPEAT_OPS:
            min_rep, max_rep, inner = av
            if max_rep == 0:
                continue
            sub_null, sub_first = _first_set(inner, flags)
            acc = _union_first(acc, sub_first)
            if min_rep > 0 and not sub_null:
                return False, acc
        else:
            return True, _WILDCARD
    return True, acc


def _validate_subpattern(
    sub: Any,
    flags: int,
    in_repeat: bool,
) -> tuple[bool, list[_FirstSet], list[_FirstSet]]:
    """Validate one parsed regex subpattern against ReDoS constructs.

    Returns ``(nullable, leading_var_repeats, trailing_var_repeats)`` so
    adjacent overlapping variable repeats across group/branch boundaries
    are rejected alongside nested quantifiers, empty/overlapping repeated
    alternations, backreferences and lookarounds.
    """
    nullable_so_far = True
    leading_var: list[_FirstSet] = []
    active_var: list[_FirstSet] = []

    for op, av in sub:
        if op in _FORBIDDEN_OPS:
            raise ValueError("unsafe regex pattern")
        if op == _re_parser.AT:
            continue
        if op == _re_parser.SUBPATTERN:
            _gid, add_flags, del_flags, inner = av
            inner_flags = (flags | add_flags) & ~del_flags
            c_null, c_lead, c_trail = _validate_subpattern(inner, inner_flags, in_repeat)
        elif _ATOMIC_GROUP is not None and op == _ATOMIC_GROUP:
            c_null, c_lead, c_trail = _validate_subpattern(av, flags, in_repeat)
        elif op == _re_parser.BRANCH:
            _none, branches = av
            c_null = False
            c_lead = []
            c_trail = []
            seen_firsts: list[_FirstSet] = []
            for branch in branches:
                b_null, b_lead, b_trail = _validate_subpattern(branch, flags, in_repeat)
                if b_null:
                    c_null = True
                c_lead.extend(b_lead)
                c_trail.extend(b_trail)
                if in_repeat:
                    f_null, b_first = _first_set(branch, flags)
                    if f_null:
                        raise ValueError("unsafe regex pattern")
                    if any(_first_sets_overlap(prev, b_first) for prev in seen_firsts):
                        raise ValueError("unsafe regex pattern")
                    seen_firsts.append(b_first)
        elif op in _REPEAT_OPS:
            min_rep, max_rep, inner = av
            is_trivial = min_rep == 1 and max_rep == 1
            if in_repeat and not is_trivial:
                raise ValueError("unsafe regex pattern")
            repeats_multiple = max_rep == _re_parser.MAXREPEAT or max_rep > 1
            if repeats_multiple:
                inner_null, inner_first = _first_set(inner, flags)
                if inner_null:
                    raise ValueError("unsafe regex pattern")
                _validate_subpattern(inner, flags, True)
                is_variable = max_rep == _re_parser.MAXREPEAT or max_rep > min_rep
                c_null = min_rep == 0
                c_lead = [inner_first] if is_variable else []
                c_trail = [inner_first] if is_variable else []
            else:
                i_null, i_lead, i_trail = _validate_subpattern(inner, flags, in_repeat)
                c_null = min_rep == 0 or i_null
                if max_rep == 0:
                    c_lead = []
                    c_trail = []
                elif min_rep == 0:
                    _, inner_first = _first_set(inner, flags)
                    c_lead = [*i_lead, inner_first]
                    c_trail = [*i_trail, inner_first]
                else:
                    c_lead = i_lead
                    c_trail = i_trail
        else:
            c_null = False
            c_lead = []
            c_trail = []

        for prev in active_var:
            if any(_first_sets_overlap(prev, nxt) for nxt in c_lead):
                raise ValueError("unsafe regex pattern")
        if nullable_so_far:
            leading_var.extend(c_lead)
        if not c_null:
            nullable_so_far = False
            active_var = list(c_trail)
        else:
            active_var.extend(c_trail)

    return nullable_so_far, leading_var, active_var


def _compile_search_regex(pattern: str, case_sensitive: bool) -> re.Pattern[str]:
    if len(pattern) > MAX_REGEX_CHARS:
        raise ValueError(f"regex pattern exceeds {MAX_REGEX_CHARS} characters")
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        parsed = _re_parser.parse(pattern, flags)
    except re.error as exc:
        raise ValueError(f"invalid regex pattern: {exc}") from exc
    _validate_subpattern(parsed, parsed.state.flags, False)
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
    ``case_sensitive=False``; regex search validates the parsed regex AST to
    refuse backreferences, lookarounds, nested quantifiers, overlapping or
    empty repeated alternations, adjacent overlapping variable quantifiers and
    patterns over 256 characters, skips lines longer than ``SEARCH_LINE_CAP``
    (marking ``truncated=True`` instead of matching against a synthetic
    cutoff), and is intended for trusted host callers — the model-facing
    ``context.search`` tool accepts literal patterns only.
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
