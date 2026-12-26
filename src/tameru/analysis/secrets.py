"""Canonical value-aware secret detection (C01b analysis kernel).

The one credential-detection primitive every protection path and every
downstream classifier shares: token shapes, key material headers, URI and
.env credentials, and keyword assignments whose VALUE is credential-shaped
(the anti-code lookaheads keep ``api_key=config.api_key`` and
``password: required`` out). Trust (C04) screens with it; evidence
classification (C07) consumes the same decision through the kernel edge so
a line can never be protected as a secret yet classified as fact — or
flagged as a credential the trust screen itself would pass.
"""
import bisect
import json
import re
import unicodedata
from dataclasses import dataclass, field

from .directives import (
    _SECRET_LITERALS as _SECRET_LITERALS,
    _SECRET_LITERALS_CASEFOLDED as _SECRET_LITERALS_CASEFOLDED,
    _env_is_sensitive as _env_is_sensitive,
    _env_match as _env_match,
)

# PEM/PGP armor is scanned by a small linear state machine, not a regex:
# the old bounded ``{0,200}`` body repeat and per-line caps could leave
# the END footer and tail of an oversized block outside the match, and
# the footerless path could swallow diagnostic lines that merely look
# like armor. ``_pem_block_spans`` walks BEGIN -> armor lines -> optional
# END footer in one pass; a proven block (footer present) redacts
# end-to-end at any size, while a footerless block keeps only the lines
# up to the LAST base64 payload line — trailing armor-shaped headers
# (``Version:``, ``Comment:``) after it are diagnostics, not key
# material, and stay outside the span. An armor metadata header never
# terminates the scan on length, an unrecognized line never ends it
# either, and only an END footer carrying the same armor label proves
# the block: the walk continues linearly until that footer, the next
# BEGIN, or end of input, so key material after stray lines still
# redacts while diagnostics after the last payload survive.
# Separators are real CRLF/LF or the literal ``\n`` / ``\r\n`` escapes
# found in JSON-encoded text.
_PEM_BEGIN_SRC = r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----"
_PEM_END_SRC = r"-----END ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----"
_PEM_SEP_SRC = r"\\r\\n|\\n|\r\n|\n"
_PEM_BEGIN_RE = re.compile(_PEM_BEGIN_SRC)
_PEM_END_RE = re.compile(_PEM_END_SRC)
_PEM_SEP_RE = re.compile(_PEM_SEP_SRC)
_PEM_HEAD_RE = re.compile(
    r"[ \t]*(?:Proc-Type|DEK-Info|Version|Comment|Charset|Hash"
    r"|MessageID):[^\r\n\\]*")
_PEM_PAYLOAD_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
_PEM_BEGIN_LITERAL = "-----BEGIN "


def _pem_line_kind(text: str, pos: int, label: str,
                   limit: int | None = None) -> tuple[str, int]:
    """Classify the armor line starting at ``pos`` (just past a
    separator); ``end`` is the offset of the next separator or
    end-of-text. ``end`` is returned only for an END footer whose armor
    label matches the block's ``label`` — a wrong-label footer is just
    another unrecognized line and never proves the block. ``limit``
    bounds the line: content at or past it (the containing JSON
    string's closing quote) behaves as end-of-text, so a payload line
    that runs into the quote still counts as payload."""
    bound = len(text) if limit is None else limit
    m = _PEM_END_RE.match(text, pos)
    if m is not None and m.group(1) == label:
        return "end", m.end()
    i = pos
    while i < bound and text[i] in " \t":
        i += 1
    if i < bound and text[i] != "-":
        j = i
        while j < bound and text[j] in _PEM_PAYLOAD_CHARS:
            j += 1
        if j > i:
            k = j
            while k < bound and text[k] in " \t":
                k += 1
            if k >= bound or _PEM_SEP_RE.match(text, k) is not None:
                return "payload", k
    m = _PEM_HEAD_RE.match(text, pos)
    if m is not None:
        k = m.end()
        if k >= bound or _PEM_SEP_RE.match(text, k) is not None:
            return "head", k
    if i >= bound or _PEM_SEP_RE.match(text, i) is not None:
        return "blank", i
    nxt = _PEM_SEP_RE.search(text, pos)
    return "other", nxt.start() if nxt is not None else len(text)


# Record boundaries for JSON-membership proofs and plaintext line ends:
# the engine's record iterator accepts CR, LF and CRLF framing, and a
# ``\\r\\n`` pair is one break, never two.
_RECORD_BREAK_RE = re.compile(r"\r\n|[\r\n]")

# Per-input memoization for the span scans: parsed-record string spans
# keyed by ``(start, end)``, and the record-break offsets that bound
# candidate records and plaintext lines.
_RecordSpansCache = dict[tuple[int, int],
                        tuple[list[int], list[int]] | None]


@dataclass
class _ScanCache:
    records: _RecordSpansCache = field(default_factory=dict)
    break_bounds: tuple[list[int], list[int]] | None = None


def _break_bounds(
        text: str, cache: _ScanCache) -> tuple[list[int], list[int]]:
    """``(starts, ends)`` offsets of every record break (CR, LF, CRLF),
    built once per input and shared by membership proofs and plaintext
    line ends so per-marker work stays a bisect."""
    bounds = cache.break_bounds
    if bounds is None:
        br = [(m.start(), m.end())
              for m in _RECORD_BREAK_RE.finditer(text)]
        bounds = ([b[0] for b in br], [b[1] for b in br])
        cache.break_bounds = bounds
    return bounds


def _unescaped_quote_positions(text: str) -> list[int]:
    """Offsets of every ``"`` not escaped by an odd backslash run —
    the string delimiters of JSON-encoded content."""
    out: list[int] = []
    backslashes = 0
    for i, ch in enumerate(text):
        if ch == "\\":
            backslashes += 1
        elif ch == '"':
            if backslashes % 2 == 0:
                out.append(i)
            backslashes = 0
        else:
            backslashes = 0
    return out


def _record_string_spans(
        text: str, start: int, end: int,
        cache: _RecordSpansCache) -> tuple[list[int], list[int]] | None:
    """``(opens, closes)`` absolute quote offsets of every JSON string
    inside ``text[start:end]`` — ``None`` when the segment is not JSON.

    Quote pairing is trusted only after ``json.loads`` accepts the
    segment: valid JSON strings never contain an unescaped quote, so
    consecutive unescaped quotes pair open/close. Malformed or plaintext
    input fails the parse and can never manufacture a containing
    string. A leading RFC 7464 record separator (``\\x1e``) is skipped
    for the parse; returned offsets stay absolute. Results are memoized
    per record span.
    """
    key = (start, end)
    if key in cache:
        return cache[key]
    s = start
    while s < end and text[s] == "\x1e":
        s += 1
    try:
        json.loads(text[s:end])
    except Exception:
        cache[key] = None
        return None
    qs = _unescaped_quote_positions(text[s:end])
    opens = [s + qs[i] for i in range(0, len(qs) - 1, 2)]
    closes = [s + qs[i + 1] for i in range(0, len(qs) - 1, 2)]
    cache[key] = (opens, closes)
    return opens, closes


def _json_string_close(text: str, pos: int,
                       cache: _ScanCache) -> int | None:
    """Offset of the closing quote of the JSON string containing ``pos``,
    or ``None`` when membership cannot be proven.

    The enclosing record is the physical line when it parses as a JSON
    document (NDJSON and log-line records), else the whole text
    (pretty-printed documents). Record framing follows the engine's
    record iterator: CR, LF and CRLF all bound a record, and a leading
    RFC 7464 record separator (``\\x1e``) is skipped for the parse while
    quote offsets stay absolute. Each candidate is validated by an
    actual ``json.loads`` plus quote pairing — delimiter position alone
    is not proof, and anything ambiguous is plain text. Break offsets,
    record spans and their pairings are memoized once per input, so
    repeated markers inside one string cost a bisect after the first
    lookup.
    """
    starts, ends = _break_bounds(text, cache)
    ni = bisect.bisect_left(starts, pos)
    le = starts[ni] if ni < len(starts) else len(text)
    pi = bisect.bisect_right(ends, pos) - 1
    ls = ends[pi] if pi >= 0 else 0
    for start, end in ((ls, le), (0, len(text))):
        if end <= start:
            continue
        spans = _record_string_spans(text, start, end, cache.records)
        if spans is None:
            continue
        opens, closes = spans
        i = bisect.bisect_right(opens, pos) - 1
        if i >= 0 and pos < closes[i]:
            return closes[i]
        return None
    return None


def _armor_region_bound(
        text: str, begin: re.Match[str],
        cache: _ScanCache) -> int:
    """Offset bounding one armor block's line walk.

    When the BEGIN marker provably sits inside a JSON string, the walk
    must not cross that string's closing quote — payload-looking words
    in later sibling fields are not this block's key material, and a
    span that crosses the quote would corrupt the record. Membership is
    proven by parsing the enclosing record, never by delimiter
    position; anything ambiguous scans to end of input as plain text.
    """
    close = _json_string_close(text, begin.start(), cache)
    return close if close is not None else len(text)


# A label that never matches an armor footer: classifying lines with it
# makes ``_pem_line_kind`` report every END footer as a plain ``other``
# line, which the index then re-tags as ``endcand`` carrying its real
# label for per-block matching.
_PEM_NEVER_LABEL = "\x00"


class _ArmorLineIndex:
    """Separator-delimited line index for ``_pem_block_spans``.

    The armor walk resolves each BEGIN marker by scanning forward, but
    scanning the suffix again per marker is quadratic on marker-dense
    input (repeated ``Comment:`` lines quoting an opening marker with no
    payload or footer). The index splits the text into physical lines
    once, classifies each with the same rules as ``_pem_line_kind``
    (bound = end of text; a JSON-string ``bound`` inside a line is
    re-classified on demand), and precomputes the jump targets the walk
    needs — next BEGIN boundary on an ``other``/footer line, next
    BEGIN-carrying metadata line, next state change, next matching END
    footer per label — so each block resolves in a few bisects instead
    of a suffix rescan.

    Line kinds are label-independent except END footers: a footer line
    is stored as ``endcand`` with its label, and only counts as ``end``
    for a block whose BEGIN carries the same label; for any other block
    it behaves exactly like an ``other`` line.
    """

    __slots__ = (
        "text", "starts", "cends", "kinds", "term_begin", "footers",
        "footer_ends", "last_payload", "payload_idxs", "other_idxs",
        "next_other_begin", "next_meta_begin", "comment_begins",
    )

    def __init__(self, text: str) -> None:
        self.text = text
        segs: list[tuple[int, int]] = []
        pos = 0
        for m in _PEM_SEP_RE.finditer(text):
            segs.append((pos, m.start()))
            pos = m.end()
        segs.append((pos, len(text)))
        n = len(segs)
        self.starts = [s for s, _ in segs]
        self.cends = [e for _, e in segs]
        kinds: list[str] = []
        term_begin = [False] * n
        footers: dict[str, list[int]] = {}
        footer_ends = [0] * n
        for i, (s, e) in enumerate(segs):
            kind, _ = _pem_line_kind(text, s, _PEM_NEVER_LABEL, len(text))
            if kind == "other":
                footer = _PEM_END_RE.match(text, s)
                if footer is not None:
                    kind = "endcand"
                    footer_ends[i] = footer.end()
                    footers.setdefault(footer.group(1), []).append(i)
            kinds.append(kind)
            if kind in ("head", "other", "endcand") and any(
                    _PEM_SEP_RE.match(text, m.end()) is not None
                    for m in _PEM_BEGIN_RE.finditer(text, s, e)):
                term_begin[i] = True
        self.kinds = kinds
        self.term_begin = term_begin
        self.footers = footers
        self.footer_ends = footer_ends
        # Prefix/suffix tables; index n is the "none" sentinel.
        last_payload = [-1] * (n + 1)
        last = -1
        for i in range(n):
            last_payload[i] = last
            if kinds[i] == "payload":
                last = i
        last_payload[n] = last
        self.last_payload = last_payload
        self.payload_idxs = [i for i, k in enumerate(kinds)
                             if k == "payload"]
        self.other_idxs = [i for i, k in enumerate(kinds)
                           if k in ("other", "endcand")]
        next_other_begin = [n] * (n + 1)
        next_meta_begin = [n] * (n + 1)
        for i in range(n - 1, -1, -1):
            kind = kinds[i]
            next_other_begin[i] = (
                i if term_begin[i] and kind in ("other", "endcand")
                else next_other_begin[i + 1])
            next_meta_begin[i] = (
                i if term_begin[i] and kind == "head"
                else next_meta_begin[i + 1])
        self.next_other_begin = next_other_begin
        self.next_meta_begin = next_meta_begin
        # BEGIN-marker offsets proven to be armor-metadata comment text
        # by ``_meta_quote_is_comment``; ``_pem_block_spans`` must not
        # reopen them as block candidates.
        self.comment_begins: set[int] = set()

    def _footer_ge(self, label: str, i: int) -> int:
        """First ``endcand`` line at or after ``i`` carrying ``label``."""
        idxs = self.footers.get(label)
        if not idxs:
            return len(self.starts)
        j = bisect.bisect_left(idxs, i)
        return idxs[j] if j < len(idxs) else len(self.starts)

    def _line_begin_matches(self, i: int) -> list[re.Match[str]]:
        """Separator-terminated BEGIN markers on line ``i`` — the
        markers a block split at this line could open."""
        return [m for m in _PEM_BEGIN_RE.finditer(
                self.text, self.starts[i], self.cends[i])
                if _PEM_SEP_RE.match(self.text, m.end()) is not None]

    def _meta_quote_is_comment(self, hb: int, label: str,
                               em: int, ev_end: int) -> bool:
        """True when the BEGIN quoted on metadata line ``hb`` is comment
        text rather than a new block: its armor label differs from the
        enclosing block's and the enclosing footer (``em``, already
        known to follow ``hb``) lands before any footer carrying the
        quoted label. Without that ordering the quote may open a real
        block, so the split stands; without an in-bound enclosing
        footer there is nothing to preserve."""
        if em >= ev_end:
            return False
        matches = self._line_begin_matches(hb)
        if not matches:
            return False
        qlabel = matches[0].group(1)
        if qlabel == label or em >= self._footer_ge(qlabel, hb):
            return False
        # Proven comment text: mask every same-label BEGIN marker on the
        # line so the outer scan cannot reopen it as a phantom block.
        # The marker text itself is still redacted by the PEM-header
        # secret pattern; different-label markers keep their own
        # footer-ordering proof.
        for m in matches:
            if m.group(1) == qlabel:
                self.comment_begins.add(m.start())
        return True

    def _first_ge(self, idxs: list[int], i: int, limit: int) -> int:
        """First index in ``idxs`` at or after ``i`` and before ``limit``."""
        j = bisect.bisect_left(idxs, i)
        if j < len(idxs) and idxs[j] < limit:
            return idxs[j]
        return limit

    def block_end(self, begin: re.Match[str], bound: int) -> int:
        """Offset where the block opened by ``begin`` ends: the matching
        END footer's end, the last payload line's end, or the BEGIN
        marker's own end when neither exists. ``bound`` is the containing
        JSON string's closing quote (or end of text); the line holding it
        is re-classified with the real bound since classification near
        the boundary differs from end-of-text."""
        text = self.text
        sep = _PEM_SEP_RE.match(text, begin.end())
        if sep is None:
            return begin.end()
        line_start = sep.end()
        if line_start >= bound:
            return begin.end()
        i0 = bisect.bisect_left(self.starts, line_start)
        bound_idx = bisect.bisect_left(self.starts, bound)
        straddle = -1
        if (bound < len(text) and bound_idx - 1 >= i0
                and self.cends[bound_idx - 1] >= bound):
            straddle = bound_idx - 1
        ev_end = straddle if straddle >= 0 else bound_idx
        label = begin.group(1)
        # A separator-terminated BEGIN inside armor metadata is header
        # text until the block has seen BOTH a payload line and a
        # non-armor line; only then is it a candidate boundary for a
        # separate block. ``gate_from`` is the first line index past
        # both first sightings, so metadata BEGINs before it are skipped
        # wholesale and every remaining candidate is a real stop — the
        # walk resolves in one step.
        gate_from = max(
            self._first_ge(self.payload_idxs, i0, ev_end),
            self._first_ge(self.other_idxs, i0, ev_end)) + 1
        if gate_from > len(self.starts):
            gate_from = len(self.starts)
        ob = self.next_other_begin[i0]
        hb = self.next_meta_begin[gate_from]
        em = self._footer_ge(label, i0)
        footer_end = None
        pay_limit = ev_end
        # Boundary events resolve in offset order. A metadata-quoted
        # BEGIN proven to be comment text is skipped like it never
        # existed: the walk keeps resolving the remaining BEGIN and
        # footer events before accepting the enclosing footer, so a
        # real second block between the quote and that footer still
        # splits the walk instead of being swallowed by it.
        while True:
            s = em if em < ob else ob
            if hb < s:
                s = hb
            if s >= ev_end:
                break
            if s == em:
                footer_end = self.footer_ends[s]
                break
            if s == hb and self._meta_quote_is_comment(
                    hb, label, em, ev_end):
                hb = self.next_meta_begin[hb + 1]
                continue
            pay_limit = s
            break
        last_payload = None
        if footer_end is None:
            lp = self.last_payload[pay_limit]
            if lp >= i0:
                last_payload = self.cends[lp]
            # The bound-straddling line is only reachable when the walk
            # ran out of events before it; an earlier stop ends the walk.
            if straddle >= 0 and pay_limit == ev_end:
                kind, end = _pem_line_kind(
                    text, self.starts[straddle], label, bound)
                if kind == "end":
                    footer_end = end
                elif kind == "payload":
                    last_payload = end
        if footer_end is not None:
            return footer_end
        if last_payload is not None:
            return last_payload
        return begin.end()


def _pem_block_spans(text: str) -> list[tuple[int, int]]:
    """``[start, end)`` spans of PEM/PGP private-key armor blocks.

    A block runs from ``-----BEGIN ... PRIVATE KEY-----``; the walk
    continues linearly until the END footer carrying the same armor
    label, the next BEGIN, the containing JSON string's closing quote,
    or end of input, tracking the last payload line. A matching footer
    proves the block and the span redacts through it; without one the
    span ends at the last payload line — payload after an unrecognized
    line still redacts, while diagnostics after the last payload
    survive. Line events come from a shared index, so the whole scan
    stays linear even on marker-dense input.
    """
    spans: list[tuple[int, int]] = []
    pos = 0
    if _PEM_BEGIN_LITERAL not in text:
        return spans
    has_quote = '"' in text
    cache = _ScanCache()
    index = _ArmorLineIndex(text)
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if begin is None:
            return spans
        if begin.start() in index.comment_begins:
            pos = begin.end()
            continue
        bound = len(text)
        if has_quote:
            bound = _armor_region_bound(text, begin, cache)
        end = index.block_end(begin, bound)
        spans.append((begin.start(), end))
        pos = end


# An overlong ``Cookie:``/``Set-Cookie:`` header is redacted by span, not
# by a regex alternative: only a Python-side check can prove whether the
# header sits inside a JSON string, which decides where the value ends.
# ``_cookie_block_spans`` measures the header body (everything after the
# colon, escapes included, up to the string's closing quote or end of
# line): inside a proven JSON string the span stops at that quote so
# sibling fields survive untouched; anywhere else the whole physical
# line collapses, so quote/comma/quote punctuation in plain text can
# never fake a record boundary and leave later cookie material visible.
_COOKIE_HEADER_RE = re.compile(r"(?i)\b(?:set-cookie|cookie)[ \t]*:")
_COOKIE_OVERLONG = 2048


def _cookie_block_spans(text: str) -> list[tuple[int, int]]:
    """``[start, end)`` spans of overlong cookie headers.

    Inside a proven JSON string the span ends at the string's closing
    quote (exclusive); the header value must itself reach the 2,048-char
    floor. Outside JSON — or when membership cannot be proven — the
    span runs to end of line and the whole header collapses.
    """
    spans: list[tuple[int, int]] = []
    has_quote = '"' in text
    cache = _ScanCache()
    covered = -1
    for m in _COOKIE_HEADER_RE.finditer(text):
        if m.start() < covered:
            continue
        body_start = m.end()
        close = (_json_string_close(text, m.start(), cache)
                 if has_quote else None)
        if close is not None:
            if close - body_start >= _COOKIE_OVERLONG:
                spans.append((m.start(), close))
                covered = close
            continue
        # Line ends come from the shared precomputed break index — a
        # per-header scan to the next break is still linear, but the
        # bisect keeps marker-dense input strictly sub-linear per hit.
        starts, _ends = _break_bounds(text, cache)
        bi = bisect.bisect_left(starts, body_start)
        eol = starts[bi] if bi < len(starts) else len(text)
        if eol - body_start >= _COOKIE_OVERLONG:
            spans.append((m.start(), eol))
            covered = eol
    return spans


# Detection parity anchor: the BEGIN header alone still trips the secret
# screen (and gets span-redacted by ``redact_secrets_in``); the armor
# body is handled by ``_pem_block_spans``, not by this pattern.
_PEM_HEADER = r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
_SECRETS_RE = re.compile(
    _PEM_HEADER
    + r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}"
    r"|\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|(?i:\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b"
    r"\s*[:=]\s*[\"'][^\"'\s]{16,}[\"'])"
    r"|\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"
    r"|\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"
    r"|(?i:\b(?:authorization\s*:\s*)?bearer\s+[A-Za-z0-9._~+/=-]{20,})"
    r"|(?i:\b(?:[A-Za-z0-9_]+_)?(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b"
    r"\s*[:=]\s*"
    # 1.4.1 red-team: an unquoted value that is code (a call, an index, a
    # ``${...}`` / ``<...>`` placeholder, an attribute chain, a snake_case
    # variable such as ``api_key=fallback_api_key,``) names no credential.
    # The exclusions are bounded, as in ``_SECRET_NOT_CODE``.
    r"(?![^\s\"']{0,256}[(\[{<$])(?!(?:[A-Za-z_]\w{0,63}\.){1,8}[A-Za-z_]\w{0,63}(?![^\s,)\]};]))"
    r"(?![a-z_](?=[a-z0-9_]{0,63}_)[a-z0-9_]{0,63}(?![^\s,)\]};]))"
    r"[^\s\"']{16,})"
    # 1.4.1 fix-all: the code exclusions above also let through unquoted
    # snake_case passphrases and dotted passwords. A whole-line ``.env`` /
    # shell assignment (``DB_PASSWORD=correct_horse_battery_staple``, no
    # spaces around ``=``) or a YAML ``key: value`` line still names one: the
    # value runs to the end of the line, past an optional ``#`` comment,
    # and does not end in ``,`` ``;`` ``)`` (a keyword argument on its own
    # line). YAML keeps the attribute-chain exclusion
    # (``api_key: pydantic.types.SecretStr`` is an annotation), and the key
    # may carry the decorations real YAML puts on it: ``- `` sequence
    # markers, quotes, whitespace before the colon.
    r"|(?im:^[ \t]*(?:export[ \t]+)?(?:[A-Za-z0-9_]+_)?"
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
    r"=(?![^\s\"']*[(\[{<$])[^\s\"']{15,}[^\s\"',;)](?:[ \t]+#.*)?[ \t]*\r?$)"
    r"|(?im:^[ \t]*(?:-[ \t]+)*(?:export[ \t]+)?[\"']?(?:[A-Za-z0-9_]+_)?"
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
    r"[\"']?[ \t]*:[ \t]+(?![^\s\"']*[(\[{<$])"
    r"(?!(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*(?:[ \t]+#.*)?[ \t]*$)"
    r"[^\s\"']{15,}[^\s\"',;)](?:[ \t]+#.*)?[ \t]*\r?$)"
)

_SECRET_KEYWORD = (
    r"(?:[A-Za-z0-9_]{1,64}[_-])?(?:password|passwd|secret|api[_-]?key|access[_-]?token"
    r"|auth[_-]?token|secret[_-]?(?:access[_-]?)?key|client[_-]?secret"
    r"|(?:session|refresh|bearer|id|security)[_-]?token|private[_-]?key|signing[_-]?key"
    r"|db[_-]?pass|mysql[_-]?pwd|pgpassword|rediscli[_-]?auth)"
)
_SECRET_NEW_KEYWORD = (
    r"(?:[A-Za-z0-9_]{1,64}[_-])?(?:secret[_-]?(?:access[_-]?)?key|client[_-]?secret"
    r"|(?:session|refresh|bearer|id|security)[_-]?token|private[_-]?key|signing[_-]?key"
    r"|db[_-]?pass|mysql[_-]?pwd|pgpassword|rediscli[_-]?auth)"
)

_SECRET_NOT_CODE = (
    r"(?![^\s\"']{0,256}[(\[{<$])(?!(?:[A-Za-z_]\w{0,63}\.){1,8}[A-Za-z_]\w{0,63}(?![^\s,)\]};]))"
    r"(?![a-z_](?=[a-z0-9_]{0,63}_)[a-z0-9_]{0,63}(?![^\s,)\]};]))"
)
_SECRETS_EXTRA_RE = re.compile(
    r"\bASIA[0-9A-Z]{16}\b"
    r"|\bya29\.[A-Za-z0-9_-]{20,}"
    r"|\b1//0[A-Za-z0-9_-]{40,}"
    r"|\bhf_[A-Za-z0-9]{30,}"
    r"|\bnpm_[A-Za-z0-9]{30,}"
    r"|\bpypi-AgE[A-Za-z0-9_-]{40,}"
    r"|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|\bglpat-[A-Za-z0-9_-]{20,}"
    r"|\bdckr_pat_[A-Za-z0-9_-]{20,}"
    r"|\bxapp-\d-[A-Z0-9]{6,}-\d{6,}-[A-Za-z0-9]{16,}"
    r"|hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"
    r"|discord(?:app)?\.com/api/webhooks/\d{6,}/[A-Za-z0-9_-]{20,}"
    r"|\b(?:sk|rk)_test_[A-Za-z0-9]{16,}"
    r"|\bwhsec_[A-Za-z0-9]{24,}"
    r"|\bdop_v1_[a-f0-9]{40,}"
    r"|\bshp(?:at|ca|pa|ss)_[a-f0-9]{32}"
    r"|\bsq0(?:atp|csp)-[A-Za-z0-9_-]{22,}"
    r"|\bSK[0-9a-f]{32}\b"
    r"|\bkey-[0-9a-f]{32}\b"
    r"|(?i:(?<![A-Za-z0-9])_auth_?token\s*=\s*[^\s\"']{12,})"
    r"|\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"
    r"|(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/]{30,}"
    r"|[?&]sig=[A-Za-z0-9%+/]{30,}"
    # scheme://[user]:password@host (the password holds no "/", "@" or space)
    r"|\b[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@]{0,64}:"
    r"(?![<${%*{]|(?i:pass(?:word|wd)?|secret|token|xxx+|changeme|example|user(?:name)?)@)"
    r"[^\s/@]{4,128}(?=@[A-Za-z0-9._\[-])"
    r"|(?i:\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/]{12,})"
    r"|\bsshpass\s+-p\s*(?:\\?[\"'])?[^\s\\\"']{6,}"
    r"|\bcurl\b[^\n]{0,200}?\s(?:-u|--user)[ =](?:\\?[\"'])?[^\s\\\"']{1,64}:(?:\\?[\"'])?[^\s\\\"']{6,}"
    # ``redis-cli -a <password>`` / ``redis-cli --pass <password>``: the same
    # shape as ``sshpass -p`` and just as common in a connection log. A host's
    # recovery store kept it in plaintext because the screen had no rule.
    r"|\bredis-cli\b[^\n]{0,200}?\s(?:-a|--pass)\s*(?!(?:\\?\"?\$)|(?:(?:\\?[\"'])?<(?i:password|pass|token|secret|redis[-_ ]password)>)|(?:(?:\\?[\"'])?%[A-Za-z_][A-Za-z0-9_]*%))(?:\\?[\"'])?[^\s\\\"']{6,}"
    # ``machine <host> login <user> password <secret>`` — the ``.netrc`` /
    # ``_netrc`` credential record. The password field runs to the end of the
    # line; a bare ``password`` word alone (a column header) still needs a
    # host/login pair to match.
    r"|(?m:^[ \t]*machine\s+\S{1,256}\s+login\s+\S{1,256}\s+password\s+\S{6,}[ \t]*\r?$)"
    # ``token: eyJ…`` in a kubeconfig — a JWT whose ``eyJ`` prefix is the only
    # literal. The base pattern's keyword list does not include the bare
    # ``token`` word, so an unquoted assignment of one was not screened.
    # ``\b`` before ``eyJ`` fails after a space+colon (``: `` ends a word),
    # so the JWT head is matched directly.
    r"|(?i:\b(?:token|id_token)\b[\"']?\s*[:=]\s*eyJ[A-Za-z0-9_-]{10,}"
    r"\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
    # quoted key or value: ``"SecretAccessKey": "..."``, ``api_key = '...'``
    r"|(?i:\b" + _SECRET_KEYWORD + r"[\"']?\s*[:=]\s*"
    r"(?:\"(?=[^\"\s]*\d)[^\"\s]{16,}\"|'(?=[^'\s]*\d)[^'\s]{16,}'))"
    # unquoted value of the keywords the original rule does not list
    r"|(?i:\b" + _SECRET_NEW_KEYWORD + r"[\"']?\s*[:=]\s*" + _SECRET_NOT_CODE
    + r"(?=[^\s\"']{0,256}\d)[^\s\"']{16,}(?<![,;)\]}])(?![^\s\"']))"
    # ``GITHUB_TOKEN=ghx...``: upper-case variable names are environment
    # variables, not code
    r"|\b(?:[A-Z][A-Z0-9_]{0,60}_)?(?:TOKEN|ACCESS_KEY)\s*[:=]\s*[\"']?" + _SECRET_NOT_CODE
    # The lookahead and the value are both bounded: an unbounded ``*\d``
    # lookahead rescans the remainder of a digit-free run from every keyword
    # hit, which is quadratic on crafted input such as ``TOKEN=`` repeated.
    + r"(?=[A-Za-z0-9_./+=-]{0,512}\d)[A-Za-z0-9_./+=-]{19,512}[A-Za-z0-9_/+=](?![^\s\"'])"
    # Short literal credentials with both digits and punctuation; code references stay excluded.
    r"|(?i:\b" + _SECRET_KEYWORD + r"[\"']?\s*[:=]\s*[\"']?" + _SECRET_NOT_CODE
    + r"(?=[^\s\"']{0,15}\d)(?=[^\s\"']{0,15}[!@#%&*+=?/~])"
    r"[A-Za-z0-9!@#%&*+=?/~._-]{4,15}(?=[\"'\s,;}\]]|$))"
    # A complete .pgpass record: host:port:database:user:password. Escaped colons are field data.
    r"|(?m:^[ \t]*(?:\\[^\r\n]|[^:\\\s#]){1,256}:(?:\*|[0-9]{1,5}):"
    r"(?:\\[^\r\n]|[^:\\\s]){1,256}:(?:\\[^\r\n]|[^:\\\s]){1,256}:"
    r"(?:\\[^\r\n]|[^:\\\r\n]){1,1024}\r?$)"
    # ``Cookie:`` / ``Set-Cookie:`` headers carrying a session-class credential.
    # An overlong header is redacted by ``_cookie_block_spans`` — a span
    # pass, not a regex alternative: only a Python-side check can prove
    # whether the header sits inside a JSON string, which decides where
    # the value ends. A lookahead cannot: quote/comma/quote punctuation
    # in plain text fakes a record boundary, and real siblings longer
    # than any fixed cap or carrying escapes would fail it. The bounded
    # greedy scan below reaches the LAST sensitive ``name=value`` in the
    # header so every credential cookie is inside the match; benign
    # cookies (``theme=dark``) never satisfy the name list or the
    # 16-char value floor.
    r"|(?i:\b(?:set-cookie|cookie)[ \t]*:[ \t]*[^\r\n]{0,2048}"
    r"\b(?:session|sessid|sessionid|session[_-]id|sid|token|auth|jwt|csrf"
    r"|connect\.sid|access[_-]?token|id[_-]?token|refresh[_-]?token)"
    r"[ \t]*=[ \t]*[^\s;,]{16,})"
)

# The one alternative that has no literal: a ``.pgpass`` record ``host:port:database:user:password`` at the start of
# line. A bare ":" used to stand for it, which every timestamp satisfies, so no log was ever ruled out. This hint is the
# record's first three fields and their colons (a superset of the full pattern): an ordinary log line has a space where
# the third field must end, so it does not match and the two long patterns are skipped.
_PGPASS_HINT_RE = re.compile(
    r"(?m:^[ \t]*(?:\\[^\r\n]|[^:\\\s#]){1,256}:(?:\*|[0-9]{1,5}):(?:\\[^\r\n]|[^:\\\s]){1,256}:)"
)
_SECRET_FOLDED_LITERALS = (
    "password", "passwd", "secret", "api_key", "api-key", "apikey", "access_token",
    "access-token", "accesstoken", "auth_token", "auth-token", "authtoken", "bearer",
    "token", "private", "signing", "basic",
    "dbpass", "db_pass", "db-pass", "mysqlpwd", "mysql_pwd", "mysql-pwd",
    "pgpassword", "rediscliauth", "rediscli_auth", "rediscli-auth",
    "redis-cli", "machine ", "login ", "cookie",
)


# Detection hint for the span-redacted overlong cookie: a physical line
# whose post-colon body reaches the floor. Deliberately a superset of
# ``_cookie_block_spans`` (a long JSON line can hold a short cookie
# value): the screen flags suspicious, the span pass decides precisely.
_COOKIE_OVERLONG_HINT_RE = re.compile(
    r"(?i)\b(?:set-cookie|cookie)[ \t]*:[^\r\n]{2048,}")


def _secret_scan(text: str) -> bool:
    if text.isascii() and not any(lit in text for lit in _SECRET_LITERALS):
        folded = text.lower()
        if not any(lit in folded for lit in _SECRET_FOLDED_LITERALS) and _PGPASS_HINT_RE.search(text) is None:
            return False
    return (_SECRETS_RE.search(text) is not None
            or _SECRETS_EXTRA_RE.search(text) is not None
            or _COOKIE_OVERLONG_HINT_RE.search(text) is not None)


def _secret_line_hit(text: str) -> bool:
    """The canonical credential decision for one raw line.

    The NFKC-normalised probe (the same bytes the trust screen judges), the
    value-aware ``_secret_scan``, then the env-assignment sensitivity test —
    the composition the engine's protection paths apply. A line is
    credential material exactly when the screen would treat it as such:
    keyword-shaped but valueless text (``private: false``, ``token: yes``)
    is NOT a hit, while bearer headers, provider live keys and real
    assignments are.
    """
    probe = text if text.isascii() else unicodedata.normalize("NFKC", text)
    if _secret_scan(probe):
        return True
    em = _env_match(probe)
    return em is not None and _env_is_sensitive(em.group(1), em.group(2))
