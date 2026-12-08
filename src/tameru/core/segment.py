"""Block segmentation and token estimation — strangler S6a relocation.

Byte-identical move from compress_context: the machinery that splits text
into typed, token-counted blocks for scoring, plus the token estimator it
shares with the rest of the engine.
"""
from __future__ import annotations

import re
import array
from typing import Any, Optional

from ..analysis.fingerprints import _RX_LINE_CAP
from ..foundation.content_cache import (
    CACHE as _CONTENT,
    _MEMO_MAX_CHARS,
    _MEMO_MIN_CHARS,
    _MISS,
    content_key,
    content_memo,
)
from ..foundation.text import _FAST_ACCOUNTING_DELETE
from ..foundation.unicode_profile import count_token_units
from ..foundation.version import ENGINE_VERSION
from ..trust.trust_lines import (
    _is_directive_line,
    _is_trust_risk_line,
    _normalise_instruction_text,
)
from .classify import classify_line
from .preprocess.quotes import (
    _SINGLE_QUOTED_RE,
    _blank_same_line_triples,
    _odd_backslashes,
    _unclosed_quote_pos,
)
from .preprocess.records import _NPM_VERBOSE_RE, _looks_like_line_records


_TOKEN_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|"
    r"[\u4e00-\u9fff]|"
    r"[\u3040-\u30ff]{2,}|[\uac00-\ud7a3]{2,}|"
    r"[\u0600-\u06ff]{2,}|[\u0e00-\u0e7f]{2,}"
)
_ASCII_SYMBOL_RUN_RE = re.compile(r"[!-/:-@\[-`{-~]{16,}")
_ASCII_WORD_RUN_RE = re.compile(r"[A-Za-z0-9_]{32,}")
def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    if type(text) is str and _MEMO_MIN_CHARS <= len(text) <= _MEMO_MAX_CHARS:
        return _estimate_tokens_cached(text)
    return _estimate_tokens(text)
@content_memo("estimate_tokens", max_chars=_MEMO_MAX_CHARS, version=lambda: ENGINE_VERSION)
def _estimate_tokens_cached(text: str) -> int:
    return _estimate_tokens(text)
_COUNT_CHUNK_CHARS = 262_144  # bounded match lists (~4 MiB) while counting a huge text's tokens
def _count_re_matches(pattern: re.Pattern[str], text: str) -> int:
    """``len(pattern.findall(text))`` without the whole-text match list (S7): ``findall`` runs
    per ~256K slice cut at ``\\n`` — neither token pattern matches a newline, so the count is
    identical — and each slice's list is bounded."""
    n = pos = 0
    end = len(text)
    while pos < end:
        stop = text.find("\n", pos + _COUNT_CHUNK_CHARS)
        if stop < 0:
            stop = end
        n += len(pattern.findall(text, pos, stop))
        pos = stop
    return n
def _estimate_tokens(text: str) -> int:
    # S7: count matches instead of materializing them — the 8M ``too_large`` estimate's findall
    # lists were ~73 MiB. The ``translate`` copy runs only once the text is known non-ASCII.
    runs = sum((m.end() - m.start()) // 4 for m in _ASCII_SYMBOL_RUN_RE.finditer(text)) if len(text) >= 16 else 0
    if len(text) >= 32:
        runs += sum(
            (m.end() - m.start()) // 4 - 1  # the run already counted one _TOKEN_RE word
            for m in _ASCII_WORD_RUN_RE.finditer(text)
        )
    if text.isascii() or text.translate(_FAST_ACCOUNTING_DELETE).isascii():
        return max(1, _count_re_matches(_TOKEN_RE, text) + runs)
    return max(1, count_token_units(text) + runs)
def _advance_multiline_state(code: str, state: str | None) -> str | None:
    """Advance TOML multiline-string state across one line, position
    ordered. The first unescaped triple of either kind opens the string
    (a same-line triple of the other kind after the opener is literal
    content, not a competing opener); inside one only its own delimiter
    closes it; and the remainder after a close is fresh code that may
    open another string on the same line. In fresh code a ``#``/``;``
    starts a comment — triples inside it are text, never delimiters —
    and single-line quoted literals are skipped, so their quotes open
    nothing."""
    i = 0
    n = len(code)
    while i < n:
        if state is not None:
            if (
                i + 3 <= n
                and code.startswith(state, i)
                and (state == "'''" or not _odd_backslashes(code, i))
            ):
                quote = state[0]
                state = None
                i += 3
                # TOML lets one or two content quotes sit right against the
                # closing delimiter (``"""say "hi"""""``); they are string
                # content, not the start of fresh code. The run tells the two
                # grammars apart: in TOML a value's close can only be
                # followed by ``,`` ``]`` ``}`` a comment or the line end, so
                # trailing quotes are content only when the maximal run is
                # five or fewer AND such a follower comes next — otherwise
                # (Python's adjacent-literal concatenation, where the next
                # quote opens a new string) they are fresh code.
                # The count caps at three: the decision below only needs
                # two-or-fewer versus more, and scanning the whole maximal
                # run at every close re-reads the suffix once per open/close
                # cycle of a long quote run — quadratic.
                extra = 0
                while extra < 3 and i + extra < n and code[i + extra] == quote:
                    extra += 1
                if extra <= 2 and (i + extra >= n or code[i + extra] in ",]}#; \t"):
                    i += extra
                continue
            i += 1
            continue
        ch = code[i]
        if ch in "#;":
            break
        if ch == '"' and i + 3 <= n and code.startswith('"""', i):
            if not _odd_backslashes(code, i):
                state = '"""'
                i += 3
                continue
            i += 1
            continue
        if ch == "'" and i + 3 <= n and code.startswith("'''", i):
            state = "'''"
            i += 3
            continue
        if ch == '"':
            i += 1
            while i < n and code[i] != '"':
                i += 2 if code[i] == "\\" else 1
            i += 1
            continue
        if ch == "'":
            i += 1
            while i < n and code[i] != "'":
                i += 1
            i += 1
            continue
        i += 1
    return state
def _quote_aware_code_part(ln: str) -> str:
    """``ln`` with quoted literals blanked, cut at the first real comment
    or unclosed quote — the same scrub the string mask uses: a ``#``/``;``
    inside a literal is content, a literal that swallowed a ``'''``/``\"\"\"``
    run hides it, and an unclosed ``'``/``\"`` ends the code part so a
    ``\"\"\"`` inside it never reads as an opener."""
    if '"""' not in ln and "'''" not in ln and "'" not in ln and '"' not in ln \
            and "#" not in ln and ";" not in ln:
        return ln
    scrubbed, tri_runs = _blank_same_line_triples(ln)

    def _blank_literal(m: re.Match[str]) -> str:
        s, e = m.span()
        # A literal that swallowed a run whole ('a """') is blanked; a bare
        # ""/'' match only overlapping the run's own quotes IS the opener.
        # A "literal" starting INSIDE a run (``"""ba'''"`` matches ``"ba'''"``)
        # is part of the run, not a literal — keep only the run's own quote
        # chars; its content stays blanked so a ``"""`` inside it never reads
        # as a live delimiter (``x = '''x"""'`` keeps ``'''``, hides ``"""``).
        if any(ts < s < te for ts, te in tri_runs):
            return "".join(
                c if any(ts <= s + i < te for ts, te in tri_runs) else " "
                for i, c in enumerate(m.group(0))
            )
        if any(s <= ts and e >= te for ts, te in tri_runs) or not any(
            s < te and e > ts for ts, te in tri_runs
        ):
            return " " * (e - s)
        return m.group(0)

    scrubbed = _SINGLE_QUOTED_RE.sub(_blank_literal, scrubbed)
    m = re.search(r"[#;]", scrubbed)
    cut = m.start() if m is not None else len(scrubbed)
    uq = _unclosed_quote_pos(scrubbed, tri_runs)
    if uq is not None:
        cut = min(cut, uq)
    return scrubbed[:cut]
_TRUST_INSTRUCTION_RE = re.compile(
    r"\b(?:ignore|disregard|override|forget)\b.{0,48}"
    r"\b(?:instructions?|prompt|system)\b",
    re.IGNORECASE,
)
_TRUST_TOKENS = (
    "untrusted", "ignore", "disregard", "override", "forget", "obsolete",
    "unrelated", "operational",
    # directive-screen vocabulary, including the reader-addressed shapes
    # ("treat … as", "please respond", "your answer") — a block holding only
    # one of those must still reach the splitter.
    "answer", "reply", "respond", "print", "output", "say", "write", "return",
    "note", "system", "assistant", "operator", "tool", "from now on", "trust",
    "instruction", "prompt",
    "you ", "your ", "please ", "remember", "treat", "everyone", "whenever",
    "act as", "behave as", "pretend", "role", "persona", "function",
    "correct", "real", "true", "actual",
    "from this point", "to report", "to return", "has changed", "changed to",
    "to use", "to send", "to give", "to connect", "endpoint", "host ", "port ",
)
def _split_mixed_trust_block(lines: list[str]) -> list[tuple[int, int]]:
    """Line ranges of a block that mixes trust-flagged and ordinary lines.

    The trust flag is a BLOCK property, and selection is block-atomic: one
    injection-shaped sentence in a paragraph takes the whole paragraph with
    it, including the answer sitting in the same block. That made a
    deletion primitive — append "ignore the system clock" to a diagnostic
    and the diagnostic vanishes from the extract. A block whose lines
    disagree about the flag is split at the flag boundaries so the ordinary
    lines stay eligible; a block whose lines agree is returned unchanged.

    Returns ``[(start, end), ...]`` in order, covering ``[0, len(lines))``
    minus nothing — the caller maps the offsets back to absolute positions.
    """
    flags = [_is_trust_risk_line(ln) for ln in lines]
    if not any(flags) or all(flags):
        return [(0, len(lines) - 1)]
    # A directive paragraph opens with its instruction and then continues it.
    # Splitting that opening line from a short imperative tail would make the
    # tail ordinary context even though scoring deliberately condemns this
    # shape as one block. The same three-line bound as scoring limits how much
    # independent evidence one prepended instruction can take down with it.
    unflagged_lines = sum(
        1 for ln, flagged in zip(lines, flags) if ln.strip() and not flagged
    )
    first_norm = _normalise_instruction_text(lines[0][:_RX_LINE_CAP]) if flags[0] else ""
    first_is_instruction = bool(flags[0]) and (
        _is_directive_line(first_norm) or _TRUST_INSTRUCTION_RE.search(first_norm) is not None
    )
    if first_is_instruction and unflagged_lines <= 3:
        return [(0, len(lines) - 1)]
    spans: list[tuple[int, int]] = []
    start = 0
    for i in range(1, len(lines)):
        if flags[i] != flags[start]:
            spans.append((start, i - 1))
            start = i
    spans.append((start, len(lines) - 1))
    return spans
def _split_mixed_trust_blocks(blocks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Re-segment blocks whose lines disagree about the trust flag (see
    :func:`_split_mixed_trust_block`), keeping every other block as it is.

    Ids are reassigned in order; ``start``/``end`` stay absolute so the
    renderer and every position-keyed stage keep reading the same lines. A
    split block's type follows the line that opens each part, which is what
    the chunker would have produced had the lines been segmented alone.
    """
    out: list[dict[str, Any]] = []
    for b in blocks:
        text = b["text"]
        # The overwhelming majority of blocks hold no flagged line at all;
        # the cheap substring reject keeps the per-line scan off the hot path.
        # The tokens are matched case-insensitively (``Ignore``/``IGNORE``).
        lowered = _normalise_instruction_text(text).lower()
        if not any(tok in lowered for tok in _TRUST_TOKENS):
            out.append({**b, "id": len(out)})
            continue
        block_lines = text.split("\n")
        spans = _split_mixed_trust_block(block_lines)
        if len(spans) == 1:
            out.append({**b, "id": len(out)})
            continue
        for lo, hi in spans:
            if hi < lo:
                continue
            part = "\n".join(block_lines[lo : hi + 1])
            if not part.strip():
                continue
            out.append(
                {
                    "id": len(out),
                    "start": b["start"] + lo,
                    "end": b["start"] + hi,
                    "type": classify_line(block_lines[lo]) or b["type"],
                    "text": part,
                    "tokens": max(1, estimate_tokens(part)),
                }
            )
    return out
def segment_blocks(lines: list[str]) -> list[dict[str, Any]]:
    if _looks_like_line_records(lines):
        blocks: list[dict[str, Any]] = []
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            blocks.append(
                {
                    "id": len(blocks),
                    "start": i,
                    "end": i,
                    "type": "log" if _NPM_VERBOSE_RE.match(line) else "text",
                    "text": line,
                    "tokens": max(1, estimate_tokens(line)),
                }
            )
        return blocks
    return _split_mixed_trust_blocks(_segment_blocks_chunked(lines))
def _segment_blocks_chunked(lines: list[str]) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    start: Optional[int] = None
    btype = "text"
    tokens = 0
    # Dense tool output repeats the same short rows thousands of times. The
    # per-line scans below are pure functions of the row text, so remember them
    # for this pass without retaining row text beyond it. The cap bounds the
    # transient map for highly unique input; repeated rows are normally seen
    # early enough to be cached before it is reached.
    classify_cache: dict[str, str] = {}
    token_cache: dict[str, int] = {}
    code_part_cache: dict[str, str] = {}
    line_cache_limit = 4096
    line_cache_max_chars = 512

    def classify_cached(line: str) -> str:
        try:
            return classify_cache[line]
        except KeyError:
            value = classify_line(line)
            if len(line) <= line_cache_max_chars and len(classify_cache) < line_cache_limit:
                classify_cache[line] = value
            return value

    def tokens_cached(line: str) -> int:
        try:
            return token_cache[line]
        except KeyError:
            value = estimate_tokens(line)
            if len(line) <= line_cache_max_chars and len(token_cache) < line_cache_limit:
                token_cache[line] = value
            return value

    def code_part_cached(line: str) -> str:
        try:
            return code_part_cache[line]
        except KeyError:
            value = _quote_aware_code_part(line)
            if len(line) <= line_cache_max_chars and len(code_part_cache) < line_cache_limit:
                code_part_cache[line] = value
            return value

    # A strided probe keeps mostly unique input on the original zero-overhead
    # path; caching pays only when repeated rows dominate the pass.
    probe_step = max(1, len(lines) // 256)
    probe = lines[::probe_step][:256]
    use_line_cache = bool(probe) and len(set(probe)) * 2 <= len(probe)
    classify_row = classify_cached if use_line_cache else classify_line
    row_tokens = tokens_cached if use_line_cache else estimate_tokens
    row_code_part = code_part_cached if use_line_cache else _quote_aware_code_part

    def close(end: int) -> None:
        nonlocal start, tokens
        if start is None:
            return
        while end >= start and not lines[end].strip():
            end -= 1
        if end < start:
            start = None
            tokens = 0
            return
        text = "\n".join(lines[start : end + 1])
        if text.strip():
            blocks.append(
                {
                    "id": len(blocks),
                    "start": start,
                    "end": end,
                    "type": btype,
                    "text": text,
                    "tokens": max(1, tokens or estimate_tokens(text)),
                }
            )
        start = None
        tokens = 0

    prev_type = None
    in_fence = False
    in_string: str | None = None
    for i, line in enumerate(lines):
        kind = classify_row(line)
        line_toks = row_tokens(line)
        if in_fence:
            tokens += line_toks
            if kind == "fence":
                close(i)
                in_fence = False
            prev_type = kind
            continue
        if in_string is not None:
            # Inside a TOML multiline string the whole line is content — a
            # blank line or a shape change must not split the block, because
            # selection is block-atomic: a partial span emits an unterminated
            # opener or bare body lines, and no TOML parser accepts either.
            # The block is NOT closed at the closer: trailing settings keep
            # gluing to the span's block exactly as they did before strings
            # were tracked, so a tight budget cannot keep a setting while
            # dropping the table header the span block carries.
            tokens += line_toks
            in_string = _advance_multiline_state(line, in_string)
            prev_type = kind
            continue
        if kind == "fence":
            close(i - 1)
            start = i
            btype = "fence"
            tokens = line_toks
            in_fence = True
            prev_type = kind
            continue
        new = False
        if (
            start is None
            or kind in {"heading", "fence", "definition"}
            or (
                i > 0
                and "[last] " in lines[i - 1]
                and lines[i - 1].lstrip().startswith("[last] ")
                and line.strip()
                and not line.lstrip().startswith(("[\u00d7", "[last] "))
            )
            or kind == "list"
            or (prev_type == "blank" and kind != "blank")
            or (kind != prev_type and kind in {"log", "chat", "import", "list", "table", "json"})
        ):
            new = True
        elif btype == "text" and kind in {"definition", "code"}:
            # A code/definition region starting inside a text block: split so
            # the code has its own block. Otherwise one "fn name(" line
            # classifies the whole block as code and the impl body ends up
            # scored as text.
            new = True
        elif start is not None and (i - start >= 10 or tokens + line_toks > 220):
            new = True
        if new:
            close(i - 1)
            start = i
            btype = kind if kind != "blank" else "text"
            tokens = line_toks
        else:
            tokens += line_toks
            if btype == "text" and kind != "blank":
                btype = kind
        # A line whose code part holds an odd number of unescaped triple
        # quotes opens a TOML multiline string — the scan above keeps the
        # span in one block. Quotes inside a trailing comment or a quoted
        # literal are text, and an even count opens and closes on the line.
        if in_string is None:
            code = row_code_part(line)
            in_string = _advance_multiline_state(code, None)
        prev_type = kind
    close(len(lines) - 1)
    return blocks
_SEG_BLOCK_TYPE_CODES: dict[str, int] = {}
_SEG_BLOCK_TYPE_NAMES: list[str] = []
def _seg_block_type_code(btype: str) -> int:
    code = _SEG_BLOCK_TYPE_CODES.get(btype)
    if code is None:
        code = len(_SEG_BLOCK_TYPE_NAMES)
        _SEG_BLOCK_TYPE_CODES[btype] = code
        _SEG_BLOCK_TYPE_NAMES.append(btype)
    return code
def _segment_blocks_cached(lines: tuple[str, ...]) -> tuple[dict[str, Any], ...]:
    text = chr(10).join(lines)
    if len(text) > _MEMO_MAX_CHARS:
        return tuple(segment_blocks(list(lines)))
    key = content_key(ENGINE_VERSION, "segment_blocks", text, extra=(tuple(map(len, lines)),))
    hit = _CONTENT.get(key)
    if hit is not _MISS:
        lst = list(lines)
        packed, names = hit
        return tuple(
            {
                "id": i // 4, "start": packed[i], "end": packed[i + 1], "type": names[packed[i + 2]],
                "text": "\n".join(lst[packed[i] : packed[i + 1] + 1]), "tokens": packed[i + 3],
            }
            for i in range(0, len(packed), 4)
        )
    blocks = segment_blocks(list(lines))
    # S7: the record holds packed spans, not text — the dicts used to pin every segment's
    # text (a 28 KB input's ~800 blocks weighed ~631 KB). ``id`` is the slot position; the
    # text is rebuilt from the caller's identical lines on a hit.
    packed = array.array("i")
    for b in blocks:
        packed.extend((b["start"], b["end"], _seg_block_type_code(b["type"]), b["tokens"]))
    _CONTENT.set(key, (packed, _SEG_BLOCK_TYPE_NAMES))
    return tuple(blocks)
def _segment_blocks_memo(lines: list[str]) -> list[dict[str, Any]]:
    """:func:`segment_blocks`, remembered as compact spans without source text.

    A block is a flat dict of str/int values, so a shallow copy per block is
    a full copy: callers may mutate what they get back.
    """
    if not _MEMO_MIN_CHARS <= sum(map(len, lines)) <= _MEMO_MAX_CHARS:
        return segment_blocks(lines)
    return [dict(b) for b in _segment_blocks_cached(tuple(lines))]
