"""Triple-quote, TOML string/section state tracking — strangler S4 relocation.

Byte-identical move from compress_context: the state machinery that tracks
multi-line string/comment regions so the pipeline never cuts inside them.
"""
from __future__ import annotations

import re
from typing import Sequence

from ...foundation.text import GUTTER_RE as _AGENT_GUTTER_RE

_DEFAULT_ELISION_LINE = re.compile(r'^[ \t]*\[…(?: [0-9]{1,12} [^\]\r\n]{1,120} omitted …)?\][ \t]*\r?$', re.MULTILINE)

_SECTION_KEY_SEG = r"(?:[A-Za-z0-9_-]+(?: +[A-Za-z0-9_-]+)*|\"[^\"]*\"|'[^']*')"

_SECTION_LIKE_RE = re.compile(
    rf"^\s*\[+\s*{_SECTION_KEY_SEG}"
    rf"(?:\s*\.\s*{_SECTION_KEY_SEG})*\s*\]+\s*([#;].*)?$"
)

def _triple_close_positions(line: str, delim: str) -> list[int]:
    """Positions of ``delim`` occurrences that close a TOML multiline string.

    A basic string's quotes are escaped only by an ODD run of preceding
    backslashes — an even run is escaped backslashes (literal content), so a
    bare ``(?<!\\\\)`` lookbehind misses every closer after an escaped
    backslash pair. A literal string has no escapes at all: every occurrence
    closes.
    """
    out = []
    i = line.find(delim)
    while i >= 0:
        if delim == "'''" or not _odd_backslashes(line, i):
            out.append(i)
            i = line.find(delim, i + 3)
        else:
            # Escaped: step one quote so an adjacent real closer — the
            # ``\\"`` of ``\\"`` immediately followed by the closing run —
            # is not skipped over.
            i = line.find(delim, i + 1)
    return out

def _unescaped_triple_count(line: str, delim: str) -> int:
    return len(_triple_close_positions(line, delim))

def _has_unescaped_triple(line: str, delim: str) -> bool:
    return bool(_triple_close_positions(line, delim))

def _first_close_pos(line: str, delim: str) -> int | None:
    ps = _triple_close_positions(line, delim)
    return ps[0] if ps else None

_TRIPLE_RUN_RE = re.compile(r'"""|\'\'\'')

def _odd_backslashes(ln: str, pos: int) -> bool:
    """``True`` when an odd run of ``\\`` precedes ``pos`` — the delimiter
    at ``pos`` is escaped (a backslash-quoted triple opens nothing)."""
    i = pos - 1
    while i >= 0 and ln[i] == "\\":
        i -= 1
    return (pos - i) % 2 == 0

def _blank_same_line_triples(ln: str) -> tuple[str, list[tuple[int, int]]]:
    """``ln`` with closed same-line ``'''``/``\"\"\"`` runs blanked, plus the
    (start, end) of each UNPAIRED delimiter left standing — the run's real
    openers. Single pass, no regex backtracking: a delimiter escaped by an
    odd ``\\`` run is content; otherwise consecutive same-kind delimiters
    pair off as closed runs and the leftover is the opener.

    A ``'''`` run reads TWO ways: Python treats ``\\'''`` as escaped so the
    run stays open; a TOML literal string never escapes so it closes. The
    literal read wins here — ``'''abc\\'''`` blanks like ``'C:\\path\\'``
    does in ``_toml_code_part`` — because a missed same-line literal feeds
    live-looking ``k = v`` lines to the veto where a false opener only
    masks content."""
    runs = [
        (m.start(), m.group(0))
        for m in _TRIPLE_RUN_RE.finditer(ln)
        # Basic strings escape (\\""" is content, never a delimiter); TOML
        # literal strings never do — a \''' still closes the run.
        if m.group(0) == "'''" or not _odd_backslashes(ln, m.start())
    ]
    spans: list[tuple[int, int]] = []
    waiting: dict[str, list[int]] = {}
    for s, q in runs:
        if waiting.get(q):
            s0 = waiting[q].pop()
            if not waiting[q]:
                del waiting[q]
            spans.append((s0, s + 3))
            # An opposite-kind run inside the closed span is string
            # content — ``'''a"""'''`` holds no real ``"""`` opener.
            other = "'''" if q == '"""' else '"""'
            if other in waiting:
                waiting[other] = [p for p in waiting[other] if not s0 <= p <= s]
                if not waiting[other]:
                    del waiting[other]
        else:
            waiting.setdefault(q, []).append(s)
    unpaired = [(s, s + 3) for qs in waiting.values() for s in qs]
    if not spans:
        return ln, unpaired
    # An opposite-kind pair inside an open string nests INSIDE its span —
    # walking raw spans rewinds past the outer end and re-emits the tail,
    # exposing the real closer. Merge overlapping spans first.
    merged: list[list[int]] = []
    for s, e in sorted(spans):
        if merged and s < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    parts: list[str] = []
    pos = 0
    for s, e in merged:
        parts.append(ln[pos:s])
        parts.append(" " * (e - s))
        pos = e
    parts.append(ln[pos:])
    return "".join(parts), unpaired

_SINGLE_QUOTED_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\'[^\']*\''
)

_QUOTE_OPENERS = " \t=:[,{(\"'"

def _quote_opens(line: str, i: int) -> bool:
    """True when a ``'``/``"`` at ``i`` can start a quoted value — a lone
    quote mid-word (``ba'a``, ``it's``) is prose, not an unclosed literal.
    A Python-style prefix (``r".."``, ``rb'..'``) counts when the letter
    itself sits at a value position."""
    if i == 0:
        return True
    p = line[i - 1]
    if p in _QUOTE_OPENERS:
        return True
    if p in "rbufRBUF":
        j = i - 2
        if j < 0:
            return True
        return (line[j] in _QUOTE_OPENERS
                or (line[j] in "rbufRBUF"
                    and (j - 1 < 0 or line[j - 1] in _QUOTE_OPENERS)))
    return False

def _unclosed_quote_pos(
    scrubbed: str, tri_runs: Sequence[tuple[int, int]] = ()
) -> int | None:
    """Offset of a lone ``'``/``"`` that opens a literal and never closes,
    or ``None`` — a lone quote only swallows the line where it can start a
    value, quotes a matched literal covers (``'t'`` in ``'t''''``) are
    paired, not unclosed, and a quote inside a ``\'\'\'``/``\"\"\"`` run
    belongs to the run, never to a literal."""
    covered: list[tuple[int, int]] = [
        m.span() for m in _SINGLE_QUOTED_RE.finditer(scrubbed)
    ]
    for m2 in re.finditer(r"(?<!')'(?!')|(?<!\")\"(?!\")", scrubbed):
        s = m2.start()
        if any(a <= s < b for a, b in covered):
            continue
        if any(a <= s < b for a, b in tri_runs):
            continue
        if _quote_opens(scrubbed, s):
            return s
    return None

_TRIPLE_RUN_DQ = re.compile(r'(?<![\\"])"{3,5}(?!")')

_TRIPLE_RUN_SQ = re.compile(r"(?<![\\'])'{3,5}(?!')")

_TRIPLE_QUOTED_SAME_LINE_RE = re.compile(
    r'"""(?:[^"]|"(?!""))*"""|\'\'\'(?:[^\']|\'(?!\'\'))*\'\'\'')

_SINGLE_QUOTED_STRICT_RE = re.compile(
    r'(?<!")"(?!"")(?:\\.|[^"\\])*"(?!")'
    r"|(?<!')'(?!'')[^']*'(?!')"
)

def _toml_code_part(line: str) -> str:
    """The line before any ``#`` comment, for TOML structure scanning.

    A ``#`` inside a single-line string is content, so closed quoted spans
    are blanked before looking for the comment — triple-quoted first, so a
    same-line triple-quoted value holding ``#`` does not split into
    single-quoted pairs and hide the closing delimiter from the mask in
    ``_restored_block``. An unclosed triple quote is never blanked: it
    legitimately opens a multiline string. Not a full TOML lex, just
    enough to keep comment quotes from desyncing."""
    scrubbed, _ = _blank_same_line_triples(line)
    scrubbed = _SINGLE_QUOTED_RE.sub(
        lambda m: " " * len(m.group(0)), scrubbed
    )
    cut = scrubbed.find("#")
    return line if cut < 0 else line[:cut]

def _norm_header(s: str) -> str:
    """Section text minus insignificant whitespace. Whitespace between
    tokens is free in TOML headers (``[a . b]`` == ``[a.b]``) but inside a
    quoted key it is significant — ``[[\"a b\"]]`` is not ``[[\"ab\"]]`` and
    must not normalize to it."""
    out: list[str] = []
    q = ""
    esc = False
    for ch in s:
        if q:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\" and q == '"':
                esc = True
            elif ch == q:
                q = ""
        elif ch in "\"'":
            q = ch
            out.append(ch)
        elif not ch.isspace():
            out.append(ch)
    return "".join(out)

def _delim_view(line: str, inside: bool) -> str:
    """The part of a line where a ``'''``/``\"\"\"`` can act as a
    delimiter. Inside a multiline string the raw line is right — a
    closer inside a quoted-looking span still closes. Outside one,
    same-line quoted spans are blanked first so a ``\"\"\"`` sitting
    inside a single-line literal (``x = 'has \"\"\" triple'``) is
    content, not an opener."""
    if inside:
        return line

    def blank(m: re.Match[str]) -> str:
        return " " * len(m.group(0))

    s = _toml_code_part(line)
    s = _TRIPLE_QUOTED_SAME_LINE_RE.sub(blank, s)
    return _SINGLE_QUOTED_STRICT_RE.sub(blank, s)

def _arr_view(code: str, inside_basic: bool, inside_literal: bool) -> str:
    """The part of one line that lives outside multiline strings — where
    ``[``/``]`` count toward array-literal depth. ``code`` is the
    ``_delim_view`` output: raw while inside a string, already blanked
    outside one. Inside a string everything up to the closer is content;
    the remainder is ordinary code (a closer can sit mid-line, e.g.
    ``s = \"\"\"x\"\"\" + [1]``). Outside one, everything from the first
    unescaped triple quote is string content — brackets in an opener's
    tail (``x = \"\"\"[a``) are content, not array syntax."""
    if inside_basic:
        # The closer is the LAST three quotes of a 3-5 run — the first quotes
        # are content. A 6+ run is close+open: cut at the first triple so the
        # rest reads as the opener it is.
        m = _TRIPLE_RUN_DQ.search(code)
        if m:
            code = _delim_view(code[m.end():], False)
        else:
            p = _first_close_pos(code, '"""')
            code = _delim_view(code[p + 3:], False) if p is not None else ""
    elif inside_literal:
        m = _TRIPLE_RUN_SQ.search(code)
        if m:
            code = _delim_view(code[m.end():], False)
        else:
            p = _first_close_pos(code, "'''")
            code = _delim_view(code[p + 3:], False) if p is not None else ""
    cuts = [
        p
        for p in (_first_close_pos(code, '"""'), _first_close_pos(code, "'''"))
        if p is not None
    ]
    return code[: min(cuts)] if cuts else code

def _toml_section_scope(lines: list[str]) -> tuple[dict[int, str], dict[int, int], dict[int, list[int]], set[int]]:
    """TOML section structure of ``lines``.

    Returns ``(head_text, enclosing_idx, ancestors, in_string)``:
    ``head_text[j]`` is the text of a real section header at line ``j``;
    ``enclosing_idx[i]`` is the index of the nearest preceding real
    header (a line's TOML scope); ``ancestors[j]`` is the ordered list of
    ancestor header indices a header at ``j`` needs minted if they did
    not survive — derived from its own dotted path, in the document's own
    form (``[[x]]`` when the doc used an array, ``[x]`` otherwise);
    ``in_string`` holds the indices that are multiline-string content.
    Positions, not texts: two ``[[x]]`` entries share one text but are
    distinct entries that must each mint."""
    head_text: dict[int, str] = {}
    enclosing_idx: dict[int, int] = {}
    ancestors: dict[int, list[int]] = {}
    in_string: set[int] = set()
    inside_basic = inside_literal = False
    arr_depth = 0
    cur_idx: int | None = None
    last_pos: dict[str, int] = {}
    last_pos_norm: dict[str, int] = {}
    for i, ln in enumerate(lines):
        in_s = inside_basic or inside_literal
        if in_s:
            in_string.add(i)
        else:
            sv = _GUTTER_RE.sub("", ln, count=1).strip()
            if cur_idx is not None:
                enclosing_idx[i] = cur_idx
            # ``arr_depth`` keeps a row like ``[1]`` inside a multiline
            # array literal from reading as a header — while a real
            # numeric table ``[123]`` (depth 0) still counts.
            if arr_depth == 0 and _SECTION_LIKE_RE.match(sv):
                head_text[i] = sv
                if cur_idx is not None:
                    enclosing_idx[i] = cur_idx
                anc: list[int] = []
                if "." in sv:
                    inner = [
                        seg.strip()
                        for seg in sv.lstrip("[").rstrip("]").split(".")
                    ]
                    for k in range(len(inner) - 1, 0, -1):
                        prefix = ".".join(inner[:k])
                        pos = last_pos.get(
                            "[[" + prefix + "]]", last_pos.get("[" + prefix + "]")
                        )
                        if pos is None:
                            # The header may carry insignificant whitespace
                            # (``[a . b]``) while the doc spells it canonically.
                            pos = last_pos_norm.get(
                                "[[" + prefix + "]]",
                                last_pos_norm.get("[" + prefix + "]"),
                            )
                        if pos is not None:
                            anc.append(pos)
                    anc.reverse()
                ancestors[i] = anc
                last_pos[sv] = i
                last_pos_norm[_norm_header(sv)] = i
                cur_idx = i
        code = _delim_view(ln, in_s)
        view = _arr_view(code, inside_basic, inside_literal)
        arr_depth = max(0, arr_depth + view.count("[") - view.count("]"))
        if not inside_literal and _unescaped_triple_count(code, '"""') % 2:
            inside_basic = not inside_basic
        if not inside_basic and _unescaped_triple_count(code, "'''") % 2:
            inside_literal = not inside_literal
    return head_text, enclosing_idx, ancestors, in_string

def _triple_positions_from(line: str, delim: str, pos: int) -> list[int]:
    return [p for p in _triple_close_positions(line, delim) if p >= pos]

def _advance_triple_state(ln: str, inside_basic: bool, inside_literal: bool) -> tuple[bool, bool]:
    """Triple-quote state after one line, scanned in position order.

    Once a string closes mid-line the rest is code again — delimiter-looking
    runs in its comment tail are text, because the outside view blanks them.
    Per-kind independent parity would count them as openers. Returns
    ``(inside_basic, inside_literal)``.
    """
    ln, _ = _blank_same_line_triples(ln)
    pos = 0
    view_out = _delim_view(ln, False)
    n = len(ln)
    while pos < n:
        if inside_basic:
            ps = _triple_positions_from(ln, '"""', pos)
            if not ps:
                break
            inside_basic = False
            pos = ps[0] + 3
        elif inside_literal:
            ps = _triple_positions_from(ln, "'''", pos)
            if not ps:
                break
            inside_literal = False
            pos = ps[0] + 3
        else:
            dq = _triple_positions_from(view_out, '"""', pos)
            sq = _triple_positions_from(view_out, "'''", pos)
            first_dq = dq[0] if dq else n + 1
            first_sq = sq[0] if sq else n + 1
            if first_dq == n + 1 and first_sq == n + 1:
                break
            if first_sq < first_dq:
                inside_literal = True
                pos = first_sq + 3
            else:
                inside_basic = True
                pos = first_dq + 3
    return inside_basic, inside_literal

_CITATION_SHAPE_RE = re.compile(r"\[§[0-9a-f]{0,16}\]\s")

def _toml_string_repair(
    parts: list[str],
    header_texts: set[str],
    source_positions: list[int | None] | None = None,
) -> list[str]:
    """Close a multiline TOML string whose closer was dropped with the
    lines around it. Emitted while still inside one, a section header or
    gap marker would be swallowed as string content — so the closer goes
    out first. A string still open at the end is closed there."""
    out: list[str] = []
    out_positions: list[int | None] = []

    def append_part(line: str, index: int | None = None) -> None:
        out.append(line)
        out_positions.append(source_positions[index] if source_positions is not None and index is not None else None)

    inside_basic = inside_literal = False
    in_fence = False
    in_s_fence = False
    # later_fence[i]: another ``` line follows line i. A ``` inside a TOML
    # string opens content fence only while it still closes ahead — with its
    # own closer dropped the "fence" is just dropped lines, and a real header
    # after it must still force the string's closer out.
    later_fence = [False] * len(parts)
    for i in range(len(parts) - 2, -1, -1):
        later_fence[i] = later_fence[i + 1] or parts[i + 1].strip().startswith("```")
    # closes_later: parity of the remaining delimiter quotes. An ODD count
    # means a quote cannot pair off — our string's own closer survives, so
    # header-shaped lines are content and must not force an early close.
    # An EVEN count means every later quote pairs up (a different string's
    # opener and closer) — ours was dropped and the early close is needed.
    # The toggles come from the same forward lexing the emit pass uses —
    # quote runs inside string content or a trailing comment never count.
    dq_t = [False] * len(parts)
    sq_t = [False] * len(parts)
    sim_basic = sim_literal = False
    sim_fence = False
    for i, ln in enumerate(parts):
        if not (sim_basic or sim_literal) and ln.strip().startswith("```"):
            sim_fence = not sim_fence
            continue
        if sim_fence:
            continue
        pb, pl = sim_basic, sim_literal
        sim_basic, sim_literal = _advance_triple_state(ln, sim_basic, sim_literal)
        dq_t[i] = pb != sim_basic
        sq_t[i] = pl != sim_literal
    dq_par = [False] * len(parts)
    sq_par = [False] * len(parts)
    for i in range(len(parts) - 2, -1, -1):
        dq_par[i] = dq_par[i + 1] ^ dq_t[i + 1]
        sq_par[i] = sq_par[i + 1] ^ sq_t[i + 1]
    # A plain header text is unique in valid TOML, so when the SAME text
    # appears more than once in the extract every occurrence but one is
    # string content. The early close is suppressed at all but the LAST
    # occurrence — the content copies keep scanning as string body, and
    # the close still fires at the last one, which is the real header
    # whenever it survives. Array-of-tables headers repeat legitimately
    # and are exempt.
    stripped_last: dict[str, int] = {}
    for _i, _ln in enumerate(parts):
        stripped_last[_ln.strip()] = _i
    out_pos: dict[int, int] = {}
    str_start = -1
    for i, ln in enumerate(parts):
        out_pos[i] = len(out)
        in_s = inside_basic or inside_literal
        if not in_s:
            in_s_fence = False
        sv = ln.strip()
        if not in_s and sv.startswith("```"):
            in_fence = not in_fence
            append_part(ln, i)
            continue
        scan_suppressed = False
        if sv.startswith("[§"):
            if not in_s:
                # Citation annotations embed quoted content verbatim —
                # their quote runs are not TOML delimiters, so the line is
                # emitted untouched and never scanned.
                append_part(ln, i)
                continue
            # Inside a multiline string the shape means something else
            # entirely: a source content line may genuinely start with
            # "[§" (and carry the string's real closer), while an emitted
            # citation landing mid-string marks the exact point a drop
            # happened — the trigger below must see it, but its quoted
            # fragments ("{head}"…"{tail}") are text, not delimiters.
            # The digest-shaped annotation form is never scanned; any
            # other "[§" line is content and scans normally.
            scan_suppressed = bool(_CITATION_SHAPE_RE.match(sv))
        if in_fence:
            # Fenced code is kept verbatim — a """/''' or a header-shaped
            # line inside it is code content, never TOML syntax.
            append_part(ln, i)
            continue
        if in_s and sv.startswith("```"):
            # A Markdown fence *inside* a TOML string is content too:
            # header-shaped lines in it stay string content and must not
            # force the closer out early.
            in_s_fence = not in_s_fence
        unclosed_s_fence = in_s_fence and not later_fence[i]
        closes_later = (inside_basic and dq_par[i]) or (
            inside_literal and sq_par[i]
        )
        header_trigger = sv in header_texts and not (
            sv.startswith("[")
            and not sv.startswith("[[")
            and stripped_last.get(sv, -1) != i
        )
        trigger_shape = in_s and (not in_s_fence or unclosed_s_fence) and (
            _DEFAULT_ELISION_LINE.match(sv)
            or scan_suppressed
            or header_trigger
        )
        delim = '"""' if inside_basic else "'''"
        hazard_at = -1
        if trigger_shape:
            for j in range(str_start + 1, i):
                if _triple_close_positions(parts[j], delim):
                    hazard_at = j
                    break
        self_closes = (
            trigger_shape
            and sv.startswith("[§")
            and not scan_suppressed
            and bool(_triple_close_positions(ln, delim))
        )
        if trigger_shape and not self_closes and (not closes_later or hazard_at >= 0):
            # A same-kind delimiter run between the opener and here closes
            # the string early in real TOML — the parity "closer" behind
            # it can never be reached, so it cannot be ours. Mint the close
            # before the first such run so the extract still parses.
            at = out_pos[hazard_at] if hazard_at >= 0 else len(out)
            out.insert(at, delim)
            out_positions.insert(at, None)
            # Re-sync the scan with the mutated reality: the minted closer
            # ends the string before the hazard line, so everything from
            # there on is fresh code — re-scan it or later delimiters of
            # the intervening string would toggle phantom episodes.
            inside_basic = inside_literal = False
            str_start = -1
            rescan_from = hazard_at if hazard_at >= 0 else i
            for k in range(rescan_from, i):
                if parts[k].strip().startswith("[§"):
                    continue
                hb = inside_basic or inside_literal
                inside_basic, inside_literal = _advance_triple_state(
                    parts[k], inside_basic, inside_literal
                )
                if hb and not (inside_basic or inside_literal):
                    if not re.match(r"\s*[A-Za-z0-9_.\-]+\s*=", parts[k]):
                        str_start = -1
                if not hb and (inside_basic or inside_literal) and str_start < 0:
                    str_start = k
            in_s = False
        append_part(ln, i)
        if scan_suppressed:
            # The annotation's quoted fragments are text — advancing the
            # delimiter scan over them would toggle phantom string state.
            continue
        was_in = in_s
        inside_basic, inside_literal = _advance_triple_state(ln, inside_basic, inside_literal)
        if was_in and not (inside_basic or inside_literal):
            # The scan says the string closed here — but on an assignment-
            # shaped line (``x = \"\"\"``) that delimiter is far more
            # likely the opener of a LATER string whose own closer survives:
            # the close is ambiguous, so the unclosed chain continues and
            # the line stays a premature-close hazard for the repair.
            if not re.match(r"\s*[A-Za-z0-9_.\-]+\s*=", ln):
                str_start = -1
        if not was_in and (inside_basic or inside_literal):
            if str_start < 0:
                str_start = i
    if inside_basic:
        append_part('"""')
    elif inside_literal:
        append_part("'''")
    if source_positions is not None:
        source_positions[:] = out_positions
    return out

def _triple_quoted_lines(text: str) -> set[str]:
    """Lines that open, close or sit inside a ``\"\"\"``/``'''`` run — TOML
    multiline strings, Python docstrings and the like. A ``k = v`` inside
    one is example text, never a live setting, so it can neither be vetoed
    as stale nor veto a real assignment."""
    masked: set[str] = set()
    inside: str | None = None
    for ln in (text or "").split("\n"):
        if inside is not None:
            masked.add(ln)
            # A ``"""`` basic-string run closes on a delimiter an odd
            # backslash run does not escape; TOML literal strings never
            # escape — any ``'''`` ends the run.
            if inside == "'''":
                if inside in ln:
                    inside = None
            elif _has_unescaped_triple(ln, '"""'):
                inside = None
            continue
        if '"""' not in ln and "'''" not in ln:
            continue
        # A ``"""`` inside a comment (``# use """ for multiline``) is prose,
        # not a delimiter — count quotes only in the code part of the line.
        # And a ``#``/``;`` inside a quoted literal is content, not a comment
        # start: a naive ``re.split`` at either char would cut before a real
        # ``"""`` that follows it in the value (``x = 'has # a """'``) and
        # leave the string opener uncounted.
        scrubbed, _ = _blank_same_line_triples(ln)
        tri_runs = [
            (m3.start(), m3.end()) for m3 in re.finditer(r'"""|\'\'\'', scrubbed)
        ]

        lit_spans: list[tuple[int, int]] = []

        def _blank_literal(m: re.Match[str]) -> str:
            s, e = m.span()
            # A literal that swallowed a ``'''``/``"""`` run whole (e.g.
            # ``'a """'``) is blanked; a bare ``""``/``''`` match that only
            # overlaps the run's own quotes (``x = 'a' """``) is the opener
            # and must survive. A "literal" starting INSIDE a run (its first
            # quote is the run's last) is part of the run — keep only the
            # run's own quote chars; blanking the rest hides stray
            # delimiters its content may hold (``x = '''x"""'``).
            if any(ts < s < te for ts, te in tri_runs):
                return "".join(
                    c if any(ts <= s + i < te for ts, te in tri_runs) else " "
                    for i, c in enumerate(m.group(0))
                )
            if any(s <= ts and e >= te for ts, te in tri_runs) or not any(
                s < te and e > ts for ts, te in tri_runs
            ):
                return " " * (e - s)
            # A bare ``""``/``''`` whose chars are all run chars is a
            # pseudo-literal — it overlaps a real ``'''``/``"""`` match, not
            # a literal — so it is not a literal span for the cuts below.
            if not all(
                any(ts <= s + i < te for ts, te in tri_runs)
                for i in range(e - s)
            ):
                lit_spans.append((s, e))
            return m.group(0)

        scrubbed = _SINGLE_QUOTED_RE.sub(_blank_literal, scrubbed)
        m = next(
            (
                mm
                for mm in re.finditer(r"[#;]", scrubbed)
                if not any(a <= mm.start() < b for a, b in lit_spans)
            ),
            None,
        )
        cut = m.start() if m is not None else len(scrubbed)
        # A ``'``/``"`` left unblanked never closed: a ``"""`` after it is
        # inside that literal, not an opener (``x = 'a # b """`` unclosed), so cut
        # there too — but only where the quote can start a value (``x = ba'a"""``
        # is a lone apostrophe, not an unclosed literal — its ``"""`` opens).
        uq = _unclosed_quote_pos(scrubbed, tri_runs)
        if uq is not None:
            cut = min(cut, uq)
        code = scrubbed[:cut]
        # Delimiters toggle in position order: ``x = ''' """`` opens a
        # LITERAL string (the ``"""`` is its content) — checking ``"""``
        # first would mis-track the open kind and mask past the real
        # closer. A ``\'\'\'`` run always toggles (TOML literals do not
        # escape); a ``\"\"\"`` run toggles only when unescaped.
        pos = 0
        while (m := re.search(r'"""|\'\'\'', code[pos:])) is not None:
            m_start = pos + m.start()
            kind = m.group(0)
            if inside is None and (
                any(a <= m_start < b for a, b in lit_spans)
                or (kind == '"""' and _odd_backslashes(code, m_start))
            ):
                # The match's first quote is a kept literal's char or an
                # escaped quote — ``'a b'''`` is ``'a b'`` then ``''`` and
                # ``x = "a\"""""`` is ``"a\""`` then ``"""`` — so the real
                # run can start one or two chars later. Check the raw line:
                # the run's chars may sit in a blanked pseudo-literal or
                # past the unclosed-quote cut. Inside an open string a
                # match is only a closer or content — this literal
                # bookkeeping does not apply.
                for p in (m_start + 1, m_start + 2):
                    if (
                        ln[p : p + 3] == kind
                        and not any(a <= p < b for a, b in lit_spans)
                        and not (kind == '"""' and _odd_backslashes(code, p))
                    ):
                        inside = kind
                        pos = p + 3
                        break
                else:
                    pos = m_start + 1
                continue
            if inside is not None and kind == '"""' and _odd_backslashes(code, m_start):
                # an escaped quote may be followed by the real closer — retry
                # one char in, so ``\""""`` still closes.
                pos = m_start + 1
                continue
            if inside is None:
                inside = kind
            elif kind == inside:
                inside = None
            pos = pos + m.end()
        if inside is not None and uq is not None and uq < (m.start() if m else len(scrubbed)):
            # A lone quote that can open a value cut the code part — but a
            # string that opened BEFORE it holds it as content, and the
            # region the cut hid may carry the real closer
            # (``x = "a\"""""x 'y"""`` closes). Rescan the tail for it; a
            # lone ``'``/``"`` can never straddle the boundary, so starting
            # past ``uq`` cannot split a delimiter.
            pos = uq + 1
            tail = scrubbed[: m.start() if m else len(scrubbed)]
            while (m2 := re.search(r'"""|\'\'\'', tail[pos:])) is not None:
                m_start = pos + m2.start()
                kind = m2.group(0)
                if kind == '"""' and _odd_backslashes(tail, m_start):
                    pos = m_start + 1
                    continue
                if inside is None:
                    if any(a <= m_start < b for a, b in lit_spans):
                        # a ``"""``/``'''`` a kept literal covers is content,
                        # not an opener — same guard as the main scan
                        pos = m_start + 1
                        continue
                    inside = kind
                elif kind == inside:
                    inside = None
                pos = pos + m2.end()
        if inside is not None:
            masked.add(ln)
    return masked

_GUTTER_RE = _AGENT_GUTTER_RE  # `N\t` (cat -n), `N|` (Hermes read_file), `N: `
