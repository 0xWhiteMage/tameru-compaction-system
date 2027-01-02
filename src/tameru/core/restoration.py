"""Restoration and fact-floor — strangler S9a relocation.

Byte-identical move from compress_context: block restoration against the
original text, fact-floor enforcement, supersession-aware fact re-insertion
and the protected-line/pinned-line constants the pipeline shares.
"""
from __future__ import annotations

import bisect
import collections
import contextvars
import copy
import time
import unicodedata
import re
from typing import Any

from ..analysis.fingerprints import _COUNT_PREFIX_RE
from ..analysis.terms import _extract_terms
from ..error_lines import _OUTCOME_ANOMALY_RE, _OUTCOME_ERR_NEAR_RE
from ..formats.format_adapters import _yaml_flow_spans
from ..foundation.content_cache import _MEMO_MAX_CHARS
from ..foundation.text import strip_ansi
from ..trust.trust_lines import _FENCE_RUN_RE, _is_trust_risk_line
from .supersession import (
    _ASSIGN_RE,
    _FUNC_DEF_RE,
    _PROSE_SEQUENCE_PARENT,
    _SUPERSESSION_MARKERS,
    _assignments,
    _comment_only_value,
    _confirmed_settings_scopes,
    _distinctive_key,
    _document_scopes,
    _line_scopes,
    _supersedes,
)
from .fingerprints import (
    _FACT_FLOOR_MAX_LINES,
    _FACT_OFF,
    _fact_lines_uncached,
    _fact_summary_lines,
    _log_fingerprint,
)
from .preprocess.json import _unsafe_restored_line
from .preprocess.quotes import (
    _GUTTER_RE,
    _delim_view,
    _SECTION_LIKE_RE,
    _has_unescaped_triple,
    _norm_header,
    _odd_backslashes,
    _toml_code_part,
    _triple_quoted_lines,
    _unescaped_triple_count,
)
from .render import _MAX_KEPT_LINE_CHARS, _window_oversized_line
from .segment import _quote_aware_code_part, estimate_tokens


_PINNED_LINES: "contextvars.ContextVar[frozenset[int]]" = contextvars.ContextVar("tameru_pinned_lines", default=frozenset())
_ERR_PROTECTED: "contextvars.ContextVar[tuple[str, ...]]" = contextvars.ContextVar(
    "tameru_err_protected", default=()
)
_OUTCOME_PROTECTED: "contextvars.ContextVar[frozenset[str]]" = contextvars.ContextVar(
    "tameru_outcome_protected", default=frozenset()
)
_FACT_FLOOR_RATIO = 0.15
_FLOOR_MIN_CHARS = 256
def _fact_summary_uncached(text: str) -> tuple[tuple[tuple[int, str, str, str], ...], bool]:
    return _fact_lines_uncached(text.split("\n"))
def _fact_summary(text: str) -> tuple[tuple[tuple[int, str, str, str], ...], bool]:
    """``(protected fact lines, fact_dense)`` for ``text``; a dense text reports no protected lines."""
    if type(text) is str and len(text) <= _MEMO_MAX_CHARS:
        return _fact_summary_lines(text.split("\n"))
    return _fact_summary_uncached(text)
def _protected_facts(text: str) -> tuple[tuple[int, str, str, str], ...]:
    return _fact_summary(text)[0]
def _bounded_orig_index(
    kept_lines: list[str], orig_index: dict[str, int] | None
) -> dict[str, int]:
    """Map kept bounded/windowed variants back to their original line's
    index: the render emits ``line[:head] + omission markers`` for oversized
    lines (``_fact_variant_present`` matching), so a variant is absent from
    ``orig_index`` yet still IS that original line for ordering. Without
    this a kept bounded stale value counts as later than every candidate
    and vetoes restoring its own replacement."""
    out: dict[str, int] = {}
    if not orig_index:
        return out
    head = max(64, _MAX_KEPT_LINE_CHARS // 4)
    oversized = [
        (ln, i) for ln, i in orig_index.items() if len(ln) > _MAX_KEPT_LINE_CHARS
    ]
    if not oversized:
        return out
    for o in kept_lines:
        if o in orig_index:
            continue
        match = None
        for ln, i in oversized:
            if o != ln and o.startswith(ln[:head]):
                if match is not None and match != i:
                    match = None
                    break  # shared-prefix originals: no position beats a wrong one
                match = i
        if match is not None:
            out.setdefault(o, match)
    return out
def _marked_lines(kept_lines: list[str]) -> list[str]:
    """Kept lines that CAN supersede — carrying a prose marker or parsing
    as a distinctive assignment — the same two gates ``_supersedes``
    applies first. Computed once per restore call: filtering kept lines
    turns a missing-lines × kept-lines pair scan near-linear, and hoisting
    it keeps a supersession found early from rescanning the whole output
    per missing fact. A bare ``k = v2`` carries no prose marker, but a
    later reassignment is its own explicit override — dropping such lines
    here would let the floor restore the stale ``k = v1`` beside it."""
    return [
        o for o in kept_lines
        if (any(m in o.casefold() for m in _SUPERSESSION_MARKERS)
                or _assignments(o)
                or ((m := _ASSIGN_RE.match(o)) is not None
                    and _distinctive_key(m["key"], m["op"])))
    ]
def _first_line_index(text: str | None) -> dict[str, int] | None:
    """First position of each exact line, for spotting repeated occurrences."""
    if text is None:
        return None
    out: dict[str, int] = {}
    for i, ln in enumerate(text.split("\n")):
        out.setdefault(ln, i)
    return out
def _fact_superseded_in(
    line: str,
    marked: list[str],
    orig_index: dict[str, int] | None = None,
    line_scopes: dict[str, str] | None = None,
    bounded_index: dict[str, int] | None = None,
    scope_of: dict[str, Any] | None = None,
    confirmed_scopes: Any = None,
    orig_first_index: dict[str, int] | None = None,
) -> bool:
    """``True`` when a line surviving in the output explicitly marks ``line`` stale
    (``supersession._supersedes``: an is-now/obsolete/override marker plus shared distinctive
    terms). ``marked`` is ``_marked_lines(kept)``, hoisted by the caller. A supersession
    deletion is deliberate — the floor and stage restores never put
    the stale line back, the same way they never put back a safety deletion.
    Reassignment supersession is directionless on its own (``k = v1`` vs ``k = v2`` are
    symmetric), so ``orig_index`` — each line's last position in the original text — gates it:
    only a surviving line with a KNOWN-later position may veto the candidate, otherwise
    a kept stale value would refuse to let the current one back in. Repeated exact
    assignment text can be a rollback, a same-name setting in another section, or a
    log echo, so interleaved/duplicated occurrences veto destructive supersession
    instead of supplying directional evidence. A line inside a JSON
    envelope has no position in ``orig_index``, so its order is unknown — unknown order
    still permits prose-marker vetoes (render markers count as later, matching the
    pre-gate behavior) but never a bare reassignment. A kept bounded variant resolves
    through ``bounded_index`` to its original line's position, so windowing a line does
    not make its order unknowable. ``line_scopes`` is each original
    line's config section: same-named keys in different sections are different settings,
    so a later ``[b] k = v2`` must not veto restoring ``[a] k = v1``."""
    first_positions = orig_first_index if orig_first_index is not None else orig_index
    ls = line_scopes or {}
    old_scope = ls.get(line)

    def _bounds(x: str) -> tuple[int, int] | None:
        if orig_index is None or first_positions is None:
            return None
        last = orig_index.get(x)
        first = first_positions.get(x)
        if last is None and bounded_index is not None:
            last = bounded_index.get(x)
        if last is None:
            return None
        return (first if first is not None else last, last)

    def _later(o: str) -> bool | None:
        candidate = _bounds(line)
        newer = _bounds(o)
        if candidate is None or newer is None:
            return None
        c_first, c_last = candidate
        o_first, o_last = newer
        prose_marker = any(m in o.casefold() for m in _SUPERSESSION_MARKERS)
        if not prose_marker and c_first != c_last:
            # Repeated exact assignment text can be independent occurrences —
            # including the same key in different sections, a rollback, or a
            # log echo. Line-level deletion cannot distinguish them.
            return False
        if c_last < o_first:
            return True
        if o_last < c_first:
            return False
        # Overlapping repetition intervals are ambiguous ordering evidence,
        # not merely unknown positions: veto destructive supersession outright.
        return False

    def _occurrence_section(entry: Any) -> str | None:
        """The occurrence's own config section, mirroring ``_line_scopes``: the INI/TOML
        section name or the YAML parent path. Pairing the section with the resolved
        occurrence keeps the section-mismatch gate honest — the text-keyed ``ls`` lookup
        reads whichever occurrence collapsed last, which can be the example copy."""
        if entry is None or len(entry) < 2:
            return None
        return entry[0] or "/".join(p for _i, p in entry[1])

    def _replacement_scope(o: str, line: str | None = None) -> Any:
        """Scope of the surviving replacement line ``o``, occurrence-aware.

        A literal line can appear both inside a YAML example and as a live setting;
        the collapsed text-keyed classification then hides the live occurrence and the
        replacement never counts. When the retained output provably includes the live
        occurrence — more surviving copies than data-classified occurrences exist — use
        that occurrence's own scope. Anything ambiguous keeps the collapsed fallback: a
        text-only preference would mislabel the example copy when it alone survives."""
        if scope_of is None:
            return None, None
        entry = scope_of.get(o)
        if entry is None or len(entry) <= 7:
            return entry, None
        occurrences = entry[7]
        if len(occurrences) <= 1:
            return entry, None

        def _is_data(e: Any) -> bool:
            # Fenced and other short scope entries are documentation, not settings:
            # they carry no non-setting flag, but a fenced copy is as much data as a
            # YAML scalar body — counting it as live would let pure-example survivors
            # pass for the replacement.
            return len(e) < 6 or (len(e) > 6 and e[6])

        data_count = sum(1 for e in occurrences if _is_data(e))
        if data_count == len(occurrences):
            return entry, None
        surviving = sum(1 for m in marked if m == o)
        if surviving <= data_count:
            # No surviving copy is provably live — every copy in the output can
            # be documentation, so the replacement never reached the extract as
            # a live setting. Supersession on the example's evidence would drop
            # the earlier live setting and leave neither live line; decline
            # instead (owner ruling: no supersession without proven live evidence).
            return None, -1
        live = [(i, e) for i, e in enumerate(occurrences) if not _is_data(e)]
        # Surviving copies provably include a live occurrence, but not WHICH one when
        # several live occurrences differ: identical assignments in different sections
        # are interchangeable as text, so resolving to an omitted section's scope would
        # drop that section's stale value on evidence that never reached the output.
        first = live[0][1]
        if any((e[0], e[1]) != (first[0], first[1]) for _i, e in live[1:]):
            # Live occurrences span sections. Interchangeable copies cannot prove
            # which section they came from — unless every copy survived: then each
            # section's own replacement provably reached the output, so the occurrence
            # matching the candidate's own section is proven evidence for it.
            # Declining instead of falling back to the collapsed scope prevents an
            # omitted live update from superseding its section via another section's
            # surviving copy or a surviving fenced example.
            if line is None or surviving < len(occurrences):
                return None, -1
            candidate_section = _occurrence_section(scope_of.get(line))
            matches = [
                (i, e) for i, e in live if _occurrence_section(e) == candidate_section
            ]
            if len(matches) != 1:
                return None, -1
            return matches[0][1], matches[0][0]
        if data_count == 0:
            return entry, None
        return live[0][1], live[0][0]

    def _check(o: str) -> bool:
        resolved_scope = None
        newer_section = ls.get(o)
        newer_is_later = _later(o)
        if scope_of is not None:
            resolved_scope, ordinal = _replacement_scope(o, line)
            if ordinal == -1:
                return False
            if ordinal is not None:
                section = _occurrence_section(resolved_scope)
                if section is not None:
                    newer_section = section
                # Ordering must pair with the same occurrence too: the text-keyed
                # bounds span every occurrence, so an early example copy can veto a
                # live replacement that genuinely follows the stale line. Only the
                # first and last positions of a repeated line are known exactly; a
                # middle occurrence's order is unknown rather than wrong.
                entry = scope_of.get(o)
                occurrences = entry[7] if entry is not None and len(entry) > 7 else ()
                bounds = _bounds(o)
                candidate = _bounds(line)
                if bounds is not None and candidate is not None and len(occurrences) > 1:
                    o_first, o_last = bounds
                    if ordinal == 0:
                        pos = o_first
                    elif ordinal == len(occurrences) - 1:
                        pos = o_last
                    else:
                        pos = None
                    c_first, c_last = candidate
                    if c_first != c_last and not any(
                        m in o.casefold() for m in _SUPERSESSION_MARKERS
                    ):
                        # The repeated-candidate veto stands ahead of any positional
                        # refinement: proving the update comes later does not prove it
                        # replaces every identical older line — one may belong to a
                        # different section still in effect, and line-level deletion
                        # cannot distinguish them.
                        pass
                    elif pos is None:
                        # A middle copy's exact position is unknown, but the outer
                        # bounds still prove the order when the candidate lies
                        # entirely outside them: before every copy means before this
                        # one too. Overlapping ranges stay unknown — guessing there
                        # would invent evidence the source does not carry.
                        if c_last < o_first:
                            newer_is_later = True
                        elif o_last < c_first:
                            newer_is_later = False
                        else:
                            newer_is_later = None
                    else:
                        newer_is_later = True if c_last < pos else (False if pos < c_first else False)
        return _supersedes(
            o,
            line,
            newer_is_later=newer_is_later,
            newer_scope=newer_section,
            older_scope=old_scope,
            scopes=(resolved_scope, scope_of.get(line)) if scope_of is not None else None,
            confirmed_scopes=confirmed_scopes,
        )

    return any(o != line and _check(o) for o in marked)
def _fact_variant_present(
    ln: str, kept_lines: list[str], must: tuple[str, ...] = ()
) -> bool:
    """``True`` when a bounded/windowed variant of an oversized original line
    already survived — the render emits ``line[:head] + omission markers`` for
    lines over ``_MAX_KEPT_LINE_CHARS``, so the surviving copy still starts
    with a long prefix of the original. Two tests keep diagnostic lines with
    shared preambles from passing for each other: the kept line must start
    with the full window head (a real variant's prefix is at least
    ``_MAX_KEPT_LINE_CHARS // 4`` chars, not the old 64), and every ``must``
    span the floor exists to protect has to survive inside it. Without this
    check the floors re-append the whole oversized line on top of its bounded
    form; a too-weak check drops the fact entirely."""
    if len(ln) <= _MAX_KEPT_LINE_CHARS:
        return False
    head = max(64, _MAX_KEPT_LINE_CHARS // 4)
    want = tuple(unicodedata.normalize("NFKD", s) for s in must)
    for k in kept_lines:
        if k == ln or not k.startswith(ln[:head]):
            continue
        # ``must`` spans are compared normalized both ways: protected values
        # are stored normalized (full-width → ASCII), so a verbatim search
        # would miss the value inside the raw kept text and re-append the
        # fact. Case is NOT folded: a kept line whose value differs only by
        # case holds a different value — counting it would mask the newer
        # fact.
        folded = unicodedata.normalize("NFKD", k) if want else k
        if all(_span_present(folded, s) for s in want):
            return True
    return False
def _span_present(hay: str, needle: str) -> bool:
    """True when ``needle`` occurs in ``hay`` NOT ending inside a combining
    sequence. NFKD decomposes 'café' into 'cafe' + U+0301 — a plain substring
    search would count 'cafe' as present in 'café', a different value."""
    start = 0
    while True:
        i = hay.find(needle, start)
        if i < 0:
            return False
        end = i + len(needle)
        if end >= len(hay) or not unicodedata.combining(hay[end]):
            return True
        start = i + 1
def _bound_fact_line(
    ln: str,
    hit_terms: tuple[str, ...] = (),
    raw_terms: tuple[str, ...] = (),
    must: tuple[str, ...] = (),
) -> str:
    """Bound an oversized protected line the same way the render bounds kept
    lines — a floor restores protection, not the unbounded payload. ``must``
    spans (the fact's key and value) lead the hit list so the emitted
    windows always carry the pair the floor exists to protect."""
    if len(ln) <= _MAX_KEPT_LINE_CHARS:
        return ln
    must = tuple(s for s in must if s)
    return _window_oversized_line(
        ln, _MAX_KEPT_LINE_CHARS,
        tuple(m.casefold() for m in must) + tuple(hit_terms),
        None, len(ln), tuple(must) + tuple(raw_terms),
    )
def _missing_in_original_order(missing: list[tuple[int, int, str]]) -> list[str]:
    """The restored lines, ordered by original index, then exemplar position, then text — never
    by hash order, so the same call appends the same sequence on every run."""
    return [ln for _i, _p, ln in sorted(missing, key=lambda m: (m[0], m[1], m[2]))]
def _verbatim_boundaries(lines: list[str]) -> list[bool]:
    """Whether inserting before ``lines[i]`` lands inside a fence/string.

    The final boundary describes insertion after the last line. The scan is
    conservative: fences do not nest, fences inside strings are content, and
    triple quotes inside fences are content.
    """
    boundaries: list[bool] = []
    in_basic = in_literal = False
    fence_marker: str | None = None
    for ln in lines:
        in_string = in_basic or in_literal
        boundaries.append(in_string or fence_marker is not None)
        probe = _GUTTER_RE.sub("", ln, count=1).strip()
        opener = _FENCE_RUN_RE.match(probe)
        closer = _FENCE_RUN_RE.fullmatch(probe)
        if fence_marker is not None:
            if (
                closer is not None
                and closer.group(0)[0] == fence_marker[0]
                and len(closer.group(0)) >= len(fence_marker)
            ):
                fence_marker = None
            continue
        if not in_string and opener is not None and (
            opener.group(0)[0] != "`" or "`" not in probe[len(opener.group(0)):]
        ):
            fence_marker = opener.group(0)
            continue
        code = ln if in_string else _quote_aware_code_part(ln)
        if not in_literal and _unescaped_triple_count(code, '"""') % 2:
            in_basic = not in_basic
        if not in_basic and _unescaped_triple_count(code, "'''") % 2:
            in_literal = not in_literal
    boundaries.append(in_basic or in_literal or fence_marker is not None)
    return boundaries
def _restored_block(
    after: str,
    lines: list[str],
    line_headers: dict[str, str] | None,
    orig_index: dict[str, int] | None,
    orig_lines: list[str] | None = None,
) -> str:
    """``after`` with ``lines`` restored into their surviving sections.

    A scoped assignment appended bare at the end of the extract lands inside
    the LAST kept section — where it reads as that section's setting and can
    contradict its real value. When its own section survived the line is
    inserted at the section's end instead: re-emitting the header would
    define the table twice, which TOML and strict INI parsers reject, and a
    re-emitted ``[[table]]`` would start a NEW array entry. When the section
    itself was dropped, its header goes back once with the line — a fresh
    table, so the re-open is valid. A surviving ``[[table]]`` array keeps
    entry order: the line is restored as its own entry before the next
    surviving one (repeated headers resolve to the last occurrence's index,
    so middle entries approximate)."""
    # Even with nothing to restore, ``after`` can contain orphaned
    # ``[x.y]`` headers dropped by earlier stages. Without a header or
    # triple-quote delimiter there is no structure for the repair pass to
    # change, so the original-document replay is skipped.
    lines = lines or []
    if not lines and "[" not in after and '"""' not in after and "'''" not in after:
        return after
    after_lines = after.split("\n")
    oi = orig_index or {}
    header_of = line_headers or {}
    # Lines that were real section heads in the original. A bracket-led line
    # inside a retained multiline TOML string is NOT a boundary: the header
    # set alone cannot tell, since _line_scopes parses such a line as a
    # header too — mask out lines that sit inside a """ or ''' string.
    header_texts = set(header_of.values())
    in_string = [False] * len(after_lines)
    after_hdr: list[str] = [""] * len(after_lines)
    inside_basic = inside_literal = False
    cur_after_hdr = ""
    for i, l in enumerate(after_lines):
        in_string[i] = inside_basic or inside_literal
        after_hdr[i] = cur_after_hdr
        if not in_string[i] and _SECTION_LIKE_RE.match(l):
            cur_after_hdr = l
            after_hdr[i] = l
        # Only the code part of the line opens or closes a TOML string —
        # quotes inside a trailing # comment are text, and \"-escaped
        # quotes inside a basic string don't end it.
        code = l if (inside_basic or inside_literal) else _toml_code_part(l)

        # Delimiters toggle in position order: ``x = ''' """`` opens a
        # LITERAL string (the ``"""`` is its content), so checking the
        # basic kind first would mis-track the open kind and run the mask
        # past the real closer.
        # Once a string closes mid-line the rest of the line is code again —
        # a ``#``/``;`` comment in that tail (``''' # note """``) is text, so
        # delimiters it mentions never open a new string. The comment cut is
        # computed once, after the first close on the line.
        cut: int | None = None
        pos = 0
        while (m := re.search(r'"""|\'\'\'', code[pos:])) is not None:
            m_start = pos + m.start()
            m_end = pos + m.end()
            if cut is not None and m_start >= cut:
                break
            if m.group(0) == '"""' and _odd_backslashes(code, m_start):
                # ``\""""`` is an escaped quote then a REAL closer — skip the
                # escaped quote only, so the ``"""`` after it can still match.
                pos = m_start + 1
                continue
            if m.group(0) == '"""' and not inside_literal:
                inside_basic = not inside_basic
                if not inside_basic and cut is None:
                    cut = m_end + len(_toml_code_part(code[m_end:]))
            elif m.group(0) == "'''" and not inside_basic:
                inside_literal = not inside_literal

                if not inside_literal and cut is None:

                    cut = m_end + len(_toml_code_part(code[m_end:]))
            pos = m_end
    insert_after: dict[int, list[str]] = {}
    insert_before: dict[int, list[str]] = {}
    appended: list[str] = []
    opened: set[object] = set()
    emitted_keys: dict[object, set[str]] = {}
    extra_opened: set[object] = set()
    claimed: set[int] = set()
    spans_emitted: list[tuple[str | None, set[str]]] = []
    # A ``[[x]]``-shaped line inside a multiline string is content, not an
    # entry boundary — but ``oi`` records its position as the header's last
    # occurrence all the same, which would split one real entry's fields
    # across two emitted entries. Rebuild each header's last REAL (unquoted)
    # index by replaying triple-quote state over the original line order —
    # ``orig_lines`` when the caller has the text, else the ``oi`` subset
    # (which last-wins on identical lines and can miss a repeated delimiter).
    # The same replay maps every multiline value's opener to its body and
    # closer, so a restored opener can pull its continuation lines back
    # verbatim (``oi`` keeps only a repeated line's LAST index — two strings
    # that share a closing line would collapse into one span).
    orig_in_string: set[int] = set()
    enclosing: dict[int, str] = {}
    openers: dict[int, int] = {}      # opener idx -> closer idx
    body_of: dict[int, list[str]] = {}  # opener idx -> continuation lines
    cont_of: dict[int, int] = {}      # continuation idx -> opener idx
    close_kind: dict[int, str] = {}   # opener idx -> its delimiter
    inside_basic = inside_literal = False
    pending: tuple[int, str] | None = None
    pending_body: list[str] = []
    cur_hdr = ""
    replay = (
        enumerate(orig_lines)
        if orig_lines is not None
        else ((idx, l2) for l2, idx in sorted(oi.items(), key=lambda kv: kv[1]))
    )
    for idx, ln in replay:
        if pending is not None or inside_basic or inside_literal:
            orig_in_string.add(idx)
        enclosing[idx] = cur_hdr
        if pending is not None:
            pending_body.append(ln)
            if (
                (inside_literal and _has_unescaped_triple(ln, "'''"))
                or (inside_basic and _has_unescaped_triple(ln, '"""'))
            ):
                openers[pending[0]] = idx
                body_of[pending[0]] = pending_body
                for cidx in range(pending[0] + 1, idx + 1):
                    cont_of[cidx] = pending[0]
                pending = None
                pending_body = []
                inside_basic = inside_literal = False
            continue
        ins = inside_basic or inside_literal
        code = ln if ins else _quote_aware_code_part(ln)
        if not ins:
            # The last REAL (unquoted) section head seen so far scopes this
            # position — a string-quoted ``[x]`` or an array row never does.
            if _SECTION_LIKE_RE.match(ln):
                cur_hdr = ln
                enclosing[idx] = cur_hdr
            if (_unescaped_triple_count(code, '"""') % 2
                    or _unescaped_triple_count(code, "'''") % 2):
                pending = (idx, ln)
                dq = _unescaped_triple_count(code, '"""') % 2
                sq = _unescaped_triple_count(code, "'''") % 2
                inside_basic = bool(dq)
                inside_literal = not inside_basic and bool(sq)
                close_kind[idx] = "'''" if inside_literal else '"""'
                continue
        if not inside_literal and _unescaped_triple_count(code, '"""') % 2:
            inside_basic = not inside_basic
        if not inside_basic and _unescaped_triple_count(code, "'''") % 2:
            inside_literal = not inside_literal
    last_real: dict[str, int] = {}
    for ln, idx in oi.items():
        if idx not in orig_in_string and _SECTION_LIKE_RE.match(ln) and idx > last_real.get(ln, -1):
            last_real[ln] = idx
    # Header whitespace is insignificant (``[a . b]`` == ``[a.b]``) — index
    # by whitespace-stripped text so a spaced ``[x . y]`` still finds its
    # ``[[x]]`` parent, and resolve to the document's own spelling so every
    # raw-text compare below keeps working.
    # Several spellings can share one norm (``[[a.b]]``, ``[[a . b]]``):
    # resolve to the LAST-positioned one — repeated headers mean the last
    # entry, matching ``oi``'s own last-wins convention.
    last_real_norm: dict[str, str] = {}
    for raw in sorted(last_real, key=last_real.__getitem__):
        last_real_norm[_norm_header(raw)] = raw

    def _array_parent(section: str) -> str | None:
        """The ``[[a]]`` array header a dotted ``[a.b]`` section sits under,
        in the document's own spelling — longest matching prefix first."""
        inner = [
            seg.strip() for seg in section.lstrip("[").rstrip("]").split(".")
        ]
        for i in range(len(inner) - 1, 0, -1):
            raw = last_real_norm.get("[[" + ".".join(inner[:i]) + "]]")
            if raw is not None:
                return raw
        return None

    def _resolve(ln: str) -> str:
        """The original line a possibly window-bounded ``ln`` came from.

        ``_bound_fact_line`` emits text that STARTS with a verbatim prefix of
        the original, so the first ``[…`` marks where the real content ends —
        match that prefix back to the original to recover its header and
        position. A line that is already original (or unmatchable) resolves
        to itself."""
        if ln in header_of or ln in oi:
            return ln
        prefix = ln.split("[…", 1)[0]
        if not prefix or prefix == ln:
            return ln
        hits = [ol for ol in oi if ol.startswith(prefix)] or [
            ol for ol in header_of if ol.startswith(prefix)
        ]
        if len(hits) > 1:
            # Shared head prefixes across tables: the bounded line also ends
            # with a verbatim tail of its original — narrow on that suffix.
            tail = ln[-32:]
            narrowed = [ol for ol in hits if ol.endswith(tail)]
            if narrowed:
                hits = narrowed
        if len(hits) > 1:
            # Still ambiguous: when prefix and tail can't tell the candidates
            # apart and they live under DIFFERENT tables, restoring under
            # hits[0] could put the setting under the wrong table — bare
            # restore is safer than a confident guess. Same-table hits resolve
            # identically either way.
            if len({header_of.get(h) for h in hits}) > 1:
                return ln
        return hits[0] if hits else ln

    if not header_texts and orig_lines is not None:
        # Without sections there is no structural boundary to repair, but
        # appending every missing line still inverts evidence order: the
        # step before a failure must stay before that failure when the
        # failure survived. Use occurrence-consistent source lines as anchors
        # (a repeated line can anchor only when every occurrence survived) and
        # decline positional repair when the relevant line is duplicated, no
        # longer identifiable, part of a multiline value, or the extract was
        # explicitly reordered; the generic append below is the safer fallback
        # for those ambiguous cases.
        occurrences: dict[str, list[int]] = {}
        for oidx, ol in enumerate(orig_lines):
            occurrences.setdefault(ol, []).append(oidx)
        unique_pos = {
            ol: positions[0]
            for ol, positions in occurrences.items()
            if len(positions) == 1
        }
        after_counts: dict[str, int] = {}
        for line in after_lines:
            after_counts[line] = after_counts.get(line, 0) + 1
        after_seen: dict[str, int] = {}
        after_pos: list[int | None] = []
        for line in after_lines:
            positions = occurrences.get(line, [])
            if positions and after_counts[line] == len(positions):
                occurrence = after_seen.get(line, 0)
                after_seen[line] = occurrence + 1
                after_pos.append(positions[occurrence])
            else:
                after_pos.append(None)
        anchored_positions = [pos for pos in after_pos if pos is not None]
        present_positional = {
            l for i, l in enumerate(after_lines) if not in_string[i]
        }
        positional_entries: list[tuple[int, str]] = []
        positional_seen: set[str] = set()
        positional = all(
            later >= earlier
            for earlier, later in zip(anchored_positions, anchored_positions[1:])
        )
        for ln in lines:
            if ln in positional_seen or ln in present_positional:
                continue
            positional_seen.add(ln)
            orig = _resolve(ln)
            if orig in present_positional:
                continue
            src_pos = unique_pos.get(orig)
            if src_pos is None or src_pos in cont_of or src_pos in body_of:
                positional = False
                break
            positional_entries.append((src_pos, ln))
        if positional and positional_entries:
            positional_entries.sort()
            anchor_at_pos: dict[int, int] = {}
            for index, apos in enumerate(after_pos):
                if apos is not None:
                    anchor_at_pos[apos] = index
            ordered_anchor_positions = sorted(anchor_at_pos)
            insert_before_pos: dict[int, list[str]] = {}
            insert_after_pos: dict[int, list[str]] = {}
            unplaced: list[str] = []
            verbatim_boundary = _verbatim_boundaries(after_lines)
            for pos, ln in positional_entries:
                anchor = bisect.bisect_right(ordered_anchor_positions, pos)
                if anchor < len(ordered_anchor_positions):
                    successor = anchor_at_pos[ordered_anchor_positions[anchor]]
                    insertion_index = successor
                elif anchor:
                    predecessor = anchor_at_pos[ordered_anchor_positions[anchor - 1]]
                    insertion_index = predecessor + 1
                else:
                    insertion_index = len(after_lines)
                if verbatim_boundary[insertion_index]:
                    # Only this line is unsafe to position. Appending every
                    # line because one target falls inside a verbatim span
                    # would needlessly displace evidence whose anchor is safe.
                    unplaced.append(ln)
                    continue
                if anchor < len(ordered_anchor_positions):
                    insert_before_pos.setdefault(insertion_index, []).append(ln)
                    continue
                if anchor:
                    insert_after_pos.setdefault(insertion_index - 1, []).append(ln)
                else:
                    unplaced.append(ln)
            merged_positional: list[str] = []
            for i, l in enumerate(after_lines):
                merged_positional.extend(insert_before_pos.get(i, []))
                merged_positional.append(l)
                merged_positional.extend(insert_after_pos.get(i, []))
            merged_positional.extend(unplaced)
            return "\n".join(merged_positional)

    present = {
        l for i, l in enumerate(after_lines) if not in_string[i]
    }
    seen: set[str] = set()
    for ln in lines:
        if ln in seen:
            # Two protection pools can hand up the same line (a fact that
            # is also an outcome line) — identical text emits once. Dedupe
            # on the line itself, not the resolved source: two distinct
            # originals bound to different text must both restore even
            # when _resolve maps them to the same line.
            continue
        seen.add(ln)
        orig = _resolve(ln)
        if orig in present:
            # Already in the output — surviving text, a duplicate entry in
            # the restore set, or a header another line's open minted:
            # re-emitting duplicates a key or a table.
            continue
        target0 = oi.get(orig)
        emit = [ln]
        if target0 in cont_of:
            # Content of a multiline value is never a standalone statement:
            # a surviving opener takes it straight into the string body,
            # an opener restoring with it already emitted it verbatim, and
            # otherwise the whole value — opener through closer — goes back
            # in its place (restoring only the piece is not valid TOML).
            oidx = cont_of[target0]
            otext = next((ol for ol, i2 in oi.items() if i2 == oidx), None)
            if otext is None:
                # The replay maps true positions; a duplicate opener line may
                # resolve past ``oi``'s last-occurrence index.
                if orig_lines is None or oidx >= len(orig_lines):
                    continue
                otext = orig_lines[oidx]
            oi_pos = [
                i for i, l in enumerate(after_lines)
                if l == otext and not in_string[i]
                and after_hdr[i] == (enclosing.get(oidx) or "")
            ]
            if oi_pos:
                insert_after.setdefault(oi_pos[-1], []).append(ln)
                continue
            if oidx in claimed:
                continue
            # Pulling body lines back verbatim bypasses the credential and
            # injection screens a normal fact restore runs — a line dropped
            # BY those screens stays dropped, line by line, while the rest
            # of the value restores whole.
            emit = [otext] + [
                b for b in body_of[oidx] if not _unsafe_restored_line(b)
            ]
            # The closing line carried the delimiter: filtering it must not
            # leave the restored string unterminated.
            if emit[-1] != body_of[oidx][-1]:
                emit.append(close_kind.get(oidx, '"""'))
            claimed.add(oidx)
            spans_emitted.append((oidx, enclosing.get(oidx) or header_of.get(orig) or "", set(emit[1:])))  # type: ignore[arg-type]
            # ``_line_scopes`` is not string-aware — a fake ``[x.w]`` inside
            # the value claims the lines after it. The real enclosing scope
            # is the last unquoted header.
            h = enclosing.get(oidx) or header_of.get(orig)
            if h == otext:
                h = None
            cand = [i for i, l in enumerate(after_lines) if l == h] if h else []
            if not h:
                appended.extend(emit)
            elif not cand:
                if h not in opened:
                    appended.append(h)
                    opened.add(h)
                appended.extend(emit)
            else:
                insert_after.setdefault(cand[-1], []).extend(emit)
            continue
        if target0 in openers:
            if target0 in claimed:
                # A continuation already pulled the whole span.
                continue
            # Same safety screen as above — a body line a deliberate strip
            # removed is never re-emitted; the rest of the value restores.
            emit = [ln] + [
                b for b in body_of[target0] if not _unsafe_restored_line(b)
            ]
            if emit[-1] != body_of[target0][-1]:
                emit.append(close_kind.get(target0, '"""'))
            claimed.add(target0)
            spans_emitted.append((target0, enclosing.get(target0) or header_of.get(orig) or "", set(emit[1:])))  # type: ignore[arg-type]
        h = header_of.get(orig)
        if h is not None and oi.get(h) in cont_of:
            # ``_line_scopes`` is not string-aware: a ``[x.w]`` that only
            # ever sat inside a multiline value still claims the lines
            # after it. The real scope is the last unquoted header.
            h = enclosing.get(target0) or h  # type: ignore[arg-type]
        target = oi.get(orig)
        if h and oi.get(h) in orig_in_string:
            # ``_line_scopes`` is not string-aware: a ``[x]`` that only ever
            # sat inside a multiline string still claims the lines after it
            # as its section. The line's real scope is the last unquoted
            # header before it, not the fake one.
            h = enclosing.get(target) or None  # type: ignore[arg-type]
        if orig is not None and oi.get(orig) in orig_in_string:
            # The line itself is section-shaped content inside a multiline
            # string — restoring it as a header mints a phantom section.
            h = enclosing.get(target) or None  # type: ignore[arg-type]
        if h == orig:
            # A section head maps to itself only to mark it as a boundary;
            # it still restores bare — re-opening under itself would nest
            # the table inside its own body.
            h = None
        cand = (
            [i for i, l in enumerate(after_lines) if l == h and not in_string[i]]
            if h
            else []
        )
        if not h:
            # A dotted ``[x.y]`` under a ``[[x]]`` array attaches to the LAST
            # entry; appended bare it binds to whatever section ends the
            # block — emit the parent entry with it instead.
            os_ = orig.strip()
            ap: str | None = None
            if os_.startswith("[") and not os_.startswith("[[") and "." in os_:
                ap = _array_parent(os_)
            if ap is not None:
                boundary = last_real.get(ap, oi.get(ap))
                last_entry = (
                    target is not None
                    and boundary is not None
                    and target > boundary
                )
                ek = (ap, last_entry)
                if ek in opened:
                    # The subtable's own entry was already minted — extend
                    # that entry's appended block instead of opening a
                    # second ``ap`` entry for the header alone. ``ap`` keeps
                    # the document's raw spelling, so compare stripped text
                    # — a padded ``[[ x ]]`` otherwise raises StopIteration.
                    ap_norm = ap.strip()
                    if last_entry:
                        pos = len(appended) - 1 - next(
                            i3
                            for i3, l3 in enumerate(reversed(appended))
                            if l3.strip() == ap_norm
                        )
                    else:
                        pos = next(
                            i3 for i3, l3 in enumerate(appended)
                            if l3.strip() == ap_norm
                        )
                    # ``os_`` — or the same subtable spelled differently —
                    # may already sit inside this entry: a second insert
                    # redeclares the table, which strict TOML rejects.
                    end = pos + 1
                    while end < len(appended) and (
                        appended[end].strip() != ap_norm
                    ):
                        end += 1
                    if (ek, os_) in opened or any(
                        l3.strip() == os_ for l3 in appended[pos + 1 : end]
                    ):
                        present.update(emit[:1]); present.add(orig)
                        continue
                    j = pos + 1
                    while j < len(appended) and (
                        appended[j].strip() != ap_norm
                        and not _SECTION_LIKE_RE.match(appended[j].strip())
                    ):
                        j += 1
                    appended.insert(j, os_)
                    opened.add((ek, os_))
                    present.update(emit[:1]); present.add(orig)
                    continue
                ap_norm = ap.strip()
                ap_at = [
                    i2 for i2, l2 in enumerate(after_lines)
                    if l2.strip() == ap_norm and not in_string[i2]
                ]
                if ap_at:
                    has_member = any(
                        _resolve(x2) != orig
                        and (header_of.get(_resolve(x2)) or "").strip() == os_
                        for x2 in lines
                    )
                    if has_member:
                        # The entry header already opened — minting ``ap``
                        # again would start a second array entry. The
                        # subtable's members re-emit ``os_`` themselves via
                        # the hcand/extra path, so only mark it present.
                        present.update(emit[:1]); present.add(orig)
                        continue
                    # An empty subtable has no member to re-emit ``os_`` —
                    # skipping here drops the header (and any protected
                    # line it carries). It belongs inside its own entry:
                    # insert it at the end of the last surviving ``ap``
                    # entry ONLY when the original's last ``ap`` is the one
                    # that survived — a dropped later entry's subtable
                    # would otherwise redeclare a same-named subtable the
                    # surviving entry already holds.
                    anchor = ap_at[-1]
                    # The surviving entry's block runs to the next ``ap``
                    # or the next header that ISN'T one of the entry's own
                    # subtables — stopping at a ``[x.z]`` would mis-read
                    # the entry's end and miss an ``os_`` further in.
                    pref = "[" + ap_norm[2:-2] + "."
                    j = anchor + 1
                    while j < len(after_lines) and (
                        after_lines[j] not in header_texts
                        or in_string[j]
                        or after_lines[j].strip().startswith(pref)
                    ):
                        j += 1
                    if orig_lines is not None:
                        parent_total = sum(
                            1
                            for i2, l2 in enumerate(orig_lines)
                            if l2 == ap and i2 not in orig_in_string
                        )
                        survives_last = len(ap_at) >= parent_total
                    else:
                        survives_last = (
                            boundary is not None
                            and oi.get(after_lines[anchor], -1) >= boundary
                        )
                    already = any(
                        l2.strip() == os_ for l2 in after_lines[anchor + 1 : j]
                    )
                    if last_entry and survives_last and not already:
                        insert_after.setdefault(j - 1, []).extend(emit)
                        extra_opened.add((ek, os_))
                        present.update(emit[:1]); present.add(orig)
                        continue
                appended.extend((ap, os_))
                present.update((ap, orig))
                # The minted pair stands in for the entry ``ek`` names —
                # register the same keys ``_emit_open`` would. It is NOT
                # always the array's final entry: claiming (ap, True) here
                # would make a later final-entry restore skip its ``[[x]]``
                # mint and land under this earlier entry's subtable.
                opened.add(ek)
                opened.add((ek, os_))
            else:
                appended.extend(emit)
                present.update(emit[:1]); present.add(orig)
                if _SECTION_LIKE_RE.match(os_):
                    # A restored header is minted without ``_emit_open`` —
                    # register it so a member restoring later does not
                    # declare the table a second time. An array-of-tables
                    # entry mints a fresh LAST entry.
                    opened.add(os_)
                    if os_.startswith("[["):
                        # Which entry did this header mint? Its own index
                        # answers: equal to the last ``os_`` position it
                        # closes the array's final entry, before it an
                        # earlier one — members key on the same test.
                        b2 = last_real.get(os_, oi.get(os_))
                        opened.add((os_, b2 is not None and target == b2))
            continue
        # The array entry a restore belongs to. ``oi`` keeps the LAST index
        # of a header text, so a line positioned after the last ``[[x]]``
        # occurrence provably belongs to that final entry; lines before it
        # can't be told apart and share the earlier one. A ``[x.y]`` line
        # under a ``[[x]]`` array is the last entry's subtable — it needs the
        # same entry-aware open, emitted as ``[[x]]`` + ``[x.y]``.
        array_parent: str | None = None
        if h.lstrip().startswith("[["):
            array_parent = h
        elif h.lstrip().startswith("[") and "." in h:
            array_parent = _array_parent(h)
        boundary = last_real.get(array_parent, oi.get(array_parent)) if array_parent else None
        last_entry = (
            array_parent is not None
            and target is not None
            and boundary is not None
            and target > boundary
        )
        # Two-level open: the ENTRY key (parent + which entry) mints one
        # ``[[x]]``; the section key adds a ``[x.y]`` under it. Sibling
        # sub-tables of one entry therefore share the parent's open.
        ekey = (array_parent, last_entry) if array_parent is not None else h
        skey = (ekey, h.strip())
        open_seq = (array_parent, h) if array_parent is not None and array_parent != h else (h,)

        def _into_appended(head: str, member: str) -> bool:
            """Insert ``member`` at the end of ``head``'s block inside
            ``appended`` — False when ``head`` was never minted there.
            A section restored earlier and followed by a minted sibling
            stays active by registration only; a tail append would put the
            member under the LAST section, not its own."""
            pos = max(
                (i3 for i3, l3 in enumerate(appended) if l3.strip() == head),
                default=None,
            )
            if pos is None:
                return False
            # A header-shaped line inside a ``"""``/``\'\'\'`` value is
            # content, not a boundary — inserting above it would land the
            # member inside the string.
            j = pos + 1
            mb = ml = False
            while j < len(appended):
                l3 = appended[j]
                ins = mb or ml
                code = _delim_view(l3, ins)
                if not ins and _SECTION_LIKE_RE.match(l3.strip()):
                    break
                if not ml and _unescaped_triple_count(code, '"""') % 2:
                    mb = not mb
                if not mb and _unescaped_triple_count(code, "'''") % 2:
                    ml = not ml
                j += 1
            appended.insert(j, member)
            return True

        def _head_in_entry(head: str) -> bool:
            """``head`` already sits under the last ``array_parent`` entry in
            ``appended`` — re-emitting it there would redeclare the table."""
            ap_norm = array_parent.strip()  # type: ignore[union-attr]
            pos = max(
                (i3 for i3, l3 in enumerate(appended) if l3.strip() == ap_norm),
                default=None,
            )
            if pos is None:
                return False
            for l3 in appended[pos + 1 :]:
                t = l3.strip()
                if t == ap_norm:
                    break
                if t == head:
                    return True
            return False

        def _emit_open() -> bool:
            """Emit the headers the restore needs; True when the member may
            be tail-appended (its section now ends ``appended``)."""
            if ekey not in opened:
                appended.extend(open_seq)
                opened.add(ekey)
                opened.add(skey)
                return True
            if (
                array_parent is not None
                and array_parent != h
                and skey not in opened
            ):
                if _head_in_entry(h.strip()):
                    # ``h`` already opens under this entry — a second
                    # declaration is invalid TOML; the member joins it.
                    opened.add(skey)
                    return False
                appended.append(h)
                opened.add(skey)
                return True
            return False

        if array_parent is not None and "=" in ln:
            # Entries before the last occurrence can't be told apart — two
            # lines with the same key under one emitted entry are a
            # duplicate key (invalid TOML), so the second opens a fresh
            # entry instead. Each appended entry tracks its own key names.
            kn = ln.split("=", 1)[0].strip()
            if kn in emitted_keys.setdefault(ekey, set()):
                opened.discard(ekey)
                opened.discard(skey)
                emitted_keys[ekey] = {kn}
            else:
                emitted_keys[ekey].add(kn)

        if array_parent is not None:
            # Array-of-tables: re-emitting the header would start a NEW entry,
            # and a bare insert lands in whatever entry happens to be last —
            # duplicating a key that entry already holds. The line's own entry
            # is gone, so restore it AS an entry before the next surviving
            # entry (or at the end when it was the last). ``[x.y]`` children
            # of an array restore under a fresh parent entry the same way.
            pcand = [
                i for i, l in enumerate(after_lines)
                if l == array_parent and not in_string[i]
            ]
            nxt = (
                [c for c in pcand if oi.get(after_lines[c], 1 << 62) > target]
                if target is not None
                else []
            )
            if not nxt:
                # ``oi`` resolves every ``[[x]]`` to its LAST original
                # position, so a surviving earlier entry's header looks like
                # the last one — inserting there lands the line in the wrong
                # record. The last entry provably survived only when every
                # original ``[[x]]`` occurrence did; anything less mints a
                # fresh entry instead.
                if orig_lines is not None:
                    parent_total = sum(
                        1
                        for i, l in enumerate(orig_lines)
                        if l == array_parent and i not in orig_in_string
                    )
                    last_survives = bool(pcand and len(pcand) >= parent_total)
                else:
                    last_survives = bool(
                        pcand
                        and boundary is not None
                        and oi.get(after_lines[pcand[-1]], -1) >= boundary
                    )
                if last_entry and last_survives:
                    # The last entry's header survived: restore inside it,
                    # after a matching [x.y] block when one exists (else at
                    # the entry's end) — a fresh [[x]] would mint a phantom
                    # record while its real parent sits in the extract.
                    anchor = pcand[-1]
                    hcand = (
                        [
                            i for i, l in enumerate(after_lines)
                            if l == h and i > anchor and not in_string[i]
                        ]
                        if array_parent != h
                        else []
                    )
                    # A surviving sub-table takes the line at its end; a new
                    # sub-table is emitted there too — before the next header,
                    # so the entry's own fields stay under [[x]]. Emit ``h``
                    # once per (ekey, h): a second line needing the same
                    # sub-table joins the first minted one — a repeat would
                    # be a duplicate table (invalid TOML). When the line IS
                    # the header, a prior mint already covers it.
                    extra = () if (hcand or array_parent == h) else (h,)
                    if extra:
                        if skey in extra_opened:
                            if ln == h:
                                present.update(emit[:1]); present.add(orig)
                                continue
                            extra = ()
                        else:
                            extra_opened.add(skey)
                            opened.add(skey)
                    if hcand:
                        anchor = hcand[-1]
                    j = anchor + 1
                    while (
                        j < len(after_lines)
                        and (after_lines[j] not in header_texts or in_string[j])
                    ):
                        j += 1
                    insert_after.setdefault(j - 1, []).extend(extra + tuple(emit))
                    present.update(extra + (orig,)); present.update(emit[:1])
                else:
                    head = h.strip()
                    if _emit_open():
                        present.update(open_seq)
                        appended.extend(emit)
                    elif len(emit) == 1 and _into_appended(head, ln):
                        pass
                    else:
                        appended.extend(emit)
                    present.update(emit[:1]); present.add(orig)
            else:
                insert_before.setdefault(nxt[0], []).extend(open_seq + tuple(emit))
                present.update(open_seq + (orig,)); present.update(emit[:1])
            continue
        if not cand:
            # The section itself was dropped: re-emit its header with the
            # line — a fresh table there, so the re-open is valid. One minted
            # earlier in ``appended`` is joined in place instead.
            if _emit_open():
                present.update(open_seq)
                appended.extend(emit)
            elif len(emit) == 1 and _into_appended(h.strip(), ln):
                pass
            else:
                appended.extend(emit)
            present.update(emit[:1]); present.add(orig)
            continue
        # A plain table: the surviving section owns the setting — insert at
        # the section's end, before the next header line.
        if target is None:
            anchor = cand[-1]
        else:
            prevs = [c for c in cand if oi.get(after_lines[c], -1) <= target]
            anchor = prevs[-1] if prevs else cand[0]
        j = anchor + 1
        while (
            j < len(after_lines)
            and (after_lines[j] not in header_texts or in_string[j])
        ):
            j += 1
        insert_after.setdefault(j - 1, []).extend(emit)
        present.update(emit[:1])
        present.add(orig)
    drop_after: set[int] = set()
    if spans_emitted:
        # A fragment of a dropped span that survived stays verbatim at its own
        # position — the span's whole-value restore would print it twice. Drop
        # the stray copy only when its resolved ORIGINAL index sits inside that
        # span: a same-text line that was never part of the value is real
        # content and stays, whatever section it is in.
        for i, l in enumerate(after_lines):
            if in_string[i] or _SECTION_LIKE_RE.match(l):
                continue
            for oidx, eh, texts in spans_emitted:  # type: ignore[misc]
                if (l in texts and after_hdr[i] == eh
                        and cont_of.get(oi.get(l)) == oidx):  # type: ignore[arg-type]
                    drop_after.add(i)
                    break
    if insert_after or insert_before or drop_after:
        merged: list[str] = []
        for i, l in enumerate(after_lines):
            merged.extend(insert_before.get(i, ()))
            if i not in drop_after:
                merged.append(l)
            merged.extend(insert_after.get(i, ()))
    else:
        merged = list(after_lines)
    if last_real:
        # A kept ``[x.y]`` whose ``[[x]]`` parent was dropped parses as a
        # top-level table that collides with the real ``[[x]]`` array later —
        # mint the entry header the orphan block is missing.
        seen: set[str] = set()  # type: ignore[no-redef]
        inside_basic = inside_literal = False
        patched: list[str] = []
        appended_heads = {
            l.strip() for l in appended if _SECTION_LIKE_RE.match(l.strip())
        }
        _TAIL_KV_RE = re.compile(
            r'^\s*([A-Za-z0-9_.-]+|"[^"]+"|\'[^\']+\')\s*='
        )

        def _splice_tail(ap: str, sv: str, block: list[str]) -> None:
            """Place an orphan ``[x.y]`` block inside the LAST ``ap`` entry
            of ``appended`` — the entry it originally belonged to. When the
            entry already opens ``sv``, the moved members merge into it
            (a repeated key would redeclare it, so the surviving value
            wins); otherwise ``sv`` opens at the end. A dotted subtable
            attaches to the last ``[[x]]`` no matter which sections
            intervene, so the search for an existing ``sv`` scans to the
            end — string-aware, since a header-shaped line inside a
            ``\"\"\"`` value is content, not a boundary. Members are only
            filtered while the moved block is outside its own strings."""
            seq = appended
            ap_norm = ap.strip()
            last_ap = max(
                (i for i, l2 in enumerate(seq) if l2.strip() == ap_norm),
                default=None,
            )
            if last_ap is None:
                seq.extend([ap] + block)
                return
            sv_start: int | None = None
            sv_end: int | None = None
            mb = ml = False
            for k in range(last_ap + 1, len(seq)):
                l2 = seq[k]
                ins = mb or ml
                code = _delim_view(l2, ins)
                if not ins and _SECTION_LIKE_RE.match(l2.strip()):
                    if sv_start is None:
                        if l2.strip() == sv:
                            sv_start = k
                    else:
                        sv_end = k
                        break
                if not ml and _unescaped_triple_count(code, '"""') % 2:
                    mb = not mb
                if not mb and _unescaped_triple_count(code, "'''") % 2:
                    ml = not ml
            if sv_start is None:
                seq.extend(block)
                return
            if sv_end is None:
                sv_end = len(seq)
            keys: set[str] = set()
            for l2 in seq[sv_start + 1 : sv_end]:
                m = _TAIL_KV_RE.match(l2)
                if m:
                    keys.add(m.group(1).strip().strip("\"'"))
            # The surviving block already holds a key the orphan sets — the
            # orphan really sat under a DIFFERENT entry (``oi`` resolves
            # every ``ap`` to its last position, so an earlier entry's
            # subtable can look like the last one's). Merging would drop the
            # colliding setting; a fresh ``ap`` entry keeps it instead.
            for l2 in block[1:]:
                m2 = _TAIL_KV_RE.match(l2)
                if m2 and m2.group(1).strip().strip("\"'") in keys:
                    seq.extend([ap] + block)
                    return
            body: list[str] = []
            mb = ml = False
            drop_rest = False
            for l2 in block[1:]:
                ins = mb or ml
                code = _delim_view(l2, ins)
                if drop_rest:
                    if not ml and _unescaped_triple_count(code, '"""') % 2:
                        mb = not mb
                    if not mb and _unescaped_triple_count(code, "'''") % 2:
                        ml = not ml
                    if not (mb or ml):
                        drop_rest = False
                    continue
                m = _TAIL_KV_RE.match(l2) if not ins else None
                if m:
                    key = m.group(1).strip().strip("\"'")
                    if key in keys:
                        # Dropping a member that opens a multiline value
                        # must take its continuation lines too — a bare
                        # remainder would splice as stray text.
                        if not ml and _unescaped_triple_count(code, '"""') % 2:
                            mb = not mb
                            drop_rest = mb or ml
                        elif not mb and _unescaped_triple_count(code, "'''") % 2:
                            ml = not ml
                            drop_rest = mb or ml
                        continue
                    keys.add(key)
                body.append(l2)
                if not ml and _unescaped_triple_count(code, '"""') % 2:
                    mb = not mb
                if not mb and _unescaped_triple_count(code, "'''") % 2:
                    ml = not ml
            seq[sv_end:sv_end] = body

        def _track_strings(l: str) -> None:
            nonlocal inside_basic, inside_literal
            code = _delim_view(l, inside_basic or inside_literal)
            if not inside_literal and _unescaped_triple_count(code, '"""') % 2:
                inside_basic = not inside_basic
            if not inside_basic and _unescaped_triple_count(code, "'''") % 2:
                inside_literal = not inside_literal

        pending: str | None = None  # type: ignore[no-redef]
        pending_ap: str | None = None
        block: list[str] = []
        moves: list[tuple[str, str, list[str]]] = []
        patched_head: str | None = None
        for l in merged:
            sv = l.strip()
            in_s = inside_basic or inside_literal
            if pending is not None:
                if not in_s and _SECTION_LIKE_RE.match(sv):
                    moves.append((pending, pending_ap, block))  # type: ignore[arg-type]
                    pending = None
                    pending_ap = None
                    block = []
                else:
                    block.append(l)
                    _track_strings(l)
                    continue
            if not in_s and _SECTION_LIKE_RE.match(sv):
                seen.add(sv)
                if sv.startswith("[") and not sv.startswith("[[") and "." in sv:
                    ap = _array_parent(sv)
                    if ap is not None:
                            # The restore appends the LAST entry's lines: an
                            # orphan that followed the last ``[[x]]`` in the
                            # original joins it there. One that sat earlier
                            # mints its own entry in place — joining the tail
                            # would misattribute it to the later entry.
                            if ap.strip() in appended_heads and oi.get(
                                sv, -1
                            ) > oi.get(ap, -1):
                                # An immediately-preceding ``[[x]]`` with no
                                # members was minted only to scope this orphan
                                # (its real members all dropped). Once the
                                # orphan joins the appended entry that empty
                                # entry is dead weight — drop it.
                                if patched and patched[-1].strip() == ap.strip():
                                    patched.pop()
                                    patched_head = next(
                                        (
                                            p.strip()
                                            for p in reversed(patched)
                                            if _SECTION_LIKE_RE.match(p.strip())
                                        ),
                                        None,
                                    )
                                pending = sv  # type: ignore[assignment]
                                pending_ap = ap
                                block = [l]
                            else:
                                # Mint ``ap`` unless the section open right
                                # now is already inside its scope — ``ap``
                                # itself, or a dotted subtable of it: a
                                # sibling ``[x.a]`` keeps ``[x.b]`` in the
                                # same array entry, while a *seen* ``[[x]]``
                                # elsewhere belongs to a different entry and
                                # must not suppress the mint. Whitespace
                                # inside a header is insignificant
                                # (``[service . zone]`` == ``[service.zone]``),
                                # so compare the whitespace-stripped paths —
                                # a spaced sibling must read as the same
                                # scope.
                                ap_inner = re.sub(
                                    r"\s+", "", ap.lstrip("[").rstrip("]")
                                )
                                ph_inner = re.sub(
                                    r"\s+",
                                    "",
                                    (patched_head or "").lstrip("[").rstrip("]"),
                                )
                                same_scope = ph_inner == ap_inner or (
                                    patched_head is not None
                                    and ph_inner.startswith(ap_inner + ".")
                                )
                                if not same_scope:
                                    patched.append(ap)
                                    patched_head = ap
                if pending is not None:
                    continue
            patched.append(l)
            if not in_s and _SECTION_LIKE_RE.match(sv):
                patched_head = sv
            _track_strings(l)
        if pending is not None:
            moves.append((pending, pending_ap, block))  # type: ignore[arg-type]
        for sv2, ap2, blk in moves:
            _splice_tail(ap2, sv2, blk)
        merged = patched
    def _dedupe_sections(
        merged: list[str], appended: list[str]
    ) -> tuple[list[str], list[str]]:
        """Drop section re-declarations a restore minted.

        ``merged`` and ``appended`` form ONE document — an orphan ``[x.y]``
        at the tail binds to the last ``[[x]]`` of either half, so the
        pass must see both. TOML rejects a table declared twice under one
        array entry and a key assigned twice in one table; INI files
        never carry ``[[`` so the pass only engages on array-of-tables
        docs. Header- and key-shaped text inside a ``\"\"\"``/``\'\'\'``
        value is content, not structure — the scan tracks them."""
        _kv = re.compile(
            r'^\s*([A-Za-z0-9_.-]+|"[^"]+"|\'[^\']+\')\s*='
        )
        # Only dedupe headers the ORIGINAL document knew (``header_of`` /
        # ``last_real_norm`` vocab + their minted spellings), and only when
        # the spelling is a valid TOML table name — a ``[[see this page]]``
        # wiki link or a bare ``[1]`` array row must not engage the pass.
        _TOML_KEY_RE = re.compile(
            r"^(?:[A-Za-z0-9_-]+|\"[^\"]*\"|'[^']*')"
            r"(?:\s*\.\s*(?:[A-Za-z0-9_-]+|\"[^\"]*\"|'[^']*'))*$"
        )

        def _toml_named(raw: str) -> bool:
            inner = raw[2:-2] if raw.startswith("[[") else raw[1:-1]
            return bool(_TOML_KEY_RE.match(inner.strip()))

        vocab = {
            _norm_header(x.strip())
            for x in list(header_of.values()) + list(last_real_norm.values())
            if _toml_named(x.strip())
        }
        kept: list[tuple[str, int]] = []
        declared: set[str] = set()
        scope_keys: dict[str, set[str]] = {}
        cur_scope: str | None = None
        last_arr_norm: str | None = None
        entry = 0
        mb = ml = False
        tagged = [(l, 0) for l in merged] + [(l, 1) for l in appended]
        for l, side in tagged:
            ins = mb or ml
            code = _delim_view(l, ins)
            if not ins:
                t = l.strip()
                if _SECTION_LIKE_RE.match(t):
                    norm = _norm_header(t)
                    if norm not in vocab:
                        # Not a TOML table the pass knows (array rows like
                        # ``[1]``, wiki ``[[link]]``): append verbatim and
                        # close the dedupe scope — its following lines are
                        # content, not members of a real table.
                        cur_scope = None
                        kept.append((l, side))
                    elif t.startswith("[["):
                        entry += 1
                        last_arr_norm = norm
                        cur_scope = f"arr{entry}:{norm}"
                        scope_keys.setdefault(cur_scope, set())
                        kept.append((l, side))
                    else:
                        inner = norm[1:-1]
                        scope = (
                            f"arr{entry}:{norm}"
                            if (
                                last_arr_norm is not None
                                and inner.startswith(
                                    last_arr_norm[2:-2] + "."
                                )
                            )
                            else f"top:{norm}"
                        )
                        if scope in declared:
                            # A re-declaration: its members merge into the
                            # surviving block's scope; same keys drop below.
                            cur_scope = scope
                        else:
                            declared.add(scope)
                            scope_keys.setdefault(scope, set())
                            cur_scope = scope
                            kept.append((l, side))
                else:
                    m = _kv.match(l) if cur_scope is not None else None
                    if m:
                        raw_key = m.group(1).strip()
                        if raw_key[:1] in {'"', "'"}:
                            # A quoted key is literal: ``"a.b"`` and ``a.b``
                            # are DIFFERENT TOML keys.
                            key = raw_key
                        else:
                            # ``a . b`` and ``a.b`` name the same dotted key.
                            # ``\s{0,256}`` bounds the whitespace runs: unbounded
                            # ``\s*`` rescans per position on space-heavy keys.
                            key = re.sub(r"\s{0,256}\.\s{0,256}", ".", raw_key)
                        keys = scope_keys.setdefault(cur_scope, set())  # type: ignore[arg-type]
                        if key in keys:
                            l = None  # type: ignore[assignment]
                        else:
                            keys.add(key)
                    if l is not None:
                        kept.append((l, side))
            else:
                kept.append((l, side))
            if not ml and _unescaped_triple_count(code, '"""') % 2:
                mb = not mb
            if not mb and _unescaped_triple_count(code, "'''") % 2:
                ml = not ml
        return (
            [l for l, side in kept if side == 0],
            [l for l, side in kept if side == 1],
        )

    if any(l.strip().startswith("[[") for l in merged) or any(
        l.strip().startswith("[[") for l in appended
    ):
        merged, appended = _dedupe_sections(merged, appended)
    after = "\n".join(merged)
    return after + ("\n" + "\n".join(appended) if appended else "")
_RECORD_BOUNDARY_RE = re.compile(r"^\s*(?:TN:|SF:|end_of_record\b)")


def _multiline_flow_openers(before_lines: list[str] | None) -> frozenset[int]:
    """Line indices in ``before_lines`` that open a balanced multiline YAML flow
    collection (``[...]`` / ``{...}``). Restoring one of those opener lines on
    its own would leave an unclosed delimiter; unbalanced lines in plain logs
    (e.g. ``ERROR: [connection reset by peer``) are never suppressed."""
    if not before_lines:
        return frozenset()
    spans, unbalanced = _yaml_flow_spans(before_lines)
    if unbalanced:
        return frozenset()
    return frozenset(
        idx for idx, span in enumerate(spans) if span is not None and span[0] == idx
    )


def _restore_facts(protected: Any, after: str, before: str | None = None) -> str:
    """Append whole protected fact lines a stage deleted from ``after`` (the same mechanism
    ``_restore_fact_lines`` uses, taking the pre-computed protected set of the original text
    instead of re-detecting on a stage input). E6: protected error exemplars get the same
    treatment, independent of fact density. Missing lines go back in original line order:
    ``before`` is the text the exemplar indices are read from (the caller's original); without
    it exemplars keep their protection order, still deterministic."""
    err = _ERR_PROTECTED.get()
    out = _OUTCOME_PROTECTED.get()
    if not protected and not err and not out:
        return after
    kept = after.split("\n")
    before_lines = before.split("\n") if before is not None else None
    orig_index = {ln: i for i, ln in enumerate(before_lines)} if before_lines is not None else None
    # Most restore calls lose nothing. Defer the document-wide scope and
    # supersession analyses until an absent line survives the cheap presence
    # checks; on dense logs those analyses are the cost of the whole pass.
    pending = [
        (i, -1, ln, (_k, _v)) for i, _k, _v, ln in protected
        if ln != after and ln not in after
        and not _fact_variant_present(ln, kept, tuple(s for s in (_k, _v) if s))
    ]
    extra = list(err) + sorted(out.difference(err))
    index = orig_index or {}
    pending.extend(
        (index.get(ln, float("inf")), pos, ln, ())  # type: ignore[misc]
        for pos, ln in enumerate(extra)
        if ln != after and ln not in after
        and not _fact_variant_present(ln, kept)
    )
    if pending:
        orig_first_index = _first_line_index(before)
        bounded = _bounded_orig_index(kept, orig_index)
        scope_of = _document_scopes(before) if before is not None else None
        confirmed_scopes = _confirmed_settings_scopes([before]) if before is not None else None
        line_headers: dict[str, str] = {}
        scopes = _line_scopes(before, line_headers) if before is not None else None
        marked = _marked_lines(kept)
        # A record-boundary line (LCOV's TN:/SF:/end_of_record) is never restored
        # on its own in a record document: without its record body it opens a
        # corrupt record — the record adapters own keep/drop for those. The gate
        # only applies when the source actually carries LCOV records (detected by
        # its end_of_record terminator, not the diagnostic-shaped prefixes): a
        # test log line that merely starts "SF:" is an ordinary protected fact.
        # The terminator may sit behind a real carriage return — or behind the
        # JSON-escaped '\r' a tool payload only decodes after this check. The
        # escape leader only counts when ``before`` is a JSON-ish payload: a
        # pytest log printing the literal text '\rend_of_record' is not a
        # record document, and treating it as one would suppress the protected
        # 'SF:' facts the record gate exists to skip.
        _leader = (r"(?:[^\S\n]|\\[rnt])*" if (before or "").lstrip()[:1] in "[{\""
                   else r"[^\S\n]*")
        record_doc = bool(
            before
            and "end_of_record" in before
            and re.search(r"(?m)^" + _leader + r"end_of_record\b", before)
        )
        flow_openers = (
            _multiline_flow_openers(before_lines)
            if before_lines is not None and any("[" in ln or "{" in ln for _, _, ln, _ in pending)
            else frozenset()
        )
        missing = [
            (i, pos, _bound_fact_line(ln, must=must))
            for i, pos, ln, must in pending
            if not _fact_superseded_in(ln, marked, orig_index, scopes, bounded, scope_of, confirmed_scopes, orig_first_index)
            and not (record_doc and _RECORD_BOUNDARY_RE.match(ln))
            and i not in flow_openers
            and _restore_scope_represented(ln, scope_of, kept)
        ]
    else:
        line_headers = {}
        missing: list[Any] = []  # type: ignore[no-redef]
    return _restored_block(
        after,
        _missing_in_original_order(missing),
        line_headers,
        orig_index,
        before_lines,
    )
def _restore_scope_represented(ln: str, scope_of: Any, kept_lines: list[str]) -> bool:
    """A restore lands bare — or under its INI/TOML header — so a fact nested
    under YAML bullets/mappings whose ancestor chain is absent from
    the output would read as the wrong section's setting. Owner ruling:
    decline the restore rather than misattribute the fact."""
    bare = re.sub(r"^\s*[-*+]\s+", "", ln).strip()
    if scope_of is None or _ASSIGN_RE.match(bare) is None:
        return True
    entry = scope_of.get(ln)
    if not entry or len(entry) < 2 or not entry[1]:
        return True
    seq_prefix = _PROSE_SEQUENCE_PARENT + " "
    def _parent_ancestors(parents: Any, line: str | None = None) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        s_indent = (len(line) - len(line.lstrip(" \t"))) if line is not None else None
        s_norm = " ".join(line.strip().split())[:80] if line is not None else None
        for parent in parents:
            if isinstance(parent, str):
                p_indent: int | None = None
                label = parent
            elif len(parent) >= 2:
                p_indent = parent[0]
                label = parent[1]
            else:
                continue
            if not label or label.startswith("```"):
                continue
            if label.startswith(seq_prefix):
                seq_label = label[len(seq_prefix):]
                if s_norm is not None and seq_label == s_norm and (p_indent is None or p_indent == s_indent):
                    continue
                out.append(("seq", seq_label))
                continue
            if label.startswith("\x1f"):
                continue
            if label.startswith(("fn ", "cls ")):
                out.append(("code", label))
            else:
                out.append(("yaml", label))
        return out

    ancestors = _parent_ancestors(entry[1], ln)
    if not ancestors:
        return True

    def _matches(kind: str, want: str, kept_ln: str) -> bool:
        if kind == "seq":
            return " ".join(kept_ln.strip().split())[:80] == want
        if kind == "code":
            # Code scopes carry internal ``fn``/``cls`` labels, not the literal
            # ``def foo():``/``class Foo:`` line — the frame counts as represented
            # when a kept declaration normalizes to the same scope label.
            return _code_frame_label(kept_ln) == want
        stripped = kept_ln.strip()
        target = want + ":"
        return stripped == target or (
            stripped.startswith(target) and stripped[len(target):].lstrip().startswith("#")
        )

    pos = 0
    for kept_ln in kept_lines:
        if _matches(ancestors[pos][0], ancestors[pos][1], kept_ln):
            pos += 1
            if pos == len(ancestors):
                return True
    leaf_kind, leaf_want = ancestors[-1]
    if not any(_matches(leaf_kind, leaf_want, kept_ln) for kept_ln in kept_lines):
        return False
    if len(ancestors) == 1:
        return True
    # The leaf frame survived, but an outer ancestor was omitted. Accept it only
    # when the leaf frame uniquely identifies this ancestor chain in the document;
    # a shared leaf name under another parent (e.g. ``cluster_a/env`` vs
    # ``cluster_b/env``) is ambiguous and would misattribute the restored setting.
    for other_ln, other_entry in scope_of.items():
        if not other_entry or len(other_entry) < 2 or not other_entry[1]:
            continue
        other_anc = _parent_ancestors(other_entry[1], other_ln)
        if other_anc and other_anc[-1] == ancestors[-1] and other_anc != ancestors:
            return False
    return True
def _code_frame_label(line: str) -> str:
    """The ``fn``/``cls`` scope label a declaration line mints — the same
    normalization ``_document_scopes`` applies to code parents (it reads
    supersession's ``_FUNC_DEF_RE``, the edge already exists)."""
    fm = _FUNC_DEF_RE.match(line)
    if fm is None:
        return ""
    kw = " ".join(fm.group("kind").split())
    kind = "cls" if kw == "class" else "fn " + kw
    return kind + " " + fm.group("fn")
def _restore_fact_lines(before: str, after: str) -> str:
    """A destructive stage may not delete a protected fact line: any it lost goes back, verbatim,
    in original line order. A fact line that IS the whole input (a single-line JSON payload) is
    not restored — putting it back would undo the stage entirely."""
    if after is before or after == before:
        return after
    err = _ERR_PROTECTED.get()
    out = _OUTCOME_PROTECTED.get()
    protected = () if _FACT_OFF.get() else _protected_facts(before)
    if not protected and not err and not out:
        return after
    kept = after.split("\n")
    marked = _marked_lines(kept)
    extra = list(err) + sorted(out.difference(err))
    before_lines = before.split("\n")
    index = {ln: i for i, ln in enumerate(before_lines)}
    first_index = _first_line_index(before)
    bounded = _bounded_orig_index(kept, index)
    confirmed_scopes = _confirmed_settings_scopes([before])
    scope_of = _document_scopes(before, confirmed_scopes)
    line_headers: dict[str, str] = {}
    scopes = _line_scopes(before, line_headers)
    flow_openers = (
        _multiline_flow_openers(before_lines)
        if any("[" in ln or "{" in ln for _, _, _, ln in protected)
        or any("[" in ln or "{" in ln for ln in extra)
        else frozenset()
    )
    missing = [(i, -1, _bound_fact_line(ln, must=(_k, _v))) for i, _k, _v, ln in protected
               if ln != before and ln not in after
               and not _fact_superseded_in(ln, marked, index, scopes, bounded, scope_of, confirmed_scopes, first_index)
               and not _fact_variant_present(ln, kept, tuple(s for s in (_k, _v) if s))
               and i not in flow_openers
               and _restore_scope_represented(ln, scope_of, kept)]
    # E6: an error exemplar the stage saw in ``before`` and lost goes back too —
    # independent of fact density, same supersession guard, same original order.
    # E12: protected outcome lines get the same treatment.
    for pos, ln in enumerate(extra):
        if (ln in before and ln not in after
                and not _fact_superseded_in(ln, marked, index, scopes, bounded, scope_of, confirmed_scopes, first_index)
                and not _fact_variant_present(ln, kept)
                and index.get(ln, -1) not in flow_openers):
            missing.append((index.get(ln, float("inf")), pos, _bound_fact_line(ln)))  # type: ignore[arg-type]
    return _restored_block(
        after, _missing_in_original_order(missing), line_headers, index,
        before_lines,
    )
def _eq_assignment_line(ln: str) -> bool:
    """Bare ``k = v`` shape only: the ``=`` must precede any ``:`` so a
    colon record whose value happens to contain ``=`` (``LOG_LEVEL: info
    target=api``) is not mistaken for an assignment."""
    eq = ln.find("=")
    colon = ln.find(":")
    return eq >= 0 and (colon < 0 or eq < colon)
def _apply_fact_floor(*, compressed: str, facts: Any, query: str, budget_chars: int | None,
                      scored: Any = None, kept_ids: Any = None, min_savings_ratio: Any = None,
                      original_text: Any = None, adapter_info: Any = None,
                      non_evictable_lines: set[str] | None = None,
                      restored_indices: list[int] | None = None) -> str:
    """Floor in selection: protected fact lines the render left out are appended as whole original
    lines — at most ``_FACT_FLOOR_MAX_LINES`` lines and ``_FACT_FLOOR_RATIO`` of the extract's
    character budget (of the unprotected extract's length when there is no explicit budget).
    Overflow prefers lines whose key or value occurs in ``query``, then the newest.
    1.10.0 (S5, E5): the highest-priority missing line is kept even when it exceeds the character
    cap — a floor that can fit nothing on a near-empty extract protects nothing; the line and
    character caps still govern every further line.
    E13: when ``scored``/``kept_ids``/``min_savings_ratio``/``original_text`` are provided the floor
    displaces rather than inflates — a grow that would push the extract past the savings bound is
    paid for by evicting the lowest-scored rendered lines first, so a borderline extract keeps its
    verdict instead of amplifying a small restore into a fail-open. Marker/adaptor lines (render
    output that never was an original line) are never eviction candidates; when nothing evictable
    remains the append stands and the cost gate decides, exactly as before.
    ``non_evictable_lines`` names ANSI-stripped source rows whose exact byte
    provenance must survive for later line-ending restoration."""
    kept = compressed.split("\n")
    orig_index = {ln: i for i, ln in enumerate(original_text.split("\n"))} if original_text else None
    orig_first_index = _first_line_index(original_text)
    bounded = _bounded_orig_index(kept, orig_index)
    # A line already represented by a surviving exemplar of its template (a
    # "[×N]"/"[last]" marker carries the exemplar text) is not missing — the
    # floor's budget is for templates the extract left unrepresented, like the
    # preprocess restore's own coverage rule. Without it a run of sibling
    # instances each counts as missing and outranks the rare variant that has
    # no exemplar at all. The exception is the instance the outcome scan
    # designated: a line sitting beside a failure IS the evidence (the peer
    # that went stale, the record the error was about) — a generic sibling
    # exemplar does not cover that specific instance.
    kept_fps: set[str] = set()
    kept_by_fp: dict[str, list[str]] = {}
    for _ln in kept:
        _fp = _log_fingerprint(_COUNT_PREFIX_RE.sub("", _ln, count=1))
        if _fp:
            kept_fps.add(_fp)
            kept_by_fp.setdefault(_fp, []).append(_ln)

    def _pair_kept(f: Any) -> bool:
        """A kept line with the fact's fingerprint only covers it when the
        fact's own key=value survived — a bounded variant keeps the
        fingerprint while eliding the pair it exists to show."""
        fp = _log_fingerprint(f[3])
        if not fp or fp not in kept_fps or _ctx(f[0]):
            return False
        want = tuple(unicodedata.normalize("NFKD", s) for s in (f[1], f[2]) if s)
        return any(
            all(_span_present(unicodedata.normalize("NFKD", ln), s) for s in want)
            for ln in kept_by_fp[fp]
        )
    # Error positions in the ORIGINAL line list the fact indices are read from,
    # so an error the render kept still marks its neighbours as context — the
    # last success before a failure is the evidence whether or not the failure
    # itself was dropped.
    orig_err: set[int] = set()
    if original_text is not None:
        orig_lines = original_text.split("\n")
        orig_err = {
            i for i, ln in enumerate(orig_lines)
            if _OUTCOME_ERR_NEAR_RE.search(ln) or _OUTCOME_ANOMALY_RE.search(ln)
        }

    def _ctx(i: int) -> bool:
        return i - 1 in orig_err or i + 1 in orig_err or i + 2 in orig_err

    raw_terms = tuple(t for t in _extract_terms(query or "") if len(t) >= 3)
    hit_terms = tuple(t.casefold() for t in raw_terms)
    marked = _marked_lines(kept)
    # ``line_headers`` is restore metadata, but the floor returns before using
    # it when nothing is missing. ``scopes``/``confirmed_scopes`` feed the
    # supersession veto; ``scope_of`` also gates bare restores, so it is built
    # whenever marked lines exist or an assignment-shaped fact is absent.
    line_headers: dict[str, str] = {}
    scopes = _line_scopes(original_text, line_headers) if original_text and marked else None
    confirmed_scopes = (_confirmed_settings_scopes([original_text])
                        if original_text is not None and marked else None)
    needs_scope = bool(marked) or any(
        f[3] not in compressed
        and _ASSIGN_RE.match(re.sub(r"^\s*[-*+]\s+", "", f[3]).strip()) is not None
        for f in facts
    )
    scope_of = (_document_scopes(original_text, confirmed_scopes)
                if original_text is not None and needs_scope else None)
    # A stale assignment kept outright — the head of a document is kept without
    # scoring, so a ``k = v1`` at line 2 could sit beside the later ``k = v2``
    # that redefines it — gets the same veto a restore would: only original
    # lines are candidates (renderer markers are never in ``orig_index``), and
    # a supersession deletion is deliberate, so the stale line leaves the
    # output rather than shadowing its replacement.
    if orig_index is not None and "=" in compressed:
        # Only bare ``k = v`` lines: colon-shaped pairs (``LOG_LEVEL: debug``,
        # ``VERBOSE: …``) and colon records whose value carries an ``=`` are
        # records that legitimately repeat the same key across documents and
        # log rows — dropping them on a later same-key line reads a record
        # stream as a redefinition history. Lines inside ``"""``/``'''``
        # runs are documentation, never settings: they can neither go stale
        # nor veto. A repeated line is dropped only when it is the ORIGINAL's
        # single occurrence — ``orig_index`` keeps a duplicate's last index,
        # so a twin under another section would erase the still-live copy —
        # and never when the caller pinned it (a pinned drop cancels the
        # compaction via pin-loss fail-open).
        masked = _triple_quoted_lines(original_text or "")
        eligible = [ln for ln in kept if ln not in masked]
        superseding = [ln for ln in marked if ln not in masked]
        pinned_lines = _PINNED_LINES.get()
        orig_counts = collections.Counter(original_text.split("\n")) if original_text else {}
        # A line can only be superseded by a same-key peer: precount the
        # assignment keys once so candidates without one skip the scan.
        eq_counts: dict[str, int] = {}
        for ln in eligible:
            if _eq_assignment_line(ln):
                key = ln.split("=", 1)[0].strip().casefold()
                eq_counts[key] = eq_counts.get(key, 0) + 1
        stale = {
            ln for ln in eligible
            if _eq_assignment_line(ln)
            and (m := _ASSIGN_RE.match(ln)) is not None
            and not _comment_only_value(m)
            and _distinctive_key(m["key"], m["op"])
            and (" " not in m["key"] or ln[:m.start("op")].endswith((" ", "\t")))
            and eq_counts.get(ln.split("=", 1)[0].strip().casefold(), 0) > 1
            and ln in orig_index
            and orig_counts.get(ln, 0) == 1
            and ln not in pinned_lines  # type: ignore[comparison-overlap]
            and _fact_superseded_in(ln, superseding, orig_index, scopes, bounded, scope_of, confirmed_scopes, orig_first_index)
        }
        if stale:
            kept = [ln for ln in kept if ln not in stale]
            compressed = "\n".join(kept)
            marked = [o for o in marked if o not in stale]
    missing = [
        f for f in facts
        if f[3] not in compressed and not (marked and _fact_superseded_in(f[3], marked, orig_index, scopes, bounded, scope_of, confirmed_scopes, orig_first_index))
        and not _fact_variant_present(f[3], kept, tuple(s for s in (f[1], f[2]) if s))
        and not _pair_kept(f)
        and _restore_scope_represented(f[3], scope_of, kept)
    ]
    if not missing:
        return compressed
    # The ratio budget can fit nothing on a near-empty extract — a floor that
    # protects nothing protects no one. The absolute minimum keeps the budget
    # meaningful on a one-or-two-line extract without unbounding it. The base is
    # the ALLOWED extract size, not the achieved one: sizing the floor off a
    # render that under-filled its bound starves the protection exactly where
    # the extract under-delivered.
    floor_base = budget_chars
    if floor_base is None and original_text is not None and min_savings_ratio:
        floor_base = int(len(original_text) * (1.0 - float(min_savings_ratio)))
    cap = max(
        int(_FACT_FLOOR_RATIO * (floor_base or len(compressed))),
        _FLOOR_MIN_CHARS,
    )
    q = (query or "").casefold()

    mset = {f[0]: f for f in missing}
    # A template with a single missing instance is the rare variant the stream
    # exists to show (the one "{ getattr }" denial amid a hundred "{ write }");
    # siblings of a flooded template inter-change with each other, so they rank
    # behind it. Measured on the missing set, which is what the budget feeds.
    miss_fp_count: dict[str, int] = {}
    for f in missing:
        _fp = _log_fingerprint(f[3])
        if _fp:
            miss_fp_count[_fp] = miss_fp_count.get(_fp, 0) + 1
    def _rank(f: Any) -> tuple[Any, ...]:
        i, key, value, ln = f
        # Error-shaped lines and the rows they annotate rank first — an error
        # and the entry it suspends are the evidence pair; a bare summary or
        # tail row is lower priority than the record the error belongs to.
        err = _OUTCOME_ERR_NEAR_RE.search(ln)
        # The context convention is the row BEFORE the failure — a row sitting
        # after an error is just the next stream entry, not its evidence.
        adj_err = err is None and (
            any(
                j in mset and _OUTCOME_ERR_NEAR_RE.search(mset[j][3])
                for j in (i + 1, i + 2)
            )
            or _ctx(i)
        )
        fp = _log_fingerprint(ln)
        rare = bool(fp) and miss_fp_count.get(fp, 0) == 1  # type: ignore[arg-type]
        return (key.casefold() in q or value.casefold() in q, bool(err), adj_err, rare, i)

    chosen: list[Any] = []
    used = 0
    for f in sorted(missing, key=_rank, reverse=True):
        ln = f[3]
        # One restored exemplar stands for its template: once a sibling is
        # chosen the rest are covered — same rule the preprocess restore uses,
        # so the budget goes to templates that have no exemplar at all. A
        # designated error-adjacent instance is never covered by a sibling.
        fp = _log_fingerprint(ln)
        if fp and fp in kept_fps and not _ctx(f[0]):
            continue
        # Charge the BOUNDED render — the form actually appended — not the
        # original's length: an oversized fact that fits after windowing must
        # not be skipped by a cap it would never have broken.
        bound = _bound_fact_line(ln, hit_terms, raw_terms, must=(f[1], f[2]))
        if chosen and (len(chosen) >= _FACT_FLOOR_MAX_LINES or used + len(bound) + 1 > cap):
            continue
        chosen.append(f)
        used += len(bound) + 1
        if fp:
            kept_fps.add(fp)
    if not chosen:
        return compressed
    if restored_indices is not None:
        restored_indices.extend(f[0] for f in sorted(chosen, key=lambda f: f[0]))
    if original_text and not line_headers:
        _line_scopes(original_text, line_headers)
    # Each restored setting goes back inside its own section — mid-document
    # when the section survived, under a re-emitted header when it did not —
    # never bare at the end where it would read as the last section's value.
    bound_lines = [
        _bound_fact_line(f[3], hit_terms, raw_terms, must=(f[1], f[2]))
        for f in sorted(chosen, key=lambda f: f[0])
    ]
    out = _restored_block(
        compressed,
        bound_lines,
        line_headers,
        orig_index,
        original_text.split("\n") if original_text is not None else None,
    )
    if out == compressed:
        return compressed
    if scored is None or kept_ids is None or min_savings_ratio is None or original_text is None:
        return out
    head_tok = estimate_tokens(original_text) * (1.0 - float(min_savings_ratio))
    need_tok = estimate_tokens(out) - head_tok
    need_chr = len(out) - len(original_text) * (1.0 - float(min_savings_ratio)) if adapter_info is not None else 0.0
    # The floor pays for its own growth, never more: eviction covers the
    # appended size whether or not the bound already holds — protected lines
    # occupy the existing budget rather than inflating the extract. An extract
    # that already missed the bound still misses it when the candidates run
    # out: the verdict is unchanged.
    evict_budget = estimate_tokens(out) - estimate_tokens(compressed) + len(chosen)
    line_score: dict[str, float] = {}
    for b in scored:
        # Only lines from pure-score keeps are eviction candidates. A block
        # kept for a non-score reason — query hits, an error exemplar, a pin —
        # holds its lines for that reason regardless of its raw score (a
        # needle-hit block can score low and still be the answer).
        if b["id"] in kept_ids and not (
            b.get("entity_hits") or b.get("term_hits")
            or b.get("error_exemplar") or b.get("pinned")
        ):
            for ln in b["text"].split("\n"):
                prev = line_score.get(ln)
                if prev is None or b["score"] < prev:
                    line_score[ln] = b["score"]
    rendered = compressed.split("\n")
    pool_texts = {f[3] for f in facts}
    # A section header is never an eviction candidate: scoring ties break by
    # position, so the header of a low-scoring kept block evicts before its
    # own settings — orphaning them at the document root or under the wrong
    # table, which strict TOML parsers reject (a repeated key) or silently
    # mis-scope. Evicting a header's body lines is always the safer spend:
    # an emptied section still parses.
    header_texts = set((line_headers or {}).values())
    # Lines of a multiline string span are load-bearing as a set: the scan
    # evicts in position order inside a tied block, so it can stop mid-span —
    # a dropped opener strands its body as bare text and a bare closer, a
    # dropped closer leaves the opener unterminated and the rest of the
    # extract parses as string content. Either way strict TOML parsers reject
    # the extract, so no line of a span is a candidate on its own.
    span_texts: set[str] = set()
    if original_text is not None:
        in_basic = in_literal = False
        fence_marker: str | None = None
        for oln in original_text.split("\n"):
            in_s = in_basic or in_literal
            # Fenced code spans are load-bearing the same way: a dropped
            # opener strands bare code under a bare closer, presenting a
            # mutilated block as verbatim. A fence inside a string is
            # content, so string state wins; fences do not nest.
            probe = _GUTTER_RE.sub("", oln, count=1).strip()
            fm = re.match(r"(`{3,}|~{3,})", probe)
            fc = re.fullmatch(r"(`{3,}|~{3,})", probe)
            if in_s or fence_marker is not None:
                span_texts.add(oln)
            if fence_marker is not None:
                if (
                    fc is not None
                    and fc.group(0)[0] == fence_marker[0]
                    and len(fc.group(0)) >= len(fence_marker)
                ):
                    fence_marker = None
                continue
            if not in_s and fm is not None:
                span_texts.add(oln)
                fence_marker = fm.group(0)
                continue
            code = oln if in_s else _quote_aware_code_part(oln)
            if not in_literal and _unescaped_triple_count(code, '"""') % 2:
                if not in_basic:
                    span_texts.add(oln)
                in_basic = not in_basic
            if not in_basic and _unescaped_triple_count(code, "'''") % 2:
                if not in_literal:
                    span_texts.add(oln)
                in_literal = not in_literal
    cand = sorted(
        (
            i for i, ln in enumerate(rendered)
            if ln in line_score
            and ln not in pool_texts
            and ln not in header_texts
            and ln not in span_texts
            and not _OUTCOME_ERR_NEAR_RE.search(ln)
            and not _is_trust_risk_line(ln)
            and (
                non_evictable_lines is None
                or strip_ansi(ln) not in non_evictable_lines
            )
        ),
        key=lambda i: (line_score[rendered[i]], i),
    )
    drop: set[int] = set()
    spent = 0
    for i in cand:
        if spent >= evict_budget:
            break
        ln = rendered[i]
        drop.add(i)
        cost = estimate_tokens(ln) + 1
        spent += cost
        need_tok -= cost
        need_chr -= len(ln) + 1
    if drop:
        compressed = "\n".join(ln for i, ln in enumerate(rendered) if i not in drop)
        out = _restored_block(
            compressed,
            bound_lines,
            line_headers,
            orig_index,
            original_text.split("\n") if original_text is not None else None,
        )
    return out
