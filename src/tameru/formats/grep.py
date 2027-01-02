"""grep / rg adapter — strangler S4a relocation from agent_formats.

Byte-identical move: grouped by file, never a split pair.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from typing import Any

from .detectors import _AmbiguousGrepRow, _GREP_AMBIGUOUS, _grep_parse_lines, _grouped_grep_heading, _grouped_grep_parsed, _pathish, detect_grep_lines
from .diff import AdapterResult, GapMarker, _Matcher, _marker, _matcher_for, _plural

def _inlines(gap_marker: GapMarker | None, marker: str, dropped: str) -> bool:
    """v1.4.1: an opt-in caller marker (``InliningGapMarker``) that is not shorter
    than the text it would replace keeps that text instead."""
    return bool(getattr(gap_marker, "inline_short", False)) and len(marker) >= len(dropped)

@dataclass
class _GrepRec:
    kind: str  # "m" match | "c" context
    lineno: int
    text: str
    raw: str
    group: int  # `--` separator group

_GREP_DEFINITION_RE = re.compile(
    r"^\s*(?:export\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:class|def|function|func|fn|interface|struct|enum|trait|type|impl|module|const|let|var)\b"
)

_GREP_ASSIGNMENT_RE = re.compile(r"^\s*[A-Za-z_][\w.]*\s*(?::[^=]+)?=\s*")
_GREP_LINE_REF_CAP = 128
_GREP_PATH_LINE_REF_RE = re.compile(
    # ``{1,512}`` bounds the lazy ref scan: refs longer than that are not
    # meaningful file:line citations, and the bound keeps the scan linear on
    # delimiter runs (each ``(`` is also a valid lookbehind position).
    r"(?:(?<=^)|(?<=\s)|(?<=[(\"'`\[]))(?P<ref>[^\s'\"`]{1,512}?):"
    r"(?P<start>\d{1,10})(?:\s{0,8}(?:-|–|—)\s{0,8}L?(?P<end>\d{1,10}))?"
    r"(?::\d{1,10})?(?!\w)"
)
_GREP_WORD_LINE_REF_RE = re.compile(
    r"(?i)\blines?\s+(\d{1,10})(?:\s*(?:-|–|—|to)\s*L?(\d{1,10}))?(?!\w)"
)
_GREP_TOKEN_LINE_REF_RE = re.compile(
    r"(?:^|[\s(\"'`\[])L(\d{1,10})(?:\s*(?:-|–|—|to)\s*L?(\d{1,10}))?(?=\s|$|[,;!?\)\]\"'`]|\.(?=\s|$))"
)
# A basename with this shape is itself a line-token spelling (``L18``,
# ``L18-20``): it cannot suppress a standalone token, or ``L18 in
# src/target.py`` would lose its line request to an unrelated ``logs/L18``.
_GREP_OVER_WIDTH_LINE_REF_RE = re.compile(
    r"(?:(?<=^)|(?<=\s)|(?<=[(\"'`\[]))[^\s'\"`]+?:\d{11,}"
    r"|(?i:\blines?\s+\d{11,})"
    r"|(?:^|[\s(\"'`\[])L\d{11,}(?=\D|$)"
    r"|(?:^|[\s(\"'`\[])L\d{1,10}\s*(?:[-–—]|(?i:\bto\b))\s*L?\d{11,}"
    r"|(?i:\blines?\s+\d{1,10}\s*(?:[-–—]|to\b)\s*L?\d{11,})"
    r"|(?:(?<=^)|(?<=\s)|(?<=[(\"'`\[]))[^\s'\"`]+?:\d{1,10}\s*[-–—]\s*L?\d{11,}"
)

_GREP_DANGLING_LINE_REF_RE = re.compile(
    r"(?:^|[\s(\"'`\[])(?:L\d{1,10}|(?i:lines?\s+\d{1,10}))\s*(?:[-–—]|(?i:\bto\b))\s*(?!\s*L?\d)"
)

_GREP_UNBOUND_RANGE_RE = re.compile(
    r"(?:^|[\s(\"'`\[])L\d{1,10}\s*(?:[-–—]|(?i:\bto\b))\s*L?\d{1,10}"
    r"(?![\s\d,;!?\)\]\"\'`]|$|\.(?=\s|$))"
    r"|(?i:\blines?\s+\d{1,10}\s*(?:[-–—]|to\b)\s*L?\d{1,10})(?=[^\W\d])"
)

_GREP_MALFORMED_PATH_LINE_REF_RE = re.compile(
    r"(?:(?<=^)|(?<=\s)|(?<=[(\"'`\[]))[^\s'\"`]+?:"
    r"(?:"
    r"-\d"
    r"|\d+\.\d"
    # ``name:N.x``/``name:N.:``/``name:N.-`` keep the integer prefix the
    # same way ``N.5`` does: the dot is outside the line grammar, so a
    # glued non-digit follower (letter or punctuation, never space or
    # end — ``name:N.`` stays a valid sentence-period spelling) makes the
    # whole reference-shaped spelling decline. Each alternative sits at
    # the same spec position its ``.\d`` counterpart covers: start,
    # range end and ``:column``.
    r"|\d+\.(?=[^\s\d])"
    r"|\d{1,10}\s*[-–—]\s*L?\d{1,10}\.(?=[^\s\d])"
    r"|\d{1,10}:\d+\.(?=[^\s\d])"
    r"|\d+[^\W\d]"
    r"|\d{1,10}\s*[-–—]\s*(?!L?\d)"
    r"|\d{1,10}\s*[-–—]\s*L?\d{1,10}[^\W\d]"
    r"|\d{1,10}\s*[-–—]\s*L?\d{1,10}\.\d"
    r"|\d{1,10}\s*[-–—]\s*L?\d{1,10}\s*[-–—]"
    r"|\d{1,10}:\d+[^\W\d]"
    r"|\d{1,10}:\d+\.\d"
    r"|\d{1,10}:(?!\d)"
    # The same ``:column`` guard after a bound range: ``:3-8:``, ``:3-8::``,
    # ``:3-8:to`` and ``:3-8:-`` leave a colon whose column never arrives or
    # is not numeric, so the parser's optional column group skips it and the
    # range binds while the tail stays behind as content. A digit after the
    # colon is the only valid column start, so ``(?!\d)`` is the whole test.
    r"|\d{1,10}(?:\s*[-–—]\s*L?\d{1,10})?:(?!\d)"
    # ``:column`` must end the numeric spec: ANY range separator or a
    # second colon after it is malformed — ``:101:3-``, ``:101:3--5``,
    # ``:101:3~`` and ``:101:3 to`` are the same incomplete-shape class
    # as ``:101:3-5`` and ``:101:3:5``, not a column plus tail digits
    # the selector could still claim. No digit follower is required:
    # an endpoint that never arrives leaves the same ambiguous
    # partial binding.
    r"|\d{1,10}(?:\s*[-–—]\s*L?\d{1,10})?:\d{1,10}\s*[-–—:]"
    # ``..``/``~``/prose ``to`` read as ranges the grammar cannot
    # bind: without the guard the parser keeps one endpoint and the
    # other stays behind as unrelated content digits. The separator
    # needs no digit follower — ``100..``, ``100~`` and ``100 to``
    # are equally unbound incomplete spellings.
    r"|\d{1,10}(?:\s*[-–—]\s*L?\d{1,10})?(?::\d{1,10})?\s*\.\."
    r"|\d{1,10}(?:\s*[-–—]\s*L?\d{1,10})?(?::\d{1,10})?\s*~"
    r"|\d{1,10}(?:\s*[-–—]\s*L?\d{1,10})?(?::\d{1,10})?\s+(?i:to)\b"
    r")"
)

_GREP_MALFORMED_TOKEN_LINE_REF_RE = re.compile(
    r"(?:"
    r"(?:^|[\s(\"'`\[])L\s*[-–—]\s*\d"
    r"|(?:^|[\s(\"'`\[])L\d{1,10}\.\d"
    r"|(?:^|[\s(\"'`\[])L\d{1,10}(?!to\s*\d)[^\W\d]"
    r"|\b(?i:lines?\s+[-–—]\s*\d)"
    r"|\b(?i:lines?\s+\d{1,10}\.\d)"
    r"|\b(?i:lines?\s+\d{1,10}(?!to\s*\d)[^\W\d])"
    r"|\b(?i:lines?\s+\d{1,10}\s*(?:[-–—]|to\b)\s*L?\d{1,10}\.\d)"
    # ``N.x``/``N.:``/``N.-`` after ``lines`` keep the integer prefix the
    # same way ``N.5`` does: a dot with a glued non-digit, non-space
    # follower is outside the word grammar. Space or end after the dot
    # stays valid. The ``L`` token grammar gets no such alternative:
    # ``L101.x`` is filename-shaped (``L100.py``), which the parser
    # deliberately neither binds nor declines.
    r"|\b(?i:lines?\s+\d{1,10}(?:\s*(?:[-–—]|to\b)\s*L?\d{1,10})?\.(?=[^\s\d]))"
    r"|\b(?i:lines?\s+\d{1,10}\s*[-–—]\s*L?\d{1,10}\s*[-–—])"
    # ``..``/``~`` are range-shaped but not separators in these
    # grammars: ``lines 100..102`` used to bind ``100`` while ``102``
    # stayed behind as a content selector, and ``lines 100~`` /
    # ``L100~`` kept the bare endpoint with the tilde tail outside the
    # masked span. The optional spec groups cover the same position
    # after a bound range, and no digit follower is required — an
    # endpoint that never arrives is the same unbound spelling.
    r"|\b(?i:lines?\s+\d{1,10}(?:\s*(?:[-–—]|to\b)\s*L?\d{1,10})?\s*\.\.)"
    r"|\b(?i:lines?\s+\d{1,10}(?:\s*(?:[-–—]|to\b)\s*L?\d{1,10})?\s*~)"
    r"|(?:^|[\s(\"'`\[])L\d{1,10}(?::\d{1,10})?(?:\s*(?:[-–—]|(?i:\bto\b))\s*L?\d{1,10})?\s*\.\."
    r"|(?:^|[\s(\"'`\[])L\d{1,10}(?::\d{1,10})?(?:\s*(?:[-–—]|(?i:\bto\b))\s*L?\d{1,10})?\s*~"
    r")"
)


_GREP_TOKEN_SHAPED_NAME_RE = re.compile(r"L\d{1,10}(?:(?:[-–—]|to)\d{1,10})?")


def _grep_path_alias_matches(reference: str, path: str) -> bool:
    # ``_grep_separator_normalize`` treats ``,`` and ``;`` as the same query
    # separator, so an alias spelled with either one names the same file:
    # fold them before comparing or a ``Makefile;release`` reference can
    # never resolve a ``src/Makefile,release`` path.
    ref = reference.strip("'\"`(),;[]<>").casefold().replace(";", ",")
    candidate = path.casefold().replace(";", ",")
    # An exact match names the file even when the name itself contains
    # spaces (``src/my jobs,L18``); the whitespace guard below rejects
    # prose references, which can never equal a whole path.
    if ref and ref == candidate:
        return True
    # A spaced reference is prose (``show line 90 in ./src/x.py``), not a
    # bare file-name alias: its trailing ``/src/x.py`` must not swallow the
    # line request the prose carries.
    return (
        bool(ref)
        and not any(ch.isspace() for ch in ref)
        and (
            candidate.endswith("/" + ref)
            or candidate.endswith("\\" + ref)
            or ref.endswith("/" + candidate)
            or ref.endswith("\\" + candidate)
        )
    )


def _grouped_grep_headings(text: str) -> list[str]:
    """The paths heading each group of a path-grouped grep extract."""
    headings: list[str] = []
    for line in text.splitlines():
        if not line.strip() or line[:1].isspace() or line.endswith(":"):
            continue
        heading = _grouped_grep_heading(line)
        if heading is not None:
            headings.append(heading[0])
    return headings


def _grep_query_declares_output(
    text: str, reference_query_text: str, query_text: str
) -> bool:
    """An extensionless ``NAME:line`` reference (``Makefile:73``) still
    declares grep output when the name resolves to exactly one grouped
    heading — ``src/Makefile`` heads the rows the query asks for. The
    spelling alone is not path-shaped (``HTTP:404`` must not declare), so
    the evidence is the output's own headings, matched with the same alias
    rule the row selection uses; ambiguous or absent aliases declare
    nothing.

    ``query_text`` is the unnormalized spelling: its references keep real
    separators, so ``src/Makefile,release:23`` names one comma-containing
    filename instead of the ``release`` fragment normalization leaves.
    Raw references declare through the same unique-heading resolution, so
    ``status.yaml,HTTP:404`` still cannot invent a file reference."""
    refs = [
        match.group("ref")
        for match in _GREP_PATH_LINE_REF_RE.finditer(reference_query_text)
        if not _pathish(match.group("ref"))
    ]
    refs.extend(
        match.group("ref")
        for match in _GREP_PATH_LINE_REF_RE.finditer(query_text)
    )
    if not refs:
        return False
    headings: list[str] = []
    for line in text.splitlines():
        if not line.strip() or line[:1].isspace() or line.endswith(":"):
            continue
        heading = _grouped_grep_heading(line)
        if heading is not None:
            headings.append(heading[0])
    for ref in refs:
        exact = [h for h in headings if h == ref]
        candidates = exact or [
            h for h in headings if _grep_path_alias_matches(ref, h)
        ]
        if len(candidates) == 1:
            return True
    return False


def _grep_path_ref_declares(text: str, ref: str) -> bool:
    """A ``path:line`` reference declares grep output when the path is
    plausible — and, when the raw spelling carries a comma or semicolon
    the path regex could only have absorbed from an earlier keyword
    (``status.yaml,HTTP:404``), when that spelling resolves to a grouped
    heading in the input. Separator normalization splits tight reference
    lists but also splits a comma inside a real filename, so the raw-only
    spelling needs the output's own evidence."""
    if not _pathish(ref):
        return False
    if "," not in ref and ";" not in ref:
        return True
    headings = _grouped_grep_headings(text)
    return any(
        heading == ref or _grep_path_alias_matches(ref, heading)
        for heading in headings
    )


def _grep_line_ref_query_spellings(query: str) -> list[str]:
    """Raw spellings of every line-reference mention in ``query`` — bound,
    unbound and malformed — expanded to whitespace-token boundaries.

    ``_prune_query`` carries these through verbatim: term pruning rewrites
    a long query into space-joined terms and would otherwise destroy the
    ``path:line``/``lines N``/``L N`` structure the adapter's selection,
    caps and fail-open guards are keyed on, making the hardening depend
    on query length rather than the safety of the reference itself."""
    if not query:
        return []
    normalized, raw_to_norm = _separator_normalized_query(query)
    spans: list[tuple[int, int]] = []
    for pattern in (
        _GREP_PATH_LINE_REF_RE,
        _GREP_WORD_LINE_REF_RE,
        _GREP_TOKEN_LINE_REF_RE,
        _GREP_DANGLING_LINE_REF_RE,
        _GREP_UNBOUND_RANGE_RE,
        _GREP_OVER_WIDTH_LINE_REF_RE,
        _GREP_MALFORMED_PATH_LINE_REF_RE,
        _GREP_MALFORMED_TOKEN_LINE_REF_RE,
    ):
        spans.extend(match.span() for match in pattern.finditer(normalized))
    if not spans:
        return []
    # Whitespace positions in the raw query, computed once: each matched
    # span widens to the whitespace-token boundaries around its raw
    # offsets. A compact comma-separated reference list has no whitespace
    # between references, so walking those boundaries per span would
    # rescan the whole list for every reference — quadratic in the
    # reference count inside ``_prune_query``, before the too-many
    # references fail-open can engage.
    spaces = [i for i, char in enumerate(query) if char.isspace()]
    raw_spans: list[tuple[int, int]] = []
    for norm_start, norm_end in spans:
        lo_raw = bisect.bisect_left(raw_to_norm, norm_start)
        hi_raw = bisect.bisect_left(raw_to_norm, norm_end)
        left = bisect.bisect_left(spaces, lo_raw)
        lo = spaces[left - 1] + 1 if left else 0
        right = bisect.bisect_left(spaces, hi_raw)
        hi = spaces[right] if right < len(spaces) else len(query)
        raw_spans.append((lo, hi))
    raw_spans.sort()
    merged: list[tuple[int, int]] = []
    for lo, hi in raw_spans:
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    seen: set[str] = set()
    spellings: list[str] = []
    for lo, hi in merged:
        spelling = query[lo:hi]
        if spelling not in seen:
            seen.add(spelling)
            spellings.append(spelling)
    return spellings


def _separator_normalized_query(query: str) -> tuple[str, list[int]]:
    """The separator-normalized query spelling plus a raw-to-normalized
    offset map.

    Normalization inserts one space after every ``,`` and ``;`` so a tight
    reference list (``a.py:1,b.py:2``) parses like the spaced form.
    ``raw_to_norm[i]`` is the normalized offset of raw char ``i``; an
    inserted space simply has no raw index. The map lets the raw-first
    line-reference scan express its resolved spans in normalized
    coordinates so separator-split fragments it already covers cannot
    bind a second, wrong file."""
    chars: list[str] = []
    raw_to_norm: list[int] = []
    for raw_index, ch in enumerate(query):
        raw_to_norm.append(len(chars))
        chars.append(ch)
        if ch in ",;":
            chars.append(" ")
    return "".join(chars), raw_to_norm


def adapt_grep_lines(
    text: str,
    query: str,
    *,
    gap_marker: GapMarker | None = None,
    per_file_cap: int = 8,
    protected_lines: tuple[str, ...] = (),
    declared_grep: bool = False,
) -> AdapterResult | None:
    """Regroup grep/rg output by file: ``path  (N matches)`` then
    ``  L<line>: <text>`` for the kept matches. Matches that mention the query
    are kept; a file with none keeps its first ``per_file_cap`` in ordinary
    grep rows. In input already grouped by path, a file with no hit is omitted
    once another file hits: its orientation sample cannot justify hiding the
    hit's source path. One marker per
    run of omitted matches. With no query the regroup is lossless whenever it
    is shorter than the input (otherwise the per-file cap applies).

    When the query is saturated (it hits >=80% of all matches and there are
    more than ``2 * per_file_cap`` matches), keep per file definition lines,
    lines hitting the remaining query words, and the first occurrence of each
    distinct match text (capped at ``per_file_cap`` new distinct lines).
    ``protected_lines`` are caller-supplied rows whose match or context bodies
    must survive selection (the engine uses them for protected error exemplars).
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    # Explicit grep evidence for the diagnostic lookahead: a declared
    # format hint, or a query that names a file:line / line range — the
    # caller is asking for located rows, so bare ``N:`` rows behind a
    # diagnostic corroborate instead of falling to generic scoring.
    query_text = query or ""
    reference_query_text, raw_to_norm = _separator_normalized_query(query_text)
    if not declared_grep:
        # A ``WORD:123`` status reference (``HTTP:404``) is not a located
        # row request: only a plausible file path — or an extensionless
        # name that resolves to exactly one grouped heading — declares
        # grep output. The scan reads the separator-normalized query so
        # ``HTTP:404,src/core.py:20`` binds the same refs as the spaced
        # form.
        declared_grep = (
            any(
                pattern.search(reference_query_text)
                for pattern in (
                    _GREP_WORD_LINE_REF_RE,
                    _GREP_TOKEN_LINE_REF_RE,
                )
            )
            or any(
                _pathish(match.group("ref"))
                for match in _GREP_PATH_LINE_REF_RE.finditer(reference_query_text)
            )
            or _grep_query_declares_output(text, reference_query_text, query_text)
        )
    grouped_meta: dict[str, Any] = {}
    grouped_parsed = _grouped_grep_parsed(
        text, grouped_meta, declared_grep=declared_grep
    )
    if grouped_parsed is None and grouped_meta.get("diagnostic"):
        return AdapterResult(
            "grep", text, reason="grouped diagnostics; unchanged", preserve_input=True
        )
    if not detect_grep_lines(text):
        return None
    if type(per_file_cap) is not int or per_file_cap < 1:
        return AdapterResult("grep", text, reason="invalid per-file cap; unchanged")
    per_file: dict[str, list[_GrepRec]] = {}
    other: list[str] = []
    ambiguous: list[str] = []
    group = 0
    grouped = [(line, raw) for line, raw, _ in grouped_parsed] if grouped_parsed is not None else None
    rows = [line for line, _, _ in grouped_parsed] if grouped_parsed is not None else [raw for raw in text.split("\n") if raw.strip()]
    original_rows = [raw for _, raw, _ in grouped_parsed] if grouped_parsed is not None else rows
    grouped_path = None
    grouped_lineno = 0
    parsed_rows: list[tuple[str, str, int, str] | _AmbiguousGrepRow | None]
    if grouped_parsed is not None:
        parsed_rows = [parse for _, _, parse in grouped_parsed]
    else:
        parsed_rows = _grep_parse_lines(rows)
    for index, parsed in enumerate(parsed_rows):
        raw = rows[index]
        original_raw = original_rows[index]
        if raw == "--":
            group += 1
            continue
        if parsed is _GREP_AMBIGUOUS or isinstance(parsed, _AmbiguousGrepRow):
            ambiguous.append(raw)
            continue
        if parsed is None:
            other.append(raw)
            continue
        kind, path, lineno, body = parsed
        rec_group = group
        if grouped is not None:
            # Canonical grouped output has no `--` separators. Adjacent source
            # lines are the only context-window evidence left; a gap (or a new
            # heading) starts a new window so context cannot cross it.
            if path != grouped_path or lineno <= grouped_lineno or lineno > grouped_lineno + 1:
                group += 1
            grouped_path = path
            grouped_lineno = lineno
            rec_group = group
        per_file.setdefault(path, []).append(_GrepRec(kind, lineno, body, original_raw, rec_group))
    if ambiguous:
        # Rows the evidence pass could not resolve to one source location
        # defy safe selection: a generic keep-set could drop the exact row
        # the query named, so preserve the input verbatim.
        return AdapterResult("grep", text, reason="unparsed lines; unchanged", preserve_input=True)
    if not per_file:
        return None
    # Prior omissions a grouped input already claimed: per file the declared
    # heading total, the parsed omission sum and the raw ``[…] … omitted …]``
    # marker lines, plus the marker lines no group owned. Re-rendering carries
    # them forward so a second compaction neither shrinks ``(N matches)`` below
    # what grep reported nor drops the omission claims themselves.
    prior_groups: dict[str, tuple[int | None, int, bool, list[tuple[int, str]]]] = {}
    prior_cross: list[tuple[int, str]] = []
    if grouped is not None:
        _prior_meta = grouped_meta.get("groups", ())
        _prior_paths = [entry[0] for entry in _prior_meta]
        if len(_prior_paths) != len(set(_prior_paths)):
            # Two headings for one path would merge their rows under the
            # last heading's totals and markers, and separate searches can
            # overlap so summing totals would lie. Fail open verbatim.
            return AdapterResult(
                "grep", text, reason="repeated file headings; unchanged", preserve_input=True
            )
        for _path, _declared, _omitted, _unparsed, _markers in _prior_meta:
            prior_groups[_path] = (_declared, _omitted, _unparsed, _markers)
        prior_cross = list(grouped_meta.get("cross", ()))
    matcher = _matcher_for(query)
    line_refs: dict[str, list[tuple[int, int]]] = {}
    # Normalized-coordinate spans of line numbers claimed as ``path:line``
    # or ``lines N`` requests. Once claimed, a number is structural — it
    # must not also act as a content selector hitting unrelated rows.
    claimed_spans: list[tuple[int, int]] = []
    # The cap counts distinct ``(path, first, last)`` bindings, not raw
    # mentions: ``f.py:1`` repeated is one request, while genuinely
    # distinct references past the cap decline the input rather than
    # silently leaving later endpoints unmasked as content selectors.
    bound_line_refs: set[tuple[str, int, int]] = set()
    selector_query = query or ""

    def add_line_ref(path: str, start: str, end: str | None) -> None:
        first = int(start)
        last = int(end) if end is not None else first
        if first <= last:
            line_refs.setdefault(path, []).append((first, last))

    def line_ref_paths(reference: str) -> list[str] | None:
        # Exact path equality settles the reference before any alias guess:
        # `src/auth.py` is `src/auth.py` even when `nested/src/auth.py` is
        # also present. Suffix/normalized aliases count only when they
        # identify a single file — several candidates are ambiguous, not a
        # reason to hand the line request to the wrong file.
        ref = reference.strip("'\"`(),;[]<>")
        exact = [path for path in per_file if path == ref]
        if exact:
            return exact
        aliased = [
            path for path in per_file if _grep_path_alias_matches(reference, path)
        ]
        return aliased if len(aliased) == 1 else (None if aliased else [])

    filename_spans: set[tuple[int, int]] = set()
    # Normalized-coordinate positions a raw-spelled reference already
    # claimed. The normalized scan asks only whether a candidate mention
    # overlaps a claimed position, so a position set answers in
    # O(mention width) where a growing span list cost O(mentions²).
    covered_norm_positions: set[int] = set()
    if "," in query_text or ";" in query_text:
        # A comma or semicolon inside a real filename (``src/Makefile,
        # release``) is part of the reference, not a list separator:
        # resolve the raw spelling first so the full filename reaches
        # ``line_ref_paths``, then keep separator-split fragments it
        # already covers from binding a second, wrong file. Covered
        # spans are tracked in normalized coordinates.
        for match in _GREP_PATH_LINE_REF_RE.finditer(query_text):
            matched_paths = line_ref_paths(match.group("ref"))
            if matched_paths is None:
                if not _pathish(match.group("ref")):
                    continue
                return AdapterResult(
                    "grep", text, reason="ambiguous line reference; unchanged",
                    preserve_input=True)
            if not matched_paths:
                continue
            filename_spans.add(
                (
                    raw_to_norm[match.start("ref")],
                    raw_to_norm[match.end("ref") - 1] + 1,
                )
            )
            covered_norm_positions.update(
                range(
                    raw_to_norm[match.start()],
                    raw_to_norm[match.end() - 1] + 1,
                )
            )
            end = match.group("end")
            if end is not None and int(end) < int(match.group("start")):
                # A descending range binds nothing: declining keeps every
                # row instead of letting the filename fallback drop both
                # endpoints the query named.
                return AdapterResult(
                    "grep", text, reason="reversed line range; unchanged",
                    preserve_input=True)
            binding = (
                matched_paths[0],
                int(match.group("start")),
                int(match.group("end"))
                if match.group("end") is not None
                else int(match.group("start")),
            )
            if binding not in bound_line_refs:
                if len(bound_line_refs) >= _GREP_LINE_REF_CAP:
                    return AdapterResult(
                        "grep", text,
                        reason="too many line references; unchanged",
                        preserve_input=True)
                bound_line_refs.add(binding)
                # One stored range per distinct binding: repeated
                # mentions still claim their spans below, but a
                # duplicate range per mention would multiply the
                # per-row ``any()`` walk in ``line_ref_hit``.
                add_line_ref(
                    matched_paths[0], match.group("start"),
                    match.group("end"))
            claimed_spans.append(
                (
                    raw_to_norm[match.start("start") - 1],
                    raw_to_norm[match.end() - 1] + 1,
                )
            )
    for match in _GREP_PATH_LINE_REF_RE.finditer(reference_query_text):
        if any(
            pos in covered_norm_positions
            for pos in range(match.start(), match.end())
        ):
            continue
        reference = match.group("ref")
        matched_paths = line_ref_paths(reference)
        if matched_paths is None:
            if not _pathish(reference):
                continue
            return AdapterResult(
                "grep", text, reason="ambiguous line reference; unchanged",
                preserve_input=True)
        if not matched_paths:
            if not _pathish(reference):
                # Non-path tokens that merely look like ``word:number``
                # (``HTTP:404``, ``localhost:8080``, ``12:30``, ``port:443``)
                # are ordinary query text: an unmatched non-path mention
                # must neither decline the whole input nor abort binding of
                # a later real path reference. A non-path name that resolves
                # to exactly one grouped heading already bound above.
                continue
            # An explicit ``path:line`` reference that resolves to no
            # grouped file — absent, or answered by several aliases — is
            # not evidence for selecting same-numbered rows elsewhere:
            # the line number must not degrade to a generic text
            # selector. Preserve the input like the unparseable
            # reference paths do.
            return AdapterResult(
                "grep", text, reason="unmatched line reference; unchanged",
                preserve_input=True)
        filename_spans.add(match.span("ref"))
        end = match.group("end")
        if end is not None and int(end) < int(match.group("start")):
            # A descending range binds nothing: declining keeps every
            # row instead of letting the filename fallback drop both
            # endpoints the query named.
            return AdapterResult(
                "grep", text, reason="reversed line range; unchanged",
                preserve_input=True)
        binding = (
            matched_paths[0],
            int(match.group("start")),
            int(match.group("end"))
            if match.group("end") is not None
            else int(match.group("start")),
        )
        if binding not in bound_line_refs:
            if len(bound_line_refs) >= _GREP_LINE_REF_CAP:
                return AdapterResult(
                    "grep", text,
                    reason="too many line references; unchanged",
                    preserve_input=True)
            bound_line_refs.add(binding)
            add_line_ref(matched_paths[0], match.group("start"), match.group("end"))
        claimed_spans.append((match.start("start") - 1, match.end()))

    path_hits = [path for path in per_file if matcher.hit(path)]
    # A path named in prose (``inspect src/foo[L18].py``) is a filename
    # span too: an ``L<N>`` token inside it belongs to the name, not to
    # a line request. Match the full path in either separator spelling
    # and the basename, bounded by path characters so ``my-foo.py``
    # cannot impersonate ``foo.py``.
    for path in path_hits:
        # Full-path spellings always mask tokens inside them. A basename
        # that is itself a line-token shape (``L18``) must not suppress a
        # standalone token — ``L18 in src/target.py`` names a line, while
        # ``logs/L18`` still masks it through the full-path spelling.
        spellings = {
            path,
            path.replace("/", "\\"),
        }
        spellings.update(
            s
            for s in {path.rsplit("/", 1)[-1], path.rsplit("\\", 1)[-1]}
            if s and not _GREP_TOKEN_SHAPED_NAME_RE.fullmatch(s)
        )
        for spelling in spellings:
            if not spelling:
                continue
            # Separator normalization inserts a space after each ``,``/``;``
            # before this scan runs, so a punctuation-bearing filename only
            # matches in its normalized spelling — ``src/jobs,L18`` arrives
            # as ``src/jobs, L18``.
            for variant in dict.fromkeys(
                (spelling, re.sub(r"([,;])", r"\1 ", spelling))
            ):
                span_re = re.compile(
                    r"(?<![\w./\\-])" + re.escape(variant) + r"(?![\w.\\/-])"
                )
                filename_spans.update(
                    m.span() for m in span_re.finditer(reference_query_text)
                )

    # The unbound token scan only asks whether a ``lines N``/``L N`` digit
    # span sits inside a filename span. Expand the spans to covered
    # positions once so each mention costs its own width instead of a
    # walk of every filename span — repeated path spellings would
    # otherwise multiply the scan past the cap's resource bound.
    covered_positions: set[int] = set()
    for span_start, span_end in filename_spans:
        covered_positions.update(range(span_start, span_end))

    unbound_refs: list[tuple[int, int]] = []
    unbound_spans: list[tuple[int, int]] = []
    unbound_seen: set[tuple[int, int]] = set()
    for pattern in (_GREP_WORD_LINE_REF_RE, _GREP_TOKEN_LINE_REF_RE):
        # Same separator normalization as the path-bound scan: ``TARGET,L18``
        # and ``TARGET, L18`` must bind the same requested row. A token
        # inside a recognized filename span is part of the name, not a
        # second line request.
        for match in pattern.finditer(reference_query_text):
            if all(
                pos in covered_positions
                for pos in range(match.start(1), match.end())
            ):
                continue
            first = int(match.group(1))
            last = int(match.group(2)) if match.group(2) is not None else first
            if last < first:
                # Same terminal path as the dangling-reference guard: a
                # descending range cannot bind, so preserve the input
                # rather than silently dropping both endpoints.
                return AdapterResult(
                    "grep", text, reason="reversed line range; unchanged",
                    preserve_input=True)
            unbound_spans.append(match.span())
            if (first, last) not in unbound_seen:
                if len(unbound_seen) >= _GREP_LINE_REF_CAP:
                    return AdapterResult(
                        "grep", text,
                        reason="too many line references; unchanged",
                        preserve_input=True)
                unbound_seen.add((first, last))
                unbound_refs.append((first, last))
    if unbound_refs:
        # Selector extraction splits an alias at its own comma/semicolon
        # (``Makefile,release`` never becomes a selector), so the generic
        # matcher cannot see an explicit file reference the query still
        # carries. Resolve each whitespace-separated reference token with
        # the same exact-then-unique-alias rule ``path:line`` references
        # use; an alias several files answer is ambiguity evidence, not
        # silence.
        ambiguous_alias = False
        for token in query_text.split():
            reference = token.strip("'\"`(),;[]<>")
            if not reference:
                continue
            exact = [path for path in per_file if path == reference]
            candidates = exact or [
                path for path in per_file if _grep_path_alias_matches(token, path)
            ]
            if len(candidates) == 1:
                if candidates[0] not in path_hits:
                    path_hits.append(candidates[0])
            elif len(candidates) > 1:
                ambiguous_alias = True
        if ambiguous_alias or len(path_hits) > 1:
            return AdapterResult(
                "grep", text, reason="ambiguous line reference; unchanged", preserve_input=True
            )
        if not path_hits:
            # A ``lines N``/``L N`` no file reference resolves cannot
            # bind: left in the selector query its digits would act as an
            # independent content selector and keep unrelated rows.
            return AdapterResult(
                "grep", text,
                reason="unbound line reference; unchanged",
                preserve_input=True)
        # A query that IS a file name (``src/jobs,L18`` or a bracketed
        # ``src/feature[L18]``) requests the file's orientation sample, not
        # a line inside it: separator normalization and bracket stripping
        # must not read the name's own ``L18`` suffix as a line request.
        # Exact equality covers names whose punctuation the alias rule
        # strips asymmetrically.
        if (
            len(path_hits) == 1
            and query_text != path_hits[0]
            and not _grep_path_alias_matches(query_text, path_hits[0])
        ):
            line_refs.setdefault(path_hits[0], []).extend(unbound_refs)
            claimed_spans.extend(unbound_spans)

    if (
        _GREP_DANGLING_LINE_REF_RE.search(reference_query_text)
        or _GREP_UNBOUND_RANGE_RE.search(reference_query_text)
        or _GREP_OVER_WIDTH_LINE_REF_RE.search(reference_query_text)
        or _GREP_MALFORMED_PATH_LINE_REF_RE.search(reference_query_text)
        or _GREP_MALFORMED_TOKEN_LINE_REF_RE.search(reference_query_text)
    ):
        # The query carries line-reference syntax that no pattern could
        # bind: declining is safer than letting a filename hit keep only
        # the orientation sample and silently drop the requested rows.
        return AdapterResult(
            "grep", text, reason="unparsed line reference; unchanged",
            preserve_input=True)

    if claimed_spans:
        # Mask claimed line numbers out of the selector query (raw
        # coordinates): a resolved ``path:line`` whose row is absent must
        # not let its endpoint digits satisfy unrelated file content.
        masked = list(query_text)
        for norm_start, norm_end in claimed_spans:
            raw_start = bisect.bisect_left(raw_to_norm, norm_start)
            raw_end = bisect.bisect_left(raw_to_norm, norm_end)
            for i in range(raw_start, raw_end):
                masked[i] = " "
        selector_query = "".join(masked)
        matcher = _matcher_for(selector_query)

    def line_ref_hit(path: str, lineno: int) -> bool:
        return any(start <= lineno <= end for start, end in line_refs.get(path, ()))

    # v1.x: protection is row-exact — the engine supplies whole input rows, so membership
    # is keyed on the original row, not the body. Body-keyed protection kept every duplicate
    # of a repeated error message instead of the single exemplar.
    protected_originals = frozenset(protected_lines)
    total_matches = sum(1 for recs in per_file.values() for r in recs if r.kind == "m")

    saturated = False
    saturated_keep: dict[str, set[int]] = {}
    if not matcher.empty and total_matches > 2 * per_file_cap:
        match_texts = [r.text for recs in per_file.values() for r in recs if r.kind == "m"]
        hits_count = sum(1 for t in match_texts if matcher.hit(t))
        if hits_count > 0 and hits_count * 5 >= total_matches * 4:
            saturated = True
            from .format_adapters import _query_selectors

            selectors = tuple(_query_selectors(selector_query))
            remaining: list[str] = []
            for selector in selectors:
                selector_matcher = _Matcher((selector,))
                selector_hits = sum(1 for t in match_texts if selector_matcher.hit(t))
                if selector_hits * 5 < total_matches * 4:
                    remaining.append(selector)
            other_matcher = _Matcher(tuple(remaining)) if remaining else _Matcher(())
            has_definition = any(
                matcher.hit(body) and (_GREP_DEFINITION_RE.match(body) or _GREP_ASSIGNMENT_RE.match(body))
                for body in match_texts
            )
            seen_texts: set[str] = set()
            for path, recs in per_file.items():
                selected: set[int] = set()
                for i, r in enumerate(recs):
                    if line_ref_hit(path, r.lineno):
                        selected.add(i)
                for i, r in enumerate(recs):
                    if (
                        r.kind == "m"
                        and matcher.hit(r.text)
                        and (_GREP_DEFINITION_RE.match(r.text) or _GREP_ASSIGNMENT_RE.match(r.text))
                    ):
                        selected.add(i)
                if not other_matcher.empty:
                    for i, r in enumerate(recs):
                        if r.kind == "m" and other_matcher.hit(r.text):
                            selected.add(i)
                    # Same direct-hit rule as the unsaturated path: a
                    # context row bearing a discriminating query word is
                    # evidence the selection must not drop.
                    for i, r in enumerate(recs):
                        if r.kind == "c" and other_matcher.hit(r.text):
                            selected.add(i)
                distinct_kept = 0
                for i, r in enumerate(recs):
                    if r.kind != "m":
                        continue
                    key = r.text.strip()
                    if not key or key in seen_texts:
                        continue
                    if i in selected:
                        seen_texts.add(key)
                        distinct_kept += 1
                    elif distinct_kept < per_file_cap:
                        selected.add(i)
                        seen_texts.add(key)
                        distinct_kept += 1
                    else:
                        seen_texts.add(key)
                if not selected and not has_definition:
                    first_match = next((i for i, r in enumerate(recs) if r.kind == "m"), None)
                    if first_match is not None:
                        selected.add(first_match)
                saturated_keep[path] = selected

    any_hit = [False]
    query_hit_anywhere = not matcher.empty and any(
        matcher.hit(path) or any(matcher.hit(r.text) for r in recs)
        for path, recs in per_file.items()
    )

    def render(keep_all: bool, compact_cross: bool = False) -> tuple[str, int]:
        out: list[str] = []
        kept_total = 0
        # v1.4.1: with a caller marker (a host's long elision marker, ~100
        # chars), files whose matches are all omitted keep their header line
        # but share ONE marker per consecutive run of such files, instead of
        # one marker each. The default ``[… N matches omitted …]`` is unchanged.
        cross: list[_GrepRec] = []
        cross_groups: list[
            tuple[str, int, list[tuple[int, str]], list[str], list[str]]
        ] = []
        cross_show_marker = False

        def line_of(r: _GrepRec) -> str:
            return f"  L{r.lineno}{':' if r.kind == 'm' else '-'} {r.text}"

        def heading(path: str, visible: int) -> str:
            # ``visible`` counts the match rows this pass can show; a grouped
            # input's declared total already includes matches earlier passes
            # omitted, so it wins whenever the parse verified it.
            entry = prior_groups.get(path)
            declared = entry[0] if entry is not None else None
            if declared is not None:
                total = max(declared, visible)
            else:
                total = visible + (entry[1] if entry is not None else 0)
            return f"{path}  ({_plural(total, 'match')})"

        def prior_marker_seq(path: str) -> list[tuple[int, str]]:
            # ``(rows seen, raw line)`` pairs in input order: a marker with
            # ``pos`` rows before it belongs between kept rows ``pos-1``
            # and ``pos``, never ahead of every kept row.
            entry = prior_groups.get(path)
            return list(entry[3]) if entry is not None else []

        def prior_markers(path: str) -> list[str]:
            # Whole-file-omitted paths show no rows, so every prior marker
            # keeps its claim in order; positioned groups interleave theirs.
            return [line for _pos, line in prior_marker_seq(path)]

        def interleave_markers(
            row_lines: list[str], markers: list[tuple[int, str]]
        ) -> list[str]:
            # ``(rows seen, raw line)`` pairs anchor a prior marker before
            # the row at its recorded position; ``row_lines`` carries the
            # file's full row list, so positions index it directly.
            lines_: list[str] = []
            mi = 0
            for k, line in enumerate(row_lines):
                while mi < len(markers) and markers[mi][0] <= k:
                    lines_.append(markers[mi][1])
                    mi += 1
                lines_.append(line)
            lines_.extend(line for _p, line in markers[mi:])
            return lines_

        cross_emitted = False
        compact_matches = 0
        compact_chars = 0
        # Prior cross-file markers record how many groups preceded them;
        # drain them into ``out`` at that boundary among the groups this
        # pass keeps instead of trailing the whole extract.
        prior_cross_seq = sorted(prior_cross, key=lambda item: item[0])
        prior_cross_i = 0

        def drain_prior_cross(upto: int) -> list[str]:
            nonlocal prior_cross_i
            drained: list[str] = []
            while (
                prior_cross_i < len(prior_cross_seq)
                and prior_cross_seq[prior_cross_i][0] <= upto
            ):
                # Cross-file claims must stay cross-file on refeed: an
                # indented replay can be re-attributed to the preceding
                # file while its declared count is still owed, so the
                # marker goes out at top level where the parser always
                # reads it as a summary.
                drained.append(prior_cross_seq[prior_cross_i][1].strip())
                prior_cross_i += 1
            return drained

        def flush_cross() -> None:
            nonlocal cross, cross_groups, cross_show_marker, cross_emitted
            nonlocal compact_matches, compact_chars, kept_total
            n_match = sum(1 for r in cross if r.kind == "m")
            # A deferred group whose visible rows are all context
            # (``L<n>-``) contributes no match rows, but its carried prior
            # markers — per-file ``pseq`` claims and ``pre`` cross-file
            # summaries — are still owed. Skipping the body would reset the
            # run and silently drop them, so the guard counts owed markers
            # as work even when ``n_match`` is zero.
            owed = any(pre or pseq for _p, _n, pseq, _g, pre in cross_groups)
            if n_match or owed:
                omitted = len("\n".join(r.raw for r in cross))
                if compact_cross:
                    compact_matches += n_match
                    compact_chars += omitted
                    # Prior markers keep their own run's boundary even in
                    # compact mode: only the NEW omissions aggregate into
                    # the shared summary. Buffering them for the first
                    # run's insertion point would move a summary recorded
                    # after a later retained file ahead of that file.
                    for _p, _n, pseq, _g, pre in cross_groups:
                        out.extend(pre)
                        out.extend(
                            line.strip()
                            for _pos, line in pseq
                        )
                else:
                    default = f"[… {_plural(n_match, 'match')} omitted …]" if cross_show_marker else ""
                    # The shared run summary covers files with no heading of
                    # their own, so it emits at top level like other
                    # cross-file claims: indented, the sparse strip's group
                    # classifier ends the preceding group at any replayed
                    # top-level summary and drops the count on refeed.
                    marker = _marker(gap_marker, omitted, len(text), default, "matches")
                    # The inlining decision belongs to the whole consecutive
                    # run: one shared marker vs every group's heading plus
                    # rows verbatim. Per-file checks would inline a tiny
                    # group even when its siblings make verbatim emission far
                    # costlier than the single shared marker.
                    verbatim = "\n".join(
                        line
                        for p, n_m, pseq, glines, pre in cross_groups
                        for line in (
                            *pre,
                            heading(p, n_m),
                            *interleave_markers(glines, pseq),
                        )
                    )
                    # Both candidates pay for the prior markers they carry:
                    # the shared marker plus every group's prior lines vs the
                    # verbatim headings, rows and prior lines. Comparing the
                    # bare marker would inline a run whose real replacement
                    # costs more than what it drops.
                    marker_run = "\n".join(
                        [marker]
                        + [
                            line
                            for _p, _n_m, pseq, _glines, pre in cross_groups
                            for line in (
                                *pre,
                                *(pl.strip() for _pos, pl in pseq),
                            )
                        ]
                    )
                    # ``n_match == 0`` never takes the shared-marker branch:
                    # its ``[… 0 matches omitted …]`` would be a false claim.
                    # Owed prior markers force the verbatim emission instead,
                    # which writes no new omission marker at all.
                    if cross_groups and (not n_match or _inlines(gap_marker, marker_run, verbatim)):
                        for p, n_m, pseq, glines, pre in cross_groups:
                            out.extend(pre)
                            out.append(heading(p, n_m))
                            out.extend(interleave_markers(glines, pseq))
                            kept_total += n_m
                    elif n_match:
                        # The run's first group's prior markers precede the
                        # whole deferred run, so they emit before the shared
                        # marker; later groups' markers keep their boundary
                        # among the carried lines.
                        if cross_groups:
                            out.extend(cross_groups[0][4])
                        out.append(marker)
                        for gi, (_p, _n_m, pseq, _glines, pre) in enumerate(cross_groups):
                            if gi:
                                out.extend(pre)
                            out.extend(line.strip() for _pos, line in pseq)
                        cross_emitted = True
            cross = []
            cross_groups = []
            cross_show_marker = False

        compact_insert_at: int | None = None
        for group_index, (path, recs) in enumerate(per_file.items()):
            matches = [i for i, r in enumerate(recs) if r.kind == "m"]
            keep = [True] * len(recs)
            if not keep_all:
                keep = [False] * len(recs)
                if saturated:
                    any_hit[0] = True
                    for i in saturated_keep.get(path, ()):
                        keep[i] = True
                else:
                    path_hit = not matcher.empty and matcher.hit(path)
                    hits = [
                        i
                        for i, r in enumerate(recs)
                        if matcher.hit(r.text)
                        or line_ref_hit(path, r.lineno)
                    ] if not matcher.empty else []
                    any_hit[0] = any_hit[0] or bool(hits)
                    orient = matches[:per_file_cap] if grouped is None or not query_hit_anywhere or path_hit else []
                    for i in hits or orient:
                        keep[i] = True
                    # Orientation rows satisfy a path-name query, never a
                    # line-specific one: when this file carried explicit
                    # `path:line` requests and none of them hit, the opening
                    # sample is not evidence the requested lines survived.
                    if path_hit and orient and not line_refs.get(path):
                        any_hit[0] = True
                for i, r in enumerate(recs):
                    if r.raw in protected_originals:
                        keep[i] = True
                # A kept context row only makes sense beside the match rows
                # that produced it: pull every match in the same `--`
                # window so a query-bearing context line cannot survive
                # while its anchoring match is replaced by an omission
                # marker. Never crosses a window boundary. Two passes keep
                # this O(rows): collect the windows a kept context row
                # anchors, then mark their matches.
                reinforced = {
                    r.group for i, r in enumerate(recs) if keep[i] and r.kind == "c"
                }
                if reinforced:
                    for j, r in enumerate(recs):
                        if r.kind == "m" and r.group in reinforced:
                            keep[j] = True
                # Context lines survive next to a kept match (same `--` group).
                near = False
                last_group = -1
                for i, r in enumerate(recs):  # forward: context after a kept match
                    if r.group != last_group:
                        near = False
                        last_group = r.group
                    if r.kind == "m":
                        near = keep[i]
                    elif near:
                        keep[i] = True
                near = False
                last_group = -1
                for i in range(len(recs) - 1, -1, -1):  # backward: context before one
                    r = recs[i]
                    if r.group != last_group:
                        near = False
                        last_group = r.group
                    if r.kind == "m":
                        near = keep[i]
                    elif near:
                        keep[i] = True
            file_hit = not matcher.empty and any(
                matcher.hit(r.text) for r in recs
            )
            if grouped is not None and query_hit_anywhere and not any(keep) and not file_hit:
                # Prior cross-file markers due before this group travel with
                # it into the deferred run: the run's shared marker or
                # inlined rows carry no per-group position, so a summary
                # that originally preceded this file must not land behind
                # the whole run — position is the claim's only attribution.
                pre_cross = drain_prior_cross(group_index)
                if compact_cross and compact_insert_at is None:
                    compact_insert_at = len(out)
                cross.extend(recs)
                cross_groups.append(
                    (
                        path,
                        len(matches),
                        prior_marker_seq(path),
                        [line_of(r) for r in recs],
                        pre_cross,
                    )
                )
                cross_show_marker = True
                continue
            if gap_marker is not None and not any(keep):
                out.extend(drain_prior_cross(group_index))
                out.append(heading(path, len(matches)))
                out.extend(prior_markers(path))
                cross.extend(recs)
                continue
            flush_cross()
            out.extend(drain_prior_cross(group_index))
            out.append(heading(path, len(matches)))
            pending_prior = prior_marker_seq(path)
            prior_i = 0
            run: list[_GrepRec] = []
            run_start = 0
            run_markers: list[tuple[int, str]] = []

            def drain_pending(upto: int) -> None:
                # A prior marker sits before the first row at or after its
                # recorded position. One anchored inside the buffered
                # dropped span defers to ``flush`` so inlined rows cannot
                # carry it across lines it originally followed.
                nonlocal prior_i
                while prior_i < len(pending_prior) and pending_prior[prior_i][0] <= upto:
                    pos, line = pending_prior[prior_i]
                    if run and pos > run_start:
                        run_markers.append((pos, line))
                    else:
                        out.append(line)
                    prior_i += 1

            def flush() -> None:
                nonlocal run, run_markers, kept_total
                n_match = sum(1 for r in run if r.kind == "m")
                if n_match:
                    omitted = len("\n".join(r.raw for r in run))
                    marker = "  " + _marker(
                        gap_marker,
                        omitted,
                        len(text),
                        f"[… {_plural(n_match, 'match')} omitted …]",
                        "matches",
                    )
                    lines_ = [line_of(r) for r in run]
                    if _inlines(gap_marker, marker, "\n".join(lines_)):
                        mi = 0
                        for k, line in enumerate(lines_):
                            while (
                                mi < len(run_markers)
                                and run_markers[mi][0] <= run_start + k
                            ):
                                out.append(run_markers[mi][1])
                                mi += 1
                            out.append(line)
                        while mi < len(run_markers):
                            out.append(run_markers[mi][1])
                            mi += 1
                        kept_total += n_match
                    else:
                        out.append(marker)
                        out.extend(line for _p, line in run_markers)
                elif run_markers:
                    # A context-only dropped span writes no new omission
                    # marker, but prior markers anchored inside it are
                    # still owed: emit them in order at the run's position
                    # or the heading's declared total stops reconciling.
                    out.extend(line for _p, line in run_markers)
                run = []
                run_markers = []

            for i, r in enumerate(recs):
                drain_pending(i)
                if keep[i]:
                    flush()
                    out.append(line_of(r))
                    kept_total += r.kind == "m"
                else:
                    if not run:
                        run_start = i
                    run.append(r)
            drain_pending(len(recs))
            flush()
        flush_cross()
        out.extend(drain_prior_cross(len(per_file)))
        if compact_cross and compact_matches:
            default = f"[… {_plural(compact_matches, 'match')} omitted …]"
            marker = _marker(gap_marker, compact_chars, len(text), default, "matches")
            tail = [marker]
            if compact_insert_at is None or compact_insert_at >= len(out):
                out.extend(tail)
            else:
                out[compact_insert_at:compact_insert_at] = tail
        out.extend(other)
        rendered = "\n".join(out)
        if not compact_cross and cross_emitted and len(rendered) >= len(text):
            # Per-run markers consumed the grouping savings: one compact
            # summary keeps the hit groups (and their source paths) inside
            # the adapter's shorter-than-input contract instead.
            return render(keep_all, compact_cross=True)
        return rendered, kept_total

    if matcher.empty:
        lossless, kept = render(True)
        if len(lossless) < len(text):
            return AdapterResult(
                "grep", lossless, total_matches, kept, "lossless regroup by file"
            )
    if saturated:
        body, kept = render(False)
        return AdapterResult(
            "grep",
            body,
            total_matches,
            kept,
            "matches grouped by file; saturated query: definitions, other query words, distinct lines",
            hit=True,
        )
    body, kept = render(False)
    if line_refs and not any_hit[0]:
        # Every claimed ``path:line``/``lines N`` reference resolved to a
        # file, yet none of the requested rows exist and nothing else
        # hit: the kept orientation sample is not evidence the request
        # was answered. Reporting the cut here would hand generic
        # scoring the unmasked query, where the endpoint digits select
        # unrelated rows — preserve the input like the unresolved
        # reference paths do.
        return AdapterResult(
            "grep",
            text,
            reason="requested lines absent; unchanged",
            hit=False,
            preserve_input=True,
        )
    return AdapterResult(
        "grep",
        body,
        total_matches,
        kept,
        "matches grouped by file, capped per file",
        hit=any_hit[0] or matcher.empty,
    )
