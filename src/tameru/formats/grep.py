"""grep / rg adapter — strangler S4a relocation from agent_formats.

Byte-identical move: grouped by file, never a split pair.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .detectors import _AmbiguousGrepRow, _grep_parse_lines, _grouped_grep_heading, _grouped_grep_parsed, _pathish, detect_grep_lines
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
    r"(?P<start>\d{1,10})(?:\s{0,8}(?:-|–|—)\s{0,8}(?P<end>\d{1,10}))?"
    r"(?::\d{1,10})?(?!\w)"
)
_GREP_WORD_LINE_REF_RE = re.compile(
    r"(?i)\blines?\s+(\d{1,10})(?:\s*(?:-|–|—|to)\s*(\d{1,10}))?(?!\w)"
)
_GREP_TOKEN_LINE_REF_RE = re.compile(
    r"(?:^|[\s(\"'`\[])L(\d{1,10})(?:\s*(?:-|–|—|to)\s*(\d{1,10}))?(?=\s|$|[,;!?\)\]\"\'`])"
)
# A basename with this shape is itself a line-token spelling (``L18``,
# ``L18-20``): it cannot suppress a standalone token, or ``L18 in
# src/target.py`` would lose its line request to an unrelated ``logs/L18``.
_GREP_TOKEN_SHAPED_NAME_RE = re.compile(r"L\d{1,10}(?:(?:[-–—]|to)\d{1,10})?")


def _grep_path_alias_matches(reference: str, path: str) -> bool:
    ref = reference.strip("'\"`(),;[]<>").casefold()
    candidate = path.casefold()
    # A spaced reference is prose (``show line 90 in ./src/x.py``), not a
    # bare file-name alias: its trailing ``/src/x.py`` must not swallow the
    # line request the prose carries.
    return (
        bool(ref)
        and not any(ch.isspace() for ch in ref)
        and (
            ref == candidate
            or candidate.endswith("/" + ref)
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


def _grep_query_declares_output(text: str, reference_query_text: str) -> bool:
    """An extensionless ``NAME:line`` reference (``Makefile:73``) still
    declares grep output when the name resolves to exactly one grouped
    heading — ``src/Makefile`` heads the rows the query asks for. The
    spelling alone is not path-shaped (``HTTP:404`` must not declare), so
    the evidence is the output's own headings, matched with the same alias
    rule the row selection uses; ambiguous or absent aliases declare
    nothing."""
    refs = [
        match.group("ref")
        for match in _GREP_PATH_LINE_REF_RE.finditer(reference_query_text)
        if not _pathish(match.group("ref"))
    ]
    if not refs:
        return False
    headings = _grouped_grep_headings(text)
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
    ``  L<line>: <text>`` for the kept matches. Matches and context rows
    that mention the query are kept; a file with none keeps its first
    ``per_file_cap`` in ordinary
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
        # grep output. Both the raw and the separator-normalized query are
        # scanned: normalization splits tight reference lists
        # (``a.py:1,b.py:2``) but also splits a comma inside a filename
        # (``src/Makefile,release:23``), so each spelling covers the case
        # the other misses.
        declared_grep = (
            any(
                pattern.search(candidate)
                for candidate in (query_text, reference_query_text)
                for pattern in (
                    _GREP_WORD_LINE_REF_RE,
                    _GREP_TOKEN_LINE_REF_RE,
                )
            )
            or any(
                _grep_path_ref_declares(text, match.group("ref"))
                for candidate in (query_text, reference_query_text)
                for match in _GREP_PATH_LINE_REF_RE.finditer(candidate)
            )
            or _grep_query_declares_output(text, query_text)
            or _grep_query_declares_output(text, reference_query_text)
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
        if isinstance(parsed, _AmbiguousGrepRow):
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
    # Ordinary unparsed rows (diagnostics such as `grep: path: Permission
    # denied`, noise) are not grep-shaped and carry no source-location
    # ambiguity: they ride through the regrouped output verbatim via
    # ``out.extend(other)`` while selection runs on the parsed rows, so an
    # explicit `path:start-end` query keeps its requested rows instead of
    # falling to generic scoring that cannot expand the range.
    matcher = _matcher_for(query)
    line_refs: dict[str, list[tuple[int, int]]] = {}

    def add_line_ref(path: str, start: str, end: str | None) -> None:
        first = int(start)
        last = int(end) if end is not None else first
        if first <= last:
            line_refs.setdefault(path, []).append((first, last))

    def line_ref_paths(reference: str) -> list[str]:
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
        return aliased if len(aliased) == 1 else []

    filename_spans: list[tuple[int, int]] = []
    covered_norm_spans: list[tuple[int, int]] = []
    if "," in query_text or ";" in query_text:
        # A comma or semicolon inside a real filename (``src/Makefile,
        # release``) is part of the reference, not a list separator:
        # resolve the raw spelling first so the full filename reaches
        # ``line_ref_paths``, then keep separator-split fragments it
        # already covers from binding a second, wrong file. Covered
        # spans are tracked in normalized coordinates.
        for match in _GREP_PATH_LINE_REF_RE.finditer(query_text):
            if len(covered_norm_spans) >= _GREP_LINE_REF_CAP:
                break
            matched_paths = line_ref_paths(match.group("ref"))
            if not matched_paths:
                continue
            filename_spans.append(
                (
                    raw_to_norm[match.start("ref")],
                    raw_to_norm[match.end("ref") - 1] + 1,
                )
            )
            covered_norm_spans.append(
                (
                    raw_to_norm[match.start()],
                    raw_to_norm[match.end() - 1] + 1,
                )
            )
            add_line_ref(matched_paths[0], match.group("start"), match.group("end"))
    direct_count = 0
    for match in _GREP_PATH_LINE_REF_RE.finditer(reference_query_text):
        if any(
            match.start() < covered_end and covered_start < match.end()
            for covered_start, covered_end in covered_norm_spans
        ):
            continue
        if direct_count >= _GREP_LINE_REF_CAP:
            break
        direct_count += 1
        reference = match.group("ref")
        matched_paths = line_ref_paths(reference)
        if matched_paths:
            filename_spans.append(match.span("ref"))
            add_line_ref(matched_paths[0], match.group("start"), match.group("end"))

    # Collect word/token line-reference candidates before the per-path
    # filename scan: with no candidates that scan is pure cost — a
    # directory term can match every file — and its spans exist only to
    # filter these candidates. Path-bound spans still apply first.
    candidate_refs: list[re.Match[str]] = []
    for pattern in (_GREP_WORD_LINE_REF_RE, _GREP_TOKEN_LINE_REF_RE):
        # Same separator normalization as the path-bound scan: ``TARGET,L18``
        # and ``TARGET, L18`` must bind the same requested row. A token
        # inside a recognized filename span is part of the name, not a
        # second line request — the numeric reference through its end must
        # lie inside the span, not just the match's first character.
        for match in pattern.finditer(reference_query_text):
            if any(
                start <= match.start(1) and match.end() <= end
                for start, end in filename_spans
            ):
                continue
            candidate_refs.append(match)

    unbound_refs: list[tuple[int, int]] = []
    if candidate_refs:
        path_hits = [path for path in per_file if matcher.hit(path)]
        # A path named in prose (``show src/jobs(L18).py``) is a filename
        # span too: an ``L<N>`` token inside it belongs to the name, not
        # to a line request. Match the full path in either separator
        # spelling and the basename, bounded by path characters so
        # ``my-foo.py`` cannot impersonate ``foo.py``. A basename that is
        # itself a line-token shape (``L18``) must not suppress a
        # standalone token — ``L18 in src/target.py`` names a line, while
        # ``logs/L18`` still masks it through the full-path spelling.
        for path in path_hits:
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
                # Separator normalization inserts a space after each
                # ``,``/``;`` before this scan runs, so a
                # punctuation-bearing filename only matches in its
                # normalized spelling — ``src/jobs,L18`` arrives as
                # ``src/jobs, L18``.
                for variant in dict.fromkeys(
                    (spelling, re.sub(r"([,;])", r"\1 ", spelling))
                ):
                    span_re = re.compile(
                        r"(?<![\w./\\-])" + re.escape(variant) + r"(?![\w.\\/-])"
                    )
                    filename_spans.extend(
                        m.span() for m in span_re.finditer(reference_query_text)
                    )

        for match in candidate_refs:
            if any(
                start <= match.start(1) and match.end() <= end
                for start, end in filename_spans
            ):
                continue
            first = int(match.group(1))
            last = int(match.group(2)) if match.group(2) is not None else first
            if first <= last and len(unbound_refs) < _GREP_LINE_REF_CAP:
                unbound_refs.append((first, last))
    if unbound_refs:
        if len(path_hits) > 1:
            return AdapterResult(
                "grep", text, reason="ambiguous line reference; unchanged", preserve_input=True
            )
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

            selectors = tuple(_query_selectors(query or ""))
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
    # Query-bearing rows count as hits whatever their kind: with `grep -C`
    # output a context line in a separate `--` window can carry the
    # requested term even when no match row does.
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
                    # Context rows are direct hits too: the compaction
                    # query can differ from the original grep pattern, so
                    # a `--` window's context line may be the only row
                    # bearing the requested term.
                    hits = [
                        i
                        for i, r in enumerate(recs)
                        if matcher.hit(r.text) or line_ref_hit(path, r.lineno)
                    ] if not matcher.empty else []
                    any_hit[0] = any_hit[0] or bool(hits)
                    orient = matches[:per_file_cap] if grouped is None or not query_hit_anywhere or path_hit else []
                    for i in hits or orient:
                        keep[i] = True
                    if path_hit and orient:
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
                # anchors, then mark their matches — rescanning every match
                # per context row is quadratic on hostile input.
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
    return AdapterResult(
        "grep",
        body,
        total_matches,
        kept,
        "matches grouped by file, capped per file",
        hit=any_hit[0] or matcher.empty,
    )
