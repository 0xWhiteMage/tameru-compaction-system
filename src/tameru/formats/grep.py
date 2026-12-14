"""grep / rg adapter — strangler S4a relocation from agent_formats.

Byte-identical move: grouped by file, never a split pair.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .detectors import _grep_parse_lines, _grouped_grep_rows, detect_grep_lines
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

def adapt_grep_lines(
    text: str,
    query: str,
    *,
    gap_marker: GapMarker | None = None,
    per_file_cap: int = 8,
    protected_lines: tuple[str, ...] = (),
) -> AdapterResult | None:
    """Regroup grep/rg output by file: ``path  (N matches)`` then
    ``  L<line>: <text>`` for the kept matches. Matches that mention the query
    are kept; a file with none keeps its first ``per_file_cap``. One marker per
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
    if not detect_grep_lines(text):
        return None
    if type(per_file_cap) is not int or per_file_cap < 1:
        return AdapterResult("grep", text, reason="invalid per-file cap; unchanged")
    per_file: dict[str, list[_GrepRec]] = {}
    other: list[str] = []
    group = 0
    grouped = _grouped_grep_rows(text)
    rows = [line for line, _ in grouped] if grouped is not None else [raw for raw in text.split("\n") if raw.strip()]
    original_rows = [raw for _, raw in grouped] if grouped is not None else rows
    grouped_path = None
    grouped_lineno = 0
    parsed_rows = _grep_parse_lines(rows)
    bodies_by_original = {
        original_rows[index]: parsed[3]
        for index, parsed in enumerate(parsed_rows)
        if parsed is not None
    }
    for index, parsed in enumerate(parsed_rows):
        raw = rows[index]
        original_raw = original_rows[index]
        if raw == "--":
            group += 1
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
    if not per_file:
        return None
    if other:
        return AdapterResult("grep", text, reason="unparsed lines; unchanged")
    matcher = _matcher_for(query)
    protected_bodies = {
        bodies_by_original[line] for line in protected_lines if line in bodies_by_original
    }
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

    def render(keep_all: bool) -> tuple[str, int]:
        out: list[str] = []
        kept_total = 0
        # v1.4.1: with a caller marker (a host's long elision marker, ~100
        # chars), files whose matches are all omitted keep their header line
        # but share ONE marker per consecutive run of such files, instead of
        # one marker each. The default ``[… N matches omitted …]`` is unchanged.
        cross: list[_GrepRec] = []

        def line_of(r: _GrepRec) -> str:
            return f"  L{r.lineno}{':' if r.kind == 'm' else '-'} {r.text}"

        def flush_cross() -> None:
            nonlocal cross
            n_match = sum(1 for r in cross if r.kind == "m")
            if n_match:
                omitted = len("\n".join(r.raw for r in cross))
                out.append("  " + _marker(gap_marker, omitted, len(text), "", "matches"))
            cross = []

        for path, recs in per_file.items():
            matches = [i for i, r in enumerate(recs) if r.kind == "m"]
            keep = [True] * len(recs)
            if not keep_all:
                keep = [False] * len(recs)
                if saturated:
                    any_hit[0] = True
                    for i in saturated_keep.get(path, ()):
                        keep[i] = True
                else:
                    hits = [i for i in matches if matcher.hit(recs[i].text)] if not matcher.empty else []
                    any_hit[0] = any_hit[0] or bool(hits)
                    for i in hits or matches[:per_file_cap]:
                        keep[i] = True
                for i, r in enumerate(recs):
                    if r.text in protected_bodies:
                        keep[i] = True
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
            if gap_marker is not None and not any(keep):
                out.append(f"{path}  ({_plural(len(matches), 'match')})")
                cross.extend(recs)
                continue
            flush_cross()
            out.append(f"{path}  ({_plural(len(matches), 'match')})")
            run: list[_GrepRec] = []

            def flush() -> None:
                nonlocal run, kept_total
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
                        out.extend(lines_)
                        kept_total += n_match
                    else:
                        out.append(marker)
                run = []

            for i, r in enumerate(recs):
                if keep[i]:
                    flush()
                    out.append(line_of(r))
                    kept_total += r.kind == "m"
                else:
                    run.append(r)
            flush()
        flush_cross()
        out.extend(other)
        return "\n".join(out), kept_total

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
