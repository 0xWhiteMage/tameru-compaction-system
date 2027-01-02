"""Unified-diff and grep/rg output detectors — strangler S4a relocation from agent_formats.

Byte-identical move.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from typing import Any

_HUNK_ANY_RE = re.compile(r"(?m)^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")

_DIFF_FILE_RE = re.compile(r"(?m)^diff --git |^--- \S[^\n]*\n\+\+\+ ")

def detect_unified_diff(text: str) -> bool:
    """A unified diff: at least one ``@@ -a,b +c,d @@`` hunk header and file
    headers (``diff --git`` or a ``---``/``+++`` pair)."""
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if not text or "@@ -" not in text:
        return False
    if not _HUNK_ANY_RE.search(text):
        return False
    return _DIFF_FILE_RE.search(text) is not None

_GREP_MATCH_RE = re.compile(r"^((?:[A-Za-z]:[\\/])?[^\s:][^:]*):(\d+):(.*)$")

_GREP_CTX_RE = re.compile(r"^((?:[A-Za-z]:[\\/])?[^\s:][^:]*?)-(\d+)-(.*)$")

_GREP_CTX_SPLIT_RE = re.compile(r"-(\d{1,10})(?=-)")

_GREP_ROTATION_TAIL_RE = re.compile(r"(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]):\d+:")

_GREP_PATH_MAX = 512  # longer "paths" are text, and are not looked up

_GREP_CTX_SPLITS = 64  # `-digits-` candidates tried per line

# Line-number distance within which a same-group match evidences a grep
# context window around it (rotation/context ambiguity resolution).
_GREP_CTX_EVIDENCE_WINDOW = 10

_GROUPED_GREP_ROW_RE = re.compile(r"^\s+L?(\d{1,18})([:-])\s?(.*)$")

_DOCKER_BUILDKIT_OVERSIZED_RE = re.compile(r"^#\d{19,}\s")
_MALFORMED_GROUPED_GREP_ROW_RE = re.compile(r"^\s+L?\d{19,}([:-])")
_MALFORMED_GROUPED_GREP_DIGITS_RE = re.compile(r"^(\s+L?)\d{19,}(?=[:-])")
_MALFORMED_MAVEN_ROW_RE = re.compile(
    r"^(?:\[(?:INFO|ERROR|WARNING)\] )?Tests run: \d{19,},"
)
_MALFORMED_MAVEN_DIGITS_RE = re.compile(
    r"^((?:\[(?:INFO|ERROR|WARNING)\] )?Tests run: )\d{19,}"
)
_MALFORMED_BUILDKIT_DIGITS_RE = re.compile(r"^#\d{19,}(?=\s)")
_MALFORMED_LONG_DECIMAL_RE = re.compile(r"\d{19,}")


def _malformed_numeric_agent_row_kind(line: str) -> str | None:
    if _MALFORMED_GROUPED_GREP_ROW_RE.match(line):
        return "grep"
    if _DOCKER_BUILDKIT_OVERSIZED_RE.match(line):
        return "docker_build"
    if _MALFORMED_MAVEN_ROW_RE.match(line):
        return "maven"
    from .families_system import _VMSTAT_ROW_RE
    if _VMSTAT_ROW_RE.match(line) and any(len(part) > 18 for part in line.split()):
        return "vmstat"
    return None


def malformed_numeric_agent_row(
    text: str,
    allowed: frozenset[str] | None = None,
) -> str | None:
    """The malformed numeric adapter row in otherwise recognised agent output.

    The format classifiers decline rows whose decimal fields exceed Python's
    integer string conversion boundary. Such a row is malformed input for the
    bounded parser, not ordinary compressible filler: when the rest of the
    document still identifies as that format, the caller must receive the
    exact original instead of a generic extract that can omit the row.
    """
    if _MALFORMED_LONG_DECIMAL_RE.search(text) is None:
        return None
    lines = text.splitlines()
    malformed: list[tuple[int, str]] = []
    for index, line in enumerate(lines):
        kind = _malformed_numeric_agent_row_kind(line)
        if kind is not None and (allowed is None or kind in allowed):
            malformed.append((index, kind))
    if not malformed:
        return None
    kinds = {kind for _, kind in malformed}
    sanitized_lines = list(lines)
    for index, kind in malformed:
        line = lines[index]
        if kind == "grep":
            line = _MALFORMED_GROUPED_GREP_DIGITS_RE.sub(r"\g<1>1", line)
        elif kind == "docker_build":
            line = _MALFORMED_BUILDKIT_DIGITS_RE.sub("#1", line)
        elif kind == "maven":
            line = _MALFORMED_MAVEN_DIGITS_RE.sub(r"\g<1>1", line)
        else:
            line = _MALFORMED_LONG_DECIMAL_RE.sub("1", line)
        sanitized_lines[index] = line
    sanitized = "\n".join(sanitized_lines)
    if "grep" in kinds and _grouped_grep_parsed(sanitized) is not None:
        return "oversized grouped grep line number"
    from .families_meta import detect_test_runner
    runner = detect_test_runner(sanitized)
    if runner in kinds:
        return f"oversized {runner.replace('_', ' ')} numeric field"
    return None



_GROUPED_GREP_COUNT_RE = re.compile(r"\s+\((\d+) match(?:es)?\)$")

_GROUPED_GREP_MIN_ROWS = 5

# ``[… N matches omitted …]`` is the countable omission marker the grouped
# renderer writes for dropped match runs (``gap_marker`` output in any other
# shape is still a marker line, it just carries no verifiable count). The
# brackets may arrive fullwidth — caller text is neutralized to ``［…］``
# before adapters run, so a re-fed extract carries that form — the count is
# singular when one match was omitted, and the documented ``gap_marker``
# callback spells the dots ASCII (``[... N of M chars omitted ...]``).
_GROUPED_GREP_DOTS = r"(?:…|\.\.\.)"
_GROUPED_GREP_OMISSION_RE = re.compile(
    r"[\[［]" + _GROUPED_GREP_DOTS + r"\s*(\d{1,12})\s+match(?:es)?\s+omitted\s*"
    + _GROUPED_GREP_DOTS + r"[\]］]"
)

# A whole-line ``[… … omitted …]`` summary shape: decides whether an
# indented line unattributed to a group — or a top-level line with no rows
# beneath it — is an omission claim worth carrying through re-rendering
# rather than dropped noise. The marker must BE the line: diagnostic text
# sharing the line fails the parse open instead of being consumed with
# the marker, and any bracket content is allowed because a bracketed path
# heading (``[... files/omitted ...]``) is told apart by the rows that
# follow it, not by its text. An optional task-list checkbox may precede
# the marker — the same ``[x]``/``[ ]`` lead the artifact-noise grammar
# allows — so a re-fed ``[x] [… omitted …]`` still reads as group content.
# The ``omitted`` check sits in a lookahead so the two interior scans never
# retry it per occurrence: ``[^\]］\n]*\bomitted\b[^\]］\n*`` backtracks once
# per ``omitted`` substring on a marker-shaped line that never closes,
# which is quadratic on untrusted tool output. The lookahead asserts the
# word exists in the bracket's interior in one left-to-right pass, and the
# body then only has to find the closing dots — linear either way.
_GROUPED_GREP_ANY_MARKER_RE = re.compile(
    r"^\s*(?:\[[ xX]\][ \t]*)?[\[［]" + _GROUPED_GREP_DOTS + r"(?=[^\]］\n]*\bomitted\b)"
    + r"[^\]］\n]*" + _GROUPED_GREP_DOTS + r"[\]］]\s*$"
)
# The generic renderer's bare gap — ``[…]`` with nothing inside — carries no
# count but still marks elided content. The sparse strip preserves it beside
# group structure, so the parser must read it as an uncounted marker claim
# rather than fail the whole grouped parse into generic scoring, which can
# re-file the kept rows under the wrong file.
_GROUPED_GREP_BARE_MARKER_RE = re.compile(
    r"^\s*(?:\[[ xX]\][ \t]*)?[\[［]" + _GROUPED_GREP_DOTS + r"[\]］]\s*$"
)
# A nested mapping key (``section_b:``, ``note: value``, ``"phase one":``,
# ``phase two:``, ``café:``) is the structural boundary inside a group;
# wrapped match prose is not. Quoted, multi-word and non-ASCII keys count
# alongside plain ones, and the colon must be followed by whitespace or
# the line end so ``http://`` inside prose is not a key. The corroboration
# lookahead resets a row run on this shape only at the row indentation or
# shallower, so ``L<N>`` keys across YAML sections cannot pool while
# deeper-indented continuations of a match stay transparent.
_GROUPED_GREP_SECTION_KEY_RE = re.compile(
    r"^\s+(?:\"[^\"\n]*\"|'[^'\n]*'|[^:\n]*?)\s*:(?=\s|$)"
)

def _pathish(path: str) -> bool:
    """A file path, not a clock ("12:00:00") or a date ("2026-03-14 12")."""
    if not ("." in path or "/" in path or "\\" in path):
        return False
    if re.fullmatch(r"[\d.\-/]+", path):
        return False
    if " " in path and "/" not in path:
        return False
    return any(ch.isalpha() for ch in path)

def _grep_parse_line(line: str) -> tuple[str, str, int, str] | None:
    m = _GREP_MATCH_RE.match(line)
    if m and len(m.group(2)) <= 18 and _pathish(m.group(1)):
        return "m", m.group(1), int(m.group(2)), m.group(3)
    m = _GREP_CTX_RE.match(line)
    if m and len(m.group(2)) <= 18 and _pathish(m.group(1)):
        return "c", m.group(1), int(m.group(2)), m.group(3)
    return None

class _AmbiguousGrepRow:
    """Marker for a grep-shaped row whose source location stayed ambiguous
    after the evidence pass — distinct from ``None`` (not grep-shaped at
    all), so the adapter preserves such input verbatim while ordinary
    diagnostics stay eligible for the generic fallback."""

    __slots__ = ()


_GREP_AMBIGUOUS = _AmbiguousGrepRow()


def _grep_parse_lines(
    lines: list[str],
) -> list[tuple[str, str, int, str] | _AmbiguousGrepRow | None]:
    """Parse grep output line by line, then give each context line back to
    the file it belongs to.

    ``path-N-text`` is ambiguous on its own. When the text holds a clock
    (``logs/api.log-6-2026-11-22 10:00:06 INFO``) the match pattern reads
    ``logs/api.log-6-2026-11-22 10`` as a path and ``00`` as its line, and a
    file name that holds ``-digits-`` defeats the shortest-path context
    pattern. A context line always belongs to a file that has a match, so the
    paths of the matches settle both: the shortest of them that the line
    starts with, followed by ``-N-``, is its file.
    """
    parsed: list[tuple[str, str, int, str] | _AmbiguousGrepRow | None] = [
        _grep_parse_line(line) for line in lines
    ]
    known = {p[1] for p in parsed if isinstance(p, tuple) and p[0] == "m"}
    if not known:
        return parsed
    lengths = {len(path) for path in known if len(path) <= _GREP_PATH_MAX}
    if not lengths:
        return parsed
    longest = max(lengths)
    group_of: list[int] = []
    group = 0
    for line in lines:
        group_of.append(group)
        if line == "--":
            group += 1
    # Index the provisional match rows once: line numbers by (group, path)
    # for O(log n) proximity checks and counts by path, so each ambiguous
    # row does not rescan the whole parse list.
    match_lines: dict[tuple[int, str], list[int]] = {}
    match_counts: dict[str, int] = {}
    match_counts_by_group: dict[tuple[int, str], int] = {}
    for k, p in enumerate(parsed):
        if isinstance(p, tuple) and p[0] == "m":
            match_lines.setdefault((group_of[k], p[1]), []).append(p[2])
            match_counts[p[1]] = match_counts.get(p[1], 0) + 1
            group_key = (group_of[k], p[1])
            match_counts_by_group[group_key] = match_counts_by_group.get(group_key, 0) + 1
    for positions in match_lines.values():
        positions.sort()
    for index, line in enumerate(lines):
        if "-" not in line[: longest + 1]:
            continue
        for tried, m in enumerate(_GREP_CTX_SPLIT_RE.finditer(line, 0, longest + 12)):
            if tried == _GREP_CTX_SPLITS:
                break
            if m.start() in lengths and line[: m.start()] in known:
                tail = line[m.end() + 1 :]
                # ``path-YYYY-MM-DD:N:`` is a match row for the dated rotation
                # of ``path``, not context line YYYY of ``path``. A real ISO
                # date in context text is followed by whitespace, not ``:N:``.
                # The two readings are genuinely ambiguous when the context
                # body opens with a timestamp, so independent evidence decides:
                # a match of the base file adjacent inside the same `--` group
                # supports the context reading; sibling rows of the rotated
                # path support the rotated-file reading — same-group siblings
                # for the ambiguity call, any-group siblings to keep the
                # provisional match. Rotated matches in a different `--` group
                # are a separate search and cannot veto the local context
                # reading. With both readings supported, or neither, the row is
                # marked ambiguous rather than given a source location it may
                # not have — the adapter then preserves the input verbatim.
                if len(m.group(1)) == 4 and _GREP_ROTATION_TAIL_RE.match(tail):
                    base = line[: m.start()]
                    ctx_lineno = int(m.group(1))
                    own_parse = parsed[index]
                    rotated = own_parse[1] if isinstance(own_parse, tuple) else None
                    positions = match_lines.get((group_of[index], base), [])
                    at = bisect.bisect_left(
                        positions, ctx_lineno - _GREP_CTX_EVIDENCE_WINDOW
                    )
                    adjacent = (
                        at < len(positions)
                        and positions[at] <= ctx_lineno + _GREP_CTX_EVIDENCE_WINDOW
                    )
                    supported = (
                        rotated is not None and match_counts.get(rotated, 0) > 1
                    )
                    same_group_supported = (
                        rotated is not None
                        and match_counts_by_group.get((group_of[index], rotated), 0) > 1
                    )
                    if adjacent and same_group_supported:
                        # Both readings carry independent evidence inside this
                        # `--` group — a base-file match near the year AND
                        # sibling rows of the rotated path — so the row is
                        # genuinely ambiguous. Mark it so the adapter
                        # preserves the input verbatim rather than inventing
                        # a source location.
                        parsed[index] = _GREP_AMBIGUOUS
                        break
                    if not adjacent:
                        if supported:
                            break
                        parsed[index] = _GREP_AMBIGUOUS
                        break
                    # A match row and a context row cannot share a line
                    # number: when the base file already has a match AT the
                    # claimed context line, the context reading is refuted.
                    # Proximity alone cannot rescue it — a lone rotated-path
                    # match reads identically — so the row stays unparsed and
                    # the adapter preserves the input verbatim rather than
                    # dropping the rotated match or minting a bogus context
                    # row at a line that is already a match.
                    at_line = bisect.bisect_left(positions, ctx_lineno)
                    if at_line < len(positions) and positions[at_line] == ctx_lineno:
                        parsed[index] = _GREP_AMBIGUOUS
                        break
                parsed[index] = ("c", line[: m.start()], int(m.group(1)), tail)
                break
    return parsed

def _grouped_grep_heading(line: str) -> tuple[str, int | None] | None:
    """The path and declared match count of a grouped-grep heading, when path-shaped."""
    # Cap before the suffix regex: a long whitespace/count tail is not a path
    # heading, and must not be scanned repeatedly or converted as a huge int.
    if len(line) > _GREP_PATH_MAX + 32:
        return None
    counted = _GROUPED_GREP_COUNT_RE.search(line)
    path = line[: counted.start()] if counted else line
    windows_drive = re.match(r"^[A-Za-z]:[\\/]", path) is not None
    if len(path) > _GREP_PATH_MAX or ":" in (path[2:] if windows_drive else path) or not _pathish(path):
        return None
    return path, int(counted.group(1)) if counted else None

@dataclass
class _GroupedGrepEntry:
    """One ``path  (N matches)`` heading's rows plus its omission accounting.

    ``kept``/``omitted`` track the group's accounted matches so a marker can
    be told apart as per-file (count still owed) or cross-file;
    ``unparsed_marker`` records a marker without a verifiable ``N matches``
    count, and ``markers`` preserves ``(rows seen, raw line)`` pairs so
    re-rendering can carry prior omissions forward at their original
    position instead of undercounting or moving a claim across a kept row.
    """

    path: str
    declared: int | None
    rows: list[re.Match[str]]
    kept: int = 0
    omitted: int = 0
    unparsed_marker: bool = False
    markers: list[tuple[int, str]] = field(default_factory=list)


def _grouped_rows_follow(
    lines: list[str],
    start: int,
    *,
    bare_ok: bool = True,
    declared_grep: bool = False,
    min_rows: int = 1,
) -> bool:
    """Corroborating match/context rows appear in the input ahead.

    ``min_rows == 1`` (default) keeps the original contract: an indented
    row-shaped line before the next top-level line. Explicit ``L<N>`` rows
    and ``N-`` context rows always corroborate — a YAML numeric key has the
    ``N:`` shape, not those. Bare ``N:`` rows corroborate only when
    ``bare_ok`` (the heading's ``(N matches)`` count) or ``declared_grep``
    (the caller identified the payload as grep output) says they are match
    rows rather than YAML keys.

    ``min_rows > 1`` counts corroborating rows ahead instead of stopping
    at the first row: under an uncounted heading a lone ``L1:`` YAML key
    must not by itself prove numbered grep output, so the evidence bar
    matches the grouped parser's own minimum-row requirement. Evidence is
    extract-wide but anchored: the diagnostic's own group must introduce a
    corroborating row before later groups can supplement the count, and a
    later top-level heading that directly introduces its own numbered-row
    body keeps it going, so several short but valid file groups still
    corroborate — while a heading with no rows beneath it, a blank line,
    or unrelated top-level content ends the run. Inside each group the
    same bound applies per run: prose and
    diagnostic lines are tolerated before the first numbered row, and
    once rows begin only a mapping-key line at the row indentation or
    shallower (``section_b:``, ``"phase one":``, ``phase two:``) ends
    that run — wrapped match prose and deeper continuations are
    transparent, so keys across nested sections cannot pool while a
    match split over several lines still corroborates. Each accepted
    file-group boundary restarts the row-run indentation bound so a
    differently indented later group cannot inherit it. Omission markers
    are canonical group content — they neither count nor break a run."""
    # Index walk, not ``lines[start:]``: a slice copies a reference per
    # remaining line, so marker-dense extracts paid quadratic lookahead.
    corroborates_bare = bare_ok or declared_grep
    if min_rows > 1 and not _grouped_group_rows_ahead(
        lines, start, corroborates_bare=corroborates_bare
    ):
        # Later validated groups may supplement the diagnostic's own
        # group, but they cannot supply all the evidence: the group the
        # diagnostic sits in must introduce a corroborating row itself.
        return False
    seen = 0
    rows_begun = False
    row_indent = 0
    for index in range(start, len(lines)):
        nxt = lines[index]
        if not nxt.strip():
            return False
        indented = nxt[:1].isspace()
        is_marker = (
            _GROUPED_GREP_ANY_MARKER_RE.match(nxt) is not None
            or _GROUPED_GREP_BARE_MARKER_RE.match(nxt) is not None
        )
        if not indented:
            if min_rows == 1:
                return False
            if is_marker:
                continue
            # A later file group can still corroborate the extract, but
            # only when its heading directly introduces numbered rows —
            # unrelated top-level content still ends the evidence run,
            # and the new group's bare ``N:`` rows corroborate only under
            # its own declared count (or a declared grep payload), not
            # the diagnostic group's.
            heading = _grouped_grep_heading(nxt)
            group_bare = declared_grep or (
                heading is not None and heading[1] is not None
            )
            if heading is None or not _grouped_group_rows_ahead(
                lines, index + 1, corroborates_bare=group_bare
            ):
                return False
            # Each accepted file group starts its own row run: the
            # indentation bound must not leak across the boundary, or a
            # differently indented nested section could keep pooling.
            rows_begun = False
            row_indent = 0
            corroborates_bare = group_bare
            continue
        if is_marker:
            continue
        row = _GROUPED_GREP_ROW_RE.match(nxt)
        if row is not None:
            if not rows_begun:
                rows_begun = True
                row_indent = len(nxt) - len(nxt.lstrip())
            explicit = row.group(0).lstrip().startswith("L")
            if explicit or row.group(2) == "-" or corroborates_bare:
                seen += 1
                if seen >= min_rows:
                    return True
            continue
        if rows_begun:
            key = _GROUPED_GREP_SECTION_KEY_RE.match(nxt)
            if (
                key is not None
                and len(nxt) - len(nxt.lstrip()) <= row_indent
            ):
                seen = 0
                rows_begun = False
    return False


def _grouped_group_rows_ahead(
    lines: list[str], start: int, *, corroborates_bare: bool
) -> bool:
    """A top-level heading introduces extract evidence only when a
    corroborating numbered row follows before the group's own boundary —
    a blank line or another top-level line. Markers and pre-row prose
    stay transparent, matching the main lookahead's tolerance."""
    for index in range(start, len(lines)):
        nxt = lines[index]
        if not nxt.strip() or not nxt[:1].isspace():
            return False
        if (
            _GROUPED_GREP_ANY_MARKER_RE.match(nxt) is not None
            or _GROUPED_GREP_BARE_MARKER_RE.match(nxt) is not None
        ):
            continue
        row = _GROUPED_GREP_ROW_RE.match(nxt)
        if row is not None:
            explicit = row.group(0).lstrip().startswith("L")
            if explicit or row.group(2) == "-" or corroborates_bare:
                return True
    return False


def _grouped_prior_rows_corroborate(
    grouped: list[_GroupedGrepEntry],
    *,
    declared_grep: bool,
    min_rows: int,
) -> bool:
    r"""Rows already collected before an indented diagnostic line answer
    to the same evidence rules the forward lookahead applies.

    Each row corroborates through its own group's eligibility — explicit
    \L<N>\ and \N-\ rows always, bare \N:\ rows only when that
    group's heading declared a match count or the caller declared grep
    output. The diagnostic's own group — the last entry — must contribute
    a corroborating row before the extract-wide count can reach
    \min_rows\: rows confined to earlier groups cannot validate a later
    heading that has introduced none, and raw row presence anywhere in
    the extract is not proof on its own.
    """
    seen = 0
    own = grouped[-1]
    own_corroborated = False
    for entry in grouped:
        group_bare = declared_grep or entry.declared is not None
        for row in entry.rows:
            explicit = row.group(0).lstrip().startswith("L")
            if not (explicit or row.group(2) == "-" or group_bare):
                continue
            seen += 1
            if entry is own:
                own_corroborated = True
            if own_corroborated and seen >= min_rows:
                return True
    return False


def _grouped_grep_parsed(
    text: str, meta: dict[str, Any] | None = None, *, declared_grep: bool = False
) -> list[tuple[str, str, tuple[str, str, int, str] | None]] | None:
    """Canonical ``path:N:text`` lines, original rows, and direct parses for path-grouped
    grep output. The heading already names each row's file, so the parse is exact — the
    flat-input heuristic in ``_grep_parse_lines`` must not re-read it: a ``-digits-``
    inside the file name (rotations, backups) would be mistaken for a context delimiter
    and the row would be filed under a different file.

    Hosts and marker-free adapter output may group matches as a path heading followed by
    indented ``N: text`` (or canonical ``L<N>:``/``L<N>-``) rows. Adapter output can also
    carry indented ``[…] N matches omitted …]`` markers for dropped runs, and a compact
    cross-file marker for files that kept no rows at all. Accept the whole shape — every
    line a heading, row or omission marker, every heading has rows, enough rows that
    ordinary indented prose is not mistaken for search output — and keep marker
    accounting apart from the rows: a marker reached while its group still owes matches
    is that group's own omission (its ``N`` joins the heading's count check); once the
    group is complete, or before the first heading, the marker summarizes files with no
    heading and is kept out of every group's rows.

    ``meta``, when given, receives the provenance a re-render needs to keep the
    counts honest: ``groups`` lists ``(path, declared count, parsed omissions,
    unparsed-marker flag, (rows-seen, raw marker line) pairs)`` per heading in
    order, and ``cross`` the ``(groups-preceding, raw marker line)`` pairs that
    belonged to no group. Without it the parse is unchanged for detection
    callers.
    """
    lines = text.splitlines()
    if len(lines) < _GROUPED_GREP_MIN_ROWS + 1:
        return None
    grouped: list[_GroupedGrepEntry] = []
    cross_markers: list[tuple[int, str]] = []
    current: _GroupedGrepEntry | None = None
    row_style = None
    for index, line in enumerate(lines):
        if not line.strip():
            return None
        row = _GROUPED_GREP_ROW_RE.match(line)
        if row is not None:
            if current is None:
                return None
            style = row.group(0).lstrip().startswith("L")
            if row_style is None:
                row_style = style
            elif row_style != style:
                return None
            current.rows.append(row)
            if row.group(2) == ":":
                current.kept += 1
            continue
        if line[:1].isspace():
            # Indented non-row: acceptable only as an omission marker.
            # Diagnostics or continuation prose mean this is not canonical
            # grouped output — the parse fails open rather than silently
            # dropping caller text. With groups already open the flag lets
            # the adapter preserve the extract verbatim: declining to
            # generic scoring would drop the rows a file:line query named.
            # The flag waits for a numbered row — already seen or still
            # ahead: a path heading over indented source text
            # (``rg --heading --no-line-number``, a filename introducing
            # prose) has no grep rows at all, so generic scoring — not
            # verbatim preservation — is the honest fallback there. A
            # diagnostic ahead of a group's first row still flags: those
            # rows exist, the parse just cannot reach them. Bare ``N:``
            # rows ahead corroborate under a counted heading or when the
            # caller declares grep output — under an uncounted path they
            # are indistinguishable from YAML numeric keys, so unhinted
            # input needs the parser's minimum-row evidence instead: a
            # lone ``L1:`` key must not pin the whole document.
            if not (
                _GROUPED_GREP_ANY_MARKER_RE.search(line)
                or _GROUPED_GREP_BARE_MARKER_RE.match(line)
            ):
                if meta is not None and grouped:
                    bare_corroborates = (
                        grouped[-1].declared is not None or declared_grep
                    )
                    min_rows = (
                        1
                        if bare_corroborates
                        else _GROUPED_GREP_MIN_ROWS
                    )
                    if _grouped_prior_rows_corroborate(
                        grouped,
                        declared_grep=declared_grep,
                        min_rows=min_rows,
                    ) or _grouped_rows_follow(
                        lines,
                        index + 1,
                        bare_ok=bare_corroborates,
                        declared_grep=declared_grep,
                        min_rows=min_rows,
                    ):
                        meta["diagnostic"] = True
                return None
            # Attribute its count to the current group only while the
            # heading's ``(N matches)`` is still owed; a marker past that
            # point — or ahead of the first heading — covers files with no
            # heading of their own.
            if current is not None and (
                current.declared is None
                or current.kept + current.omitted < current.declared
            ):
                counted = _GROUPED_GREP_OMISSION_RE.search(line)
                if counted is None:
                    current.unparsed_marker = True
                else:
                    current.omitted += int(counted.group(1))
                current.markers.append((len(current.rows), line))
                continue
            cross_markers.append((len(grouped), line))
            continue
        if line.endswith(":"):
            return None
        if (
            (
                _GROUPED_GREP_ANY_MARKER_RE.match(line) is not None
                or _GROUPED_GREP_BARE_MARKER_RE.match(line) is not None
            )
            and not _grouped_rows_follow(lines, index + 1)
        ):
            # A whole-line ``[… … omitted …]`` summary with no rows beneath
            # it is cross-file. Bracketed text that DOES head rows — a path
            # like ``[... files/omitted ...]`` — falls through to the heading
            # parse instead of being eaten as a marker and orphaning them.
            cross_markers.append((len(grouped), line))
            continue
        heading = _grouped_grep_heading(line)
        if heading is None or (current is not None and not current.rows):
            return None
        current = _GroupedGrepEntry(heading[0], heading[1], [])
        grouped.append(current)
    total_rows = sum(len(entry.rows) for entry in grouped)
    if total_rows < _GROUPED_GREP_MIN_ROWS or any(not entry.rows for entry in grouped):
        return None

    if meta is not None:
        meta["groups"] = [
            (entry.path, entry.declared, entry.omitted, entry.unparsed_marker, entry.markers)
            for entry in grouped
        ]
        meta["cross"] = cross_markers

    out: list[tuple[str, str, tuple[str, str, int, str] | None]] = []
    for entry in grouped:
        if entry.declared is not None:
            if entry.unparsed_marker:
                # A marker without a verifiable ``N matches`` count still means
                # omissions exist; the kept rows can never exceed the total.
                if entry.declared < entry.kept:
                    return None
            elif entry.declared != entry.kept + entry.omitted:
                return None
        for row in entry.rows:
            sep = ":" if row.group(2) == ":" else "-"
            kind = "m" if sep == ":" else "c"
            lineno = int(row.group(1))
            body = row.group(3)
            out.append((f"{entry.path}{sep}{row.group(1)}{sep}{body}", row.group(0), (kind, entry.path, lineno, body)))
    return out

def _grouped_grep_rows(text: str) -> list[tuple[str, str]] | None:
    """Canonical rows and original rows for path-grouped grep output, without parses."""
    parsed = _grouped_grep_parsed(text)
    return [(line, raw) for line, raw, _ in parsed] if parsed is not None else None

def detect_grep_lines(text: str) -> bool:
    """≥70% of the non-blank lines are grep rows, or the whole text is path-grouped grep output."""
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if not text:
        return False
    grouped_parsed = _grouped_grep_parsed(text)
    rows = [line for line, _, _ in grouped_parsed] if grouped_parsed is not None else [raw for raw in text.split("\n") if raw.strip()]
    total = len(rows)
    ok = real = 0
    unresolved: list[str] = []
    parsed_input: list[tuple[str, str, int, str] | _AmbiguousGrepRow | None]
    if grouped_parsed is not None:
        parsed_input = [parse for _, _, parse in grouped_parsed]
    else:
        parsed_input = _grep_parse_lines(rows)
    for raw, parsed in zip(rows, parsed_input):
        if raw == "--":
            ok += 1
        elif parsed is None or isinstance(parsed, _AmbiguousGrepRow):
            unresolved.append(raw)
        else:
            ok += 1
            if parsed[0] == "m":
                real += 1
    if unresolved and ok / total < 0.70:
        # A row the ambiguity pass left unresolved still has grep shape —
        # count it so dated-rotation output is not misrouted to a table
        # adapter. It never counts as a match: its location is unknown.
        ok += sum(1 for raw in unresolved if _grep_parse_line(raw) is not None)
    return total >= 2 and real >= 1 and ok / total >= 0.70
