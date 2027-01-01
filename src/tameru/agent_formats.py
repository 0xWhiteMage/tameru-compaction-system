"""Agent-output format detection and adapters (v1.4.0, E4/E5).

What an agent's tool results actually look like: ``cat -n`` / Hermes
``read_file`` reads (a line-number gutter), source code, unified diffs,
``grep``/``rg`` output and test-runner output. None of these is a table, and
the generic CSV/TSV/YAML detectors mistake them for one (a numbered read is a
two-column TSV; Python is "YAML"; a JS file with a comma in its first line is
a CSV). This module owns

* the detectors that run BEFORE the table detectors (numbered gutter, code,
  diff, grep) and the guards that stop code being read as a table;
* two extractive adapters, :func:`adapt_unified_diff` (whole hunks, never a
  split -/+ pair) and :func:`adapt_grep_lines` (grouped by file);
* :func:`preprocess_test_output` (pytest, jest, go test, cargo test);
* :func:`apply_agent_adapters`, the one entry point ``compress_context`` calls.

Stdlib only, deterministic, linear in the input (no per-line regex over the
whole text more than once). Gap markers are ``gap_marker(omitted_chars,
total_chars)`` callables, as in ``compress_context``; with ``None`` each cut
gets a plain ``[… N hunks omitted …]`` style marker.
"""
from __future__ import annotations

import bisect
import csv
import re
import statistics
from dataclasses import asdict, dataclass
from typing import Callable, Iterator

from ._fingerprint_patterns import _DIGITS_RE
from .content_cache import _engine_version, content_memo
from .contract_gates import query_has_distinctive_selectors
from .gap_kind import call_gap_marker
from .regex_cache import cached_compile
from .supersession import _scan_cached
from .unicode_profile import matching_shadow

GapMarker = Callable[[int, int], str]


@dataclass(frozen=True)
class AdapterResult:
    """Outcome of an adapter: the (possibly shortened) text plus accounting."""

    format: str
    text: str
    total_records: int = 0
    kept_records: int = 0
    reason: str = ""
    hit: bool = True  # False: a distinctive query selected nothing (orientation cut only)
    preserve_input: bool = False  # True: input rows defy safe selection; keep everything

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _plural(count: int, noun: str) -> str:
    if count == 1:
        return f"{count} {noun}"
    return f"{count} {noun}{'es' if noun.endswith(('ch', 's')) else 's'}"


def _marker(
    gap_marker: GapMarker | None, omitted_chars: int, total: int, default: str, kind: str = "other",
) -> str:
    if gap_marker is None:
        return default
    return str(call_gap_marker(gap_marker, omitted_chars, total, kind))


def _inlines(gap_marker: GapMarker | None, marker: str, dropped: str) -> bool:
    """v1.4.1: an opt-in caller marker (``InliningGapMarker``) that is not shorter
    than the text it would replace keeps that text instead."""
    return bool(getattr(gap_marker, "inline_short", False)) and len(marker) >= len(dropped)


# ---------------------------------------------------------------------------
# Query selectors (lazy import: format_adapters imports this module).
# ---------------------------------------------------------------------------


class _Matcher:
    """Case-insensitive, boundary-aware multi-selector matcher."""

    def __init__(self, selectors: tuple[str, ...]):
        self.empty = not selectors
        self._rx: list[re.Pattern[str]] = []
        self._plain: list[str] = []
        for selector in selectors:
            if selector[:1].isascii() and selector[-1:].isascii():
                self._rx.append(
                    cached_compile(rf"(?<![\w]){re.escape(selector)}(?![\w])", re.IGNORECASE)
                )
            else:
                self._plain.append(selector)

    def hit(self, text: str) -> bool:
        if self.empty:
            return False
        shadow = text if text.isascii() else matching_shadow(text)
        if any(rx.search(shadow) for rx in self._rx):
            return True
        return any(sel in shadow for sel in self._plain)

    def selective_hits(
        self, candidates: list[tuple[int, str]], total: int,
    ) -> list[int]:
        """Return candidate indices matched by selectors hitting <=20% of ``total``."""
        max_hits = total // 5
        if self.empty or not candidates or max_hits <= 0:
            return []
        shadows = [
            (idx, text if text.isascii() else matching_shadow(text))
            for idx, text in candidates
        ]
        matched: set[int] = set()
        for rx in self._rx:
            hits: list[int] = []
            saturated = False
            for idx, shadow in shadows:
                if rx.search(shadow):
                    hits.append(idx)
                    if len(hits) > max_hits:
                        saturated = True
                        break
            if hits and not saturated:
                matched.update(hits)
        for sel in self._plain:
            hits = []
            saturated = False
            for idx, shadow in shadows:
                if sel in shadow:
                    hits.append(idx)
                    if len(hits) > max_hits:
                        saturated = True
                        break
            if hits and not saturated:
                matched.update(hits)
        if not matched:
            return []
        return [idx for idx, _ in candidates if idx in matched]


def _matcher_for(query: str) -> _Matcher:
    from .format_adapters import _query_selectors

    return _Matcher(_query_selectors(query or ""))


# ---------------------------------------------------------------------------
# E4: numbered gutter and code detection.
# ---------------------------------------------------------------------------

# `cat -n` ("   12\t..."), Hermes read_file ("12|..."), some readers ("12: ...").
GUTTER_RE = re.compile(r"^\s*\d+(?:\t|\||:[ \t])")
_GUTTER_TAB_RE = re.compile(r"^\s*\d+\t")
_GUTTER_PIPE_RE = re.compile(r"^\s*\d+\|")
NUMBERED_RATIO = 0.60


def strip_gutter(line: str) -> str:
    """``line`` without its line-number gutter (unchanged when it has none)."""
    return GUTTER_RE.sub("", line, count=1)


def numbered_gutter_ratio(lines: list[str]) -> float:
    nonblank = [ln for ln in lines if ln.strip()]
    if not nonblank:
        return 0.0
    return sum(1 for ln in nonblank if GUTTER_RE.match(ln)) / len(nonblank)


def _consistent_delimiter_table(lines: list[str], delimiter: str) -> bool:
    """True when ≥80% of ``lines`` carry the same count (≥2) of ``delimiter``:
    a real table whose first column happens to be numeric, not a gutter.
    A line whose first field after the gutter is blank or indented (tab- or
    space-indented code: ``"12\t\treturn x"``) is code, not a row."""
    counts: dict[int, int] = {}
    for ln in lines:
        c = ln.count(delimiter)
        if delimiter == "\t" and GUTTER_RE.sub("", ln, count=1)[:1] in (" ", "\t"):
            c = 0
        counts[c] = counts.get(c, 0) + 1
    if not counts:
        return False
    mode, share = max(counts.items(), key=lambda kv: (kv[1], -kv[0]))
    return mode >= 2 and share / len(lines) >= 0.8


def is_numbered_code(text: str) -> bool:
    """≥60% of the non-blank lines start with a line-number gutter."""
    lines = [ln for ln in text.split("\n") if ln.strip()]
    if len(lines) < 2:
        return False
    if numbered_gutter_ratio(lines) < NUMBERED_RATIO:
        return False
    tab = sum(1 for ln in lines if _GUTTER_TAB_RE.match(ln))
    pipe = sum(1 for ln in lines if _GUTTER_PIPE_RE.match(ln))
    if tab >= pipe and tab and _consistent_delimiter_table(lines, "\t"):
        return False  # "1\tAlice\t30": a TSV with an id column
    if pipe > tab and pipe and _consistent_delimiter_table(lines, "|"):
        return False  # "1|x|y": a pipe table
    return True


# Lines that open with a code keyword. A keyword immediately followed by a
# colon ("if: ${{ ... }}", "from: 2020") is a YAML key, not code; "else:",
# "try:" and "finally:" are the one-word Python statements.
_CODE_KW_RE = re.compile(
    r"^\s*(?:"
    r"(?:import|from|def|class|function|const|let|var|return|if|for|while|elif|"
    r"except|with|package|fn|pub|public|private|protected|async|export|switch|"
    r"struct|impl|func|interface|enum|yield|raise|assert|lambda|using|namespace)\b(?!\s*[:,])"
    r"|(?:else|try|finally)\s*:\s*$|else\s*\{|#include\b|#define\b"
    r")"
)
_SQL_LIKE_RE = re.compile(
    r"(?im)^[^\S\n]*(?:CREATE|INSERT|UPDATE|DELETE|SELECT|ALTER|DROP)\b"
)
_STANDALONE_CLOSERS = frozenset({"}", "};", "})", "});", ");", "],", "},"})


def code_scores(text: str) -> tuple[float, float, int]:
    """``(strong, semicolon, n)`` for the non-blank, non-fenced lines of text.

    ``strong`` is the share of lines that open with a code keyword or end in
    ``{``, ``):`` or a standalone closing brace; ``semicolon`` the share ending
    in ``;``. ``n`` is the number of lines scored.
    """
    strong = semi = n = 0
    in_fence = False
    for raw in text.split("\n"):
        line = raw.strip()
        if not line:
            continue
        if line.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        n += 1
        if (
            _CODE_KW_RE.match(raw)
            or line.endswith(("{", "):"))
            or line in _STANDALONE_CLOSERS
        ):
            strong += 1
        elif line.endswith(";"):
            semi += 1
    if not n:
        return 0.0, 0.0, 0
    return strong / n, semi / n, n


def looks_like_code(text: str) -> bool:
    """Source code (Python, JS/TS, C-family, Go, Rust ...), judged by lines.

    Not triggered by SQL scripts (``;``-terminated statements) or prose."""
    strong, semi, n = code_scores(text)
    if n < 4:
        return False
    if strong >= 0.25:
        return True
    return semi >= 0.5 and not _SQL_LIKE_RE.search(text)


# Compiler/test/runtime diagnostics of many languages (file:line errors, error codes, frames, signals).
DIAGNOSTIC_CODE_LINE_RE = re.compile(
    # The ``[\w./\\-]+`` alternatives open with a lookbehind so a match can
    # only start at the head of a run — without it every offset inside a long
    # dotted run rescans the run (quadratic on crafted input).
    r"(?<![\w./\\-])[\w./\\-]+\.\w{1,8}:\d+(?::\d+)?:\s*(?:fatal\s+)?(?:error|warning)\b"
    r"|(?<![\w./\\-])[\w./\\-]+\.\w{1,8}\(\d+(?:,\d+)?\):\s*(?:error|warning)\b"
    r"|\berror\[E\d{4}\]"
    r"|\b(?:error|warning)\s+(?:TS|CS|MSB|NU)\d{3,5}\b"
    r"|^\s*[ew]:\s+(?:file://)?\S+:\d+:\d+\s"
    r"|^E: (?:Unable to|Could not|Couldn't|Failed|Package|Version|Sub-process|Unmet|Broken|The repository|Some index files|dpkg|Conflicting|Release file)"
    r"|\bthread '[^'\n]*' panicked at\b"
    r"|\b(?:PHP\s+)?(?:Fatal error|Parse error):"
    r"|^\s*(?:\w+::)*\w*(?:Error|Exception)\s+\("
    r"|\b(?:SIGSEGV|SIGABRT|SIGBUS|SIGILL|SIGFPE|Segmentation fault)\b"
    r"|^\s*Failure/Error:"
    r"|^\s*\S+\s+>\s+\S.*\bFAILED$"
    r"|\bFailed asserting that\b"
    r"|\bexpected:\s*<[^>\n]*>\s*but was:\s*<"
    r"|^\s+(?:expected|got|actual|Expected|Received|Actual|but was):\s+\S"
    r"|^\s+at\s+[\w$.<>/\[\] ]+\([^()\n]*:\d+(?::\d+)?\)"
    r"|^#\d+\s+(?:0x[0-9a-f]+\s+in\s+)?\S+.*\bat\s+\S+:\d+"
    r"|^#\d+\s+\S+\.php\(\d+\):"
    r"|(?<![\w./\\-])[\w./\\-]+\.\w{1,8}:\d+:in\s+[`'(]"
    r"|\bmake(?:\[\d+\])?: \*\*\* .*\bError \d+"
    r"|: command not found$"
    r"|\bPermission denied\b"
    # eslint/stylelint stylish: "  42:7  error  msg  rule"
    r"|^\s+\d+:\d+\s+error\s+\S"
    # Elixir Logger / lowercase bracketed level
    r"|\[error\]"
    # Elixir exception head: "** (KeyError) ..."
    r"|^\*\* \([\w.]+\)"
    # npm (v6-v9 "ERR!", v10+ "error")
    r"|^npm (?:ERR!|error) "
    # kubectl get pods: a status row "<name>  0/1  CrashLoopBackOff  ..."
    r"|^\S+\s+\d+/\d+\s+(?:CrashLoopBackOff|ImagePullBackOff|ErrImagePull|OOMKilled|CreateContainerConfigError|Error)\s"
    # kubectl events: "Warning  BackOff  2m  kubelet  ..."
    r"|^\s*Warning\s+(?:Failed\w*|BackOff|Unhealthy|Evicted)\s"
    # terraform diagnostics box: "│ Error: Invalid count argument"
    r"|^[│|]\s*Error:\s"
    # jest/vitest failing file head: " FAIL  src/x.test.ts"
    r"|^\s*FAIL\s+\S+\.(?:test|spec)\.[cm]?[jt]sx?\b"
    # jest failing test title: "  ● suite › test"
    r"|^\s*● \S.*›"
    # dotnet test failed case
    r"|^\s+Failed\s+[\w.`<>,+]+\s+\[[\d.]+\s*m?s\]"
    # dotnet test summary
    r"|^Failed!\s+-\s+Failed:"
)
_DIAGNOSTIC_LOCALE_RE = re.compile(
    r"(?:エラー|错误|錯誤|异常|異常|오류|에러|致命的)"
    r"|\b(?:FEHLER|ERREUR|ОШИБКА|ERRORE|FOUT|BŁĄD)\b"
)
DIAGNOSTIC_LINE_RE = re.compile(DIAGNOSTIC_CODE_LINE_RE.pattern + "|" + _DIAGNOSTIC_LOCALE_RE.pattern)
# Every DIAGNOSTIC_LINE_RE match contains one of these literals (perf prefilter; keep in sync).
_DIAGNOSTIC_HINT_RE = re.compile(
    r"error|warning|e:|w:|panicked|Fatal|Parse|Error|Exception|SIG|Segmentation|Failure/|FAILED|make|command not found|Permission denied|ERR!|npm error|\*\* \(|Failed|BackOff|ErrImage|OOMKilled|CreateContainer|Unhealthy|Evicted|FAIL|●|E: "
    r"|Failed asserting|but was|xpected:|got:|ctual:|Received:|at |#|:in "
    r"|エラー|错误|錯誤|异常|異常|오류|에러|致命的|FEHLER|ERREUR|ОШИБКА|ERRORE|FOUT|BŁĄD"
)


def is_diagnostic_line(line: str, *, code_only: bool = False) -> bool:
    """``DIAGNOSTIC_LINE_RE`` (or ``DIAGNOSTIC_CODE_LINE_RE`` when ``code_only``) matches ``line[:4096]``."""
    head = line[:4096]
    if _DIAGNOSTIC_HINT_RE.search(head) is None:
        return False
    rx = DIAGNOSTIC_CODE_LINE_RE if code_only else DIAGNOSTIC_LINE_RE
    return rx.search(head) is not None

KUBECTL_STATUS_LINE_RE = re.compile(
    r"^\S+\s+\d+/\d+\s+(?:CrashLoopBackOff|ImagePullBackOff|ErrImagePull|OOMKilled|CreateContainerConfigError|Error)\s"
    r"|^\s*Warning\s+(?:Failed\w*|BackOff|Unhealthy|Evicted)\s"
)


def is_kubectl_status_line(line: str) -> bool:
    """A kubectl pod status row ("<name>  0/1  CrashLoopBackOff ...") or Warning event row: diagnostics that steer
    compression, but per-pod state rather than a distinct failure a summary must carry (see ``error_fingerprints``)."""
    return KUBECTL_STATUS_LINE_RE.search(line[:4096]) is not None


def _head_lines(text: str, limit: int) -> Iterator[str]:
    start = 0
    for _ in range(limit):
        end = text.find("\n", start)
        if end == -1:
            yield text[start:]
            return
        yield text[start:end]
        start = end + 1


def looks_like_diagnostics(text: str) -> bool:
    hits = 0
    for line in _head_lines(text, 2000):
        if is_diagnostic_line(line):
            hits += 1
            if hits >= 2:
                return True
    return False

_STACK_TRACE_LINE_RE = re.compile(
    r"^(?:goroutine \d+ \[[^\]]*\]:\s*$"
    r"|Traceback \(most recent call last\):"
    r"|\s+at [\w$.<>]+\(.*\)\s*$"
    r"|\t\S+\.go:\d+(?: \+0x[0-9a-f]+)?\s*$)"
)


def looks_like_stack_trace(text: str) -> bool:
    """A Go goroutine header or Python traceback head, or two
    Java/Go frame lines: stack-trace text, never YAML."""
    hits = 0
    for line in _head_lines(text, 5000):
        m = _STACK_TRACE_LINE_RE.match(line)
        if m is None:
            continue
        if line.startswith(("goroutine ", "Traceback")):
            return True
        hits += 1
        if hits >= 2:
            return True
    return False

def code_vetoes_yaml(text: str) -> bool:
    """Code lines count against YAML: a text with a real share of them is not."""
    strong, semi, n = code_scores(text)
    return n >= 3 and (strong >= 0.15 or semi >= 0.5)


def delimited_columns_stable(lines: list[str], *, delimiter: str = ",") -> bool:
    """A table keeps one column count on ≥80% of the sampled lines (and ≥3)."""
    counts: dict[int, int] = {}
    sample = [ln for ln in lines if ln.strip()][:40]
    if not sample:
        return False
    for ln in sample:
        try:
            width = len(next(csv.reader([ln], delimiter=delimiter)))
        except (csv.Error, StopIteration):
            width = -1
        counts[width] = counts.get(width, 0) + 1
    mode, share = max(counts.items(), key=lambda kv: (kv[1], kv[0]))
    return mode >= 3 and share / len(sample) >= 0.8


def rejects_table(text_or_lines: str | list[str], *, stable_columns: bool = True) -> bool:
    """``True`` when the text must NOT be read as CSV/TSV: it is numbered
    code, it has code lines, or (``stable_columns``) its column count is not
    stable."""
    lines = text_or_lines.split("\n") if isinstance(text_or_lines, str) else text_or_lines
    sample = [ln for ln in lines if ln.strip()][:200]
    if is_numbered_code("\n".join(sample)):
        return True
    code_like = sum(
        1
        for ln in sample[:40]
        if _CODE_KW_RE.match(ln) or ln.rstrip().endswith(("{", "}", ";", "):"))
    )
    if code_like >= 2 and code_like / max(1, len(sample[:40])) >= 0.15:
        return True
    return stable_columns and not delimited_columns_stable(sample)


# ---------------------------------------------------------------------------
# Detectors: unified diff and grep/rg output.
# ---------------------------------------------------------------------------

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_HUNK_ANY_RE = re.compile(r"(?m)^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")
_DIFF_FILE_RE = re.compile(r"(?m)^diff --git |^--- \S[^\n]*\n\+\+\+ ")
_DIFF_STATS_RE = re.compile(r"^# \S.*: \+\d+ -\d+ in \d+ hunks?$")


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
_GROUPED_GREP_ROW_RE = re.compile(r"^\s+L?(\d+)([:-])\s?(.*)$")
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
                # means a real context window; sibling rows of the rotated path
                # inside that same group mean the file was really searched —
                # rotated matches in a different `--` group are a separate
                # search and cannot veto the local context reading. With
                # neither, the row is left unparsed rather than given a source
                # location it may not have — the adapter then preserves the
                # input verbatim.
                if len(m.group(1)) == 4 and _GREP_ROTATION_TAIL_RE.match(tail):
                    base = line[: m.start()]
                    ctx_lineno = int(m.group(1))
                    rotated = parsed[index][1] if isinstance(parsed[index], tuple) else None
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
                        # genuinely ambiguous. Keep the rotated-file match
                        # rather than refile it as base-file context at a
                        # bogus line.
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
    extract-wide: a later top-level heading that directly introduces its
    own numbered-row body keeps the count going, so several short but
    valid file groups still corroborate — provided the diagnostic's own
    group contributed a corroborating row first, and each later group's
    bare-row eligibility follows its own heading's declared count. A
    heading with no rows beneath it, a blank line, or unrelated top-level
    content ends the run. Inside each group the same bound applies per
    run: prose and diagnostic lines are tolerated before the first
    numbered row, and once rows begin only a mapping-key line at the row
    indentation or shallower (``section_b:``, ``"phase one":``,
    ``phase two:``) ends that run — wrapped match prose and deeper
    continuations are transparent. The run's indentation re-anchors at
    each accepted file-group boundary, so section keys in a differently
    indented later group bound their own runs instead of pooling across
    it, while a match split over several lines still corroborates.
    Omission markers are canonical group content — they neither count
    nor break a run."""
    # Index walk, not ``lines[start:]``: a slice copies a reference per
    # remaining line, so marker-dense extracts paid quadratic lookahead.
    corroborates_bare = bare_ok or declared_grep
    seen = 0
    rows_begun = False
    row_indent = 0
    own_group_corroborated = False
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
            # and the diagnostic's own group must have introduced a
            # corroborating row before later groups may lend evidence.
            heading = _grouped_grep_heading(nxt)
            group_bare = declared_grep or (
                heading is not None and heading[1] is not None
            )
            if heading is None or not _grouped_group_rows_ahead(
                lines, index + 1, corroborates_bare=group_bare
            ):
                return False
            if not own_group_corroborated:
                return False
            # Keep the extract-wide count but re-anchor the row run: the
            # next group's first row sets its own indentation, so its
            # section keys bound runs per group.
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
                own_group_corroborated = True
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
    grouped: list[list],
    *,
    declared_grep: bool,
    min_rows: int,
) -> bool:
    """Rows already collected before an indented diagnostic line answer
    to the same evidence rules the forward lookahead applies.

    Each row corroborates through its own group's eligibility — explicit
    ``L<N>`` and ``N-`` rows always, bare ``N:`` rows only when that
    group's heading declared a match count or the caller declared grep
    output. The diagnostic's own group — the last entry — must contribute
    a corroborating row before the extract-wide count can reach
    ``min_rows``: rows confined to earlier groups cannot validate a later
    heading that has introduced none, and raw row presence anywhere in
    the extract is not proof on its own.
    """
    seen = 0
    own = grouped[-1]
    own_corroborated = False
    for entry in grouped:
        group_bare = declared_grep or entry[1] is not None
        for row in entry[2]:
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
    text: str, meta: dict | None = None, *, declared_grep: bool = False
) -> list[tuple[str, str, tuple[str, str, int, str]]] | None:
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
    # Each entry: [path, declared count, rows, kept match rows, parsed omissions,
    # unparsed-marker flag, (rows-seen, raw marker line) pairs]. ``kept``/``omitted``
    # track the group's accounted matches so a marker can be told apart as
    # per-file (count still owed) or cross-file; ``markers`` preserves each raw
    # line with its row position so re-rendering can carry prior omissions
    # forward at their original gap instead of undercounting.
    grouped: list[list] = []
    cross_markers: list[tuple[int, str]] = []
    current_rows: list[re.Match[str]] | None = None
    row_style = None
    for index, line in enumerate(lines):
        if not line.strip():
            return None
        row = _GROUPED_GREP_ROW_RE.match(line)
        if row is not None:
            if current_rows is None:
                return None
            style = row.group(0).lstrip().startswith("L")
            if row_style is None:
                row_style = style
            elif row_style != style:
                return None
            current_rows.append(row)
            if row.group(2) == ":":
                grouped[-1][3] += 1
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
            # lone ``L1:`` key must not pin the whole document. Rows
            # already seen before the diagnostic answer to the same bar —
            # each corroborates only through its own group's eligibility,
            # the diagnostic's own group must contribute one, and the
            # extract-wide count must reach the same minimum, so raw row
            # presence earlier in the extract is not proof either.
            if not (
                _GROUPED_GREP_ANY_MARKER_RE.search(line)
                or _GROUPED_GREP_BARE_MARKER_RE.match(line)
            ):
                if meta is not None and grouped:
                    bare_corroborates = (
                        grouped[-1][1] is not None or declared_grep
                    )
                    min_rows = (
                        1 if bare_corroborates else _GROUPED_GREP_MIN_ROWS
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
            if grouped:
                entry = grouped[-1]
                if entry[1] is None or entry[3] + entry[4] < entry[1]:
                    counted = _GROUPED_GREP_OMISSION_RE.search(line)
                    if counted is None:
                        entry[5] = True
                    else:
                        entry[4] += int(counted.group(1))
                    entry[6].append((len(entry[2]), line))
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
        if heading is None or (current_rows is not None and not current_rows):
            return None
        grouped.append([heading[0], heading[1], [], 0, 0, False, []])
        current_rows = grouped[-1][2]
    total_rows = sum(len(entry[2]) for entry in grouped)
    if total_rows < _GROUPED_GREP_MIN_ROWS or any(not entry[2] for entry in grouped):
        return None

    if meta is not None:
        meta["groups"] = [
            (path, count, omitted, unparsed, markers)
            for path, count, _rows, _kept, omitted, unparsed, markers in grouped
        ]
        meta["cross"] = cross_markers

    out: list[tuple[str, str, tuple[str, str, int, str]]] = []
    for path, count, rows, kept, omitted, unparsed, _markers in grouped:
        if count is not None:
            if unparsed:
                # A marker without a verifiable ``N matches`` count still means
                # omissions exist; the kept rows can never exceed the total.
                if count < kept:
                    return None
            elif count != kept + omitted:
                return None
        for row in rows:
            sep = ":" if row.group(2) == ":" else "-"
            kind = "m" if sep == ":" else "c"
            lineno = int(row.group(1))
            body = row.group(3)
            out.append((f"{path}{sep}{row.group(1)}{sep}{body}", row.group(0), (kind, path, lineno, body)))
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
    if grouped_parsed is not None:
        parsed_input: list[tuple[str, str, int, str] | _AmbiguousGrepRow | None] = [
            parse for _, _, parse in grouped_parsed
        ]
    else:
        parsed_input = _grep_parse_lines(rows)
    for raw, parsed in zip(rows, parsed_input):
        if raw == "--":
            ok += 1
        elif parsed is _GREP_AMBIGUOUS:
            # An unresolved rotation/context row still has grep shape —
            # count it so short dated-rotation output is not misrouted to
            # a table adapter. It never counts as a match: its location
            # is unknown.
            ok += 1
        elif parsed is not None:
            ok += 1
            if parsed[0] == "m":
                real += 1
    return total >= 2 and real >= 1 and ok / total >= 0.70


# ---------------------------------------------------------------------------
# Unified diff adapter.
# ---------------------------------------------------------------------------


@dataclass
class _DiffFile:
    header: list[str]
    hunks: list[list[str]]
    trailers: list[list[str]]  # lines after hunk k that are not diff syntax
    has_minus: bool = False


def _read_hunk(lines: list[str], i: int) -> int:
    """Index just past the hunk starting at ``lines[i]`` (a ``@@`` header).

    Consumes by the header's line counts, so a removed line that reads
    ``--- foo`` or an added ``+++ bar`` can never be taken for a file header.
    """
    m = _HUNK_HEADER_RE.match(lines[i])
    assert m is not None
    if any(len(value) > 18 for value in m.groups() if value is not None):
        raise ValueError("oversized hunk count")
    old = int(m.group(2)) if m.group(2) is not None else 1
    new = int(m.group(4)) if m.group(4) is not None else 1
    j = i + 1
    n = len(lines)
    while j < n and (old > 0 or new > 0):
        first = lines[j][:1]
        if first == " " or lines[j] == "":
            old -= 1
            new -= 1
        elif first == "-":
            old -= 1
        elif first == "+":
            new -= 1
        elif first != "\\":
            break
        j += 1
    while j < n and lines[j].startswith("\\"):  # "\ No newline at end of file"
        j += 1
    return j


def _parse_diff(lines: list[str]) -> tuple[list[str], list[_DiffFile]]:
    preamble: list[str] = []
    files: list[_DiffFile] = []
    cur: _DiffFile | None = None
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        if _DIFF_STATS_RE.match(ln):  # our own per-file stats comment: regenerated
            i += 1
            continue
        if ln.startswith("diff --git "):
            cur = _DiffFile([ln], [], [])
            files.append(cur)
            i += 1
            continue
        if ln.startswith("--- ") and i + 1 < n and lines[i + 1].startswith("+++ "):
            if cur is not None and not cur.hunks and not cur.has_minus:
                cur.header.extend((ln, lines[i + 1]))
                cur.has_minus = True
            else:
                cur = _DiffFile([ln, lines[i + 1]], [], [], has_minus=True)
                files.append(cur)
            i += 2
            continue
        if cur is not None and _HUNK_HEADER_RE.match(ln):
            j = _read_hunk(lines, i)
            cur.hunks.append(lines[i:j])
            cur.trailers.append([])
            i = j
            continue
        if cur is None:
            preamble.append(ln)
        elif not cur.hunks:
            cur.header.append(ln)
        else:
            cur.trailers[-1].append(ln)
        i += 1
    return preamble, files


def _diff_path(f: _DiffFile) -> str:
    plus = minus = ""
    for ln in f.header:
        if ln.startswith("+++ "):
            plus = ln[4:].split("\t")[0].strip()
        elif ln.startswith("--- "):
            minus = ln[4:].split("\t")[0].strip()
    if plus and plus != "/dev/null":
        return plus.removeprefix("b/")
    if minus and minus != "/dev/null":
        return minus.removeprefix("a/")
    parts = f.header[0].split()
    last = parts[-1] if parts else "?"
    return last.removeprefix("b/")


_STEM_SUFFIXES = ("ions", "ion", "ings", "ing", "ers", "er", "ed", "es", "s", "ly")
_STEM_TOKEN_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")


def light_stem(word: str) -> str:
    """A deliberately light, stdlib-only stem: ``changed``/``change``/``changes``
    share ``chang``, ``handling``/``handle``/``handler`` share ``handl``,
    ``retried``/``retries``/``retry`` share ``retri``. Both sides of a match go
    through this function, so it only has to be consistent, not linguistic."""
    w = word.lower()
    for suffix in _STEM_SUFFIXES:
        if w.endswith(suffix) and len(w) - len(suffix) >= 3:
            w = w[: -len(suffix)]
            break
    if len(w) >= 4 and w.endswith("e"):
        w = w[:-1]
    if len(w) >= 4 and w[-1] == w[-2] and w[-1] not in "aeiou":
        w = w[:-1]
    if w.endswith("y"):
        w = w[:-1] + "i"
    return w


class _StemMatcher:
    """Matches plain alphabetic query words against the word stems of a text
    (identifiers are split at ``_``, digits and camelCase humps)."""

    def __init__(self, selectors: tuple[str, ...]):
        self._stems = frozenset(
            light_stem(sel)
            for sel in selectors
            if sel.isascii() and sel.isalpha() and len(sel) >= 3
        )
        self._memo: dict[str, str] = {}
        self.empty = not self._stems

    def hit(self, text: str) -> bool:
        if self.empty:
            return False
        memo = self._memo
        stems = self._stems
        for token in _STEM_TOKEN_RE.findall(text):
            stem = memo.get(token)
            if stem is None:
                stem = light_stem(token)
                if len(memo) < 4096:
                    memo[token] = stem
            if stem in stems:
                return True
        return False


def adapt_unified_diff(
    text: str, query: str, *, gap_marker: GapMarker | None = None
) -> AdapterResult | None:
    """Keep every file header, per-file stats and every hunk header line; keep
    whole hunks (context and -/+ lines together) that mention the query; the
    bodies of a contiguous run of dropped hunks are replaced by ONE marker
    (placed after that run's hunk header lines).

    ``None`` when ``text`` is not a unified diff. With no distinctive query
    terms (or none that hit) the first and last hunk of each file are kept; a
    weak query made of plain words also keeps every hunk that contains one of
    them (light stemming, so ``changed`` finds ``change`` and ``handling``
    finds ``handle``) in addition to those anchors; when those anchors would
    keep every hunk (for example many single-hunk files) and some hunk hits,
    only the hitting hunks are kept and each run of files without a match is
    reduced to its ``diff --git`` line plus one marker. When nothing is
    dropped the text is returned unchanged.
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if not detect_unified_diff(text):
        return None
    lines = text.split("\n")
    try:
        preamble, files = _parse_diff(lines)
    except ValueError:
        return AdapterResult("diff", text, reason="malformed hunk; unchanged")
    if not files or not any(f.hunks for f in files):
        return None
    from .format_adapters import _query_selectors

    matcher = _matcher_for(query)
    # A weak query (plain words: "where was frobnicate changed?") has no
    # identifier to anchor on, so hunks mentioning one of its words (stemmed:
    # changed~change, handling~handle) are kept together with the first and
    # last hunk of every file. A distinctive query keeps just what it names.
    weak = not query_has_distinctive_selectors(query or "")
    stems = _StemMatcher(_query_selectors(query or "") if weak else ())

    def mentions(chunk: str) -> bool:
        return matcher.hit(chunk) or stems.hit(chunk)

    total_hunks = sum(len(f.hunks) for f in files)
    keep: list[list[bool]] = []
    any_hit = False
    for f in files:
        flags = [False] * len(f.hunks)
        if not matcher.empty:
            # (a plain word in a path does not select the whole file)
            if not weak and matcher.hit(_diff_path(f)):
                flags = [True] * len(f.hunks)
            else:
                for k, hunk in enumerate(f.hunks):
                    if mentions("\n".join(hunk)):
                        flags[k] = True
            any_hit = any_hit or any(flags)
        keep.append(flags)
    hit_flags = [list(fl) for fl in keep]
    for flags in keep:
        # Nothing mentions the query (or it is filler/empty), or the query is
        # weak: orient the reader with the first and last hunk of each file.
        if flags and (weak or not any_hit):
            flags[0] = True
            flags[-1] = True
    kept_hunks = sum(sum(flags) for flags in keep)
    if kept_hunks == total_hunks and weak and any_hit:
        keep = hit_flags
        kept_hunks = sum(sum(flags) for flags in keep)
        compact_untouched = True
    else:
        compact_untouched = False
    if kept_hunks == total_hunks:
        return AdapterResult("diff", text, total_hunks, kept_hunks, "no hunks omitted", hit=any_hit)

    out: list[str] = list(preamble)
    untouched_run: list = []

    def _identifying_header_line(f) -> str:
        for line in f.header:
            if line.startswith("diff --git"):
                return line
        for line in f.header:
            if line.startswith("+++ "):
                return line
        return f.header[0] if f.header else ""

    def flush_untouched() -> None:
        if not untouched_run:
            return
        omitted_lines: list[str] = []
        for uf in untouched_run:
            ident = _identifying_header_line(uf)
            if ident:
                out.append(ident)
            header_lines = list(uf.header)
            if ident:
                try:
                    header_lines.remove(ident)
                except ValueError:
                    pass
            omitted_lines.extend(header_lines)
            for hunk in uf.hunks:
                omitted_lines.extend(hunk)
            for trailers in uf.trailers:
                if trailers:
                    omitted_lines.extend(trailers)
        omitted_chars = len("\n".join(omitted_lines)) if omitted_lines else 0
        out.append(
            _marker(
                gap_marker,
                omitted_chars,
                len(text),
                f"[… {_plural(len(untouched_run), 'file')} without a match: bodies omitted …]",
                "files",
            )
        )
        untouched_run.clear()

    for f, flags in zip(files, keep):
        if compact_untouched and not any(flags):
            untouched_run.append(f)
            continue
        flush_untouched()
        added = removed = 0
        for hunk in f.hunks:
            for ln in hunk[1:]:
                if ln.startswith("+"):
                    added += 1
                elif ln.startswith("-"):
                    removed += 1
        out.append(f"# {_diff_path(f)}: +{added} -{removed} in {len(f.hunks)} hunks")
        out.extend(f.header)
        run: list[int] = []  # hunks whose body is dropped (header line is kept)

        def flush() -> None:
            if not run:
                return
            omitted = len("\n".join("\n".join(f.hunks[k][1:]) for k in run))
            out.append(
                _marker(
                    gap_marker,
                    omitted,
                    len(text),
                    f"[… {_plural(len(run), 'hunk')} omitted …]",
                    "hunks",
                )
            )
            run.clear()

        for k, hunk in enumerate(f.hunks):
            if flags[k] or len(hunk) < 2:
                flush()
                out.extend(hunk)
            else:
                out.append(hunk[0])  # every hunk header line is kept
                run.append(k)
            if f.trailers[k]:
                flush()
                out.extend(f.trailers[k])
        flush()
    flush_untouched()
    return AdapterResult(
        "diff",
        "\n".join(out),
        total_hunks,
        kept_hunks,
        "file headers, hunk headers and matching whole hunks",
        hit=any_hit or matcher.empty,
    )


# ---------------------------------------------------------------------------
# grep / rg adapter.
# ---------------------------------------------------------------------------


@dataclass
class _GrepRec:
    kind: str  # "m" match | "c" context
    lineno: int
    text: str
    raw: str
    group: int  # `--` separator group


# v1.4.1: a saturated grep query (it hits nearly every match) keeps the lines
# that define or assign the searched name.
_GREP_DEFINITION_RE = re.compile(
    r"^\s*(?:export\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:class|def|function|func|fn|interface|struct|enum|trait|type|impl|module|const|let|var)\b"
)
_GREP_ASSIGNMENT_RE = re.compile(r"^\s*[A-Za-z_][\w.]*\s*(?::[^=]+)?=\s*")
_GREP_LINE_REF_CAP = 128
_GREP_PATH_LINE_REF_RE = re.compile(
    r"(?:(?<=^)|(?<=\s)|(?<=[(\"'`\[]))(?P<ref>[^\s'\"`]+?):"
    r"(?P<start>\d{1,10})(?:\s*(?:-|–|—)\s*L?(?P<end>\d{1,10}))?(?::\d{1,10})?(?!\w)"
)
_GREP_WORD_LINE_REF_RE = re.compile(
    r"(?i)\blines?\s+(\d{1,10})(?:\s*(?:-|–|—|to)\s*L?(\d{1,10}))?(?!\w)"
)
_GREP_TOKEN_LINE_REF_RE = re.compile(
    r"(?:^|[\s(\"'`\[])L(\d{1,10})(?:\s*(?:-|–|—|to)\s*L?(\d{1,10}))?(?=\s|$|[,;!?\)\]\"\'`]|\.(?=\s|$))"
)
# A basename with this shape is itself a line-token spelling (``L18``,
# ``L18-20``): it cannot suppress a standalone token, or ``L18 in
# src/target.py`` would lose its line request to an unrelated ``logs/L18``.
_GREP_TOKEN_SHAPED_NAME_RE = re.compile(r"L\d{1,10}(?:(?:[-–—]|to)\d{1,10})?")
# Grouped rows accept wider digit runs than the bounded query patterns,
# so ``src/big.py:10000000000``, ``lines 10000000000`` or ``L10000000000``
# names a real row the parsers above cannot bind. A range with an
# over-width endpoint (``L100-L10000000000``, ``lines 100-10000000000``,
# ``src/big.py:1-10000000000``) fails the same bound on one side, so the
# endpoint alternatives below cover either end of each grammar. Like the
# other unparsed line-reference guards, that shape must decline rather
# than degrade to filename or content selection that silently drops the
# requested row.
_GREP_OVER_WIDTH_LINE_REF_RE = re.compile(
    r"(?:(?<=^)|(?<=\s)|(?<=[(\"'`\[]))[^\s'\"`]+?:\d{11,}"
    r"|(?i:\blines?\s+\d{11,})"
    r"|(?:^|[\s(\"'`\[])L\d{11,}(?=\D|$)"
    r"|(?:^|[\s(\"'`\[])L\d{1,10}\s*(?:[-–—]|(?i:\bto\b))\s*L?\d{11,}"
    r"|(?i:\blines?\s+\d{1,10}\s*(?:[-–—]|to\b)\s*L?\d{11,})"
    r"|(?:(?<=^)|(?<=\s)|(?<=[(\"'`\[]))[^\s'\"`]+?:\d{1,10}\s*[-–—]\s*L?\d{11,}"
)
# A line reference that looks like a range but cannot parse (``L100-L``,
# ``L100-XY``, ``lines 100-XY``) must not degrade to a filename-only
# orientation sample that can drop the requested rows — the word form
# ``lines N`` binds its lower endpoint before a dangling dash the same
# way the ``L`` token does. ``to`` phrasing is a range separator in both
# patterns, so a malformed ``to`` endpoint is guarded identically.
_GREP_DANGLING_LINE_REF_RE = re.compile(
    r"(?:^|[\s(\"'`\[])(?:L\d{1,10}|(?i:lines?\s+\d{1,10}))\s*(?:[-–—]|(?i:\bto\b))\s*(?!\s*L?\d)"
)
# A range-shaped reference whose endpoint starts with digits but fails the
# token parser's boundary (``L100 - 102abc``) must not fall back to the
# standalone lower endpoint either. The endpoint boundary here is the same
# one ``_GREP_TOKEN_LINE_REF_RE`` parses against, so a range the parser
# rejected is always caught by this guard. ``\d`` inside the negated class
# keeps ``\d{1,10}`` from backtracking into a shorter match that would
# leave a digit as the "bad" follower (``L100-L102`` at end-of-query used
# to fire on the ``2`` of ``102``). The word form ``lines N`` parses
# against ``(?!\w)`` instead, so its guard fires on a non-digit word
# follower — ``[^\W\d]`` cannot be satisfied by backtracking into a
# shorter digit run the way ``(?=\w)`` could, and it does not fire on
# punctuation the word parser accepts as an endpoint boundary.
_GREP_UNBOUND_RANGE_RE = re.compile(
    r"(?:^|[\s(\"'`\[])L\d{1,10}\s*(?:[-–—]|(?i:\bto\b))\s*L?\d{1,10}"
    r"(?![\s\d,;!?\)\]\"\'`]|$|\.(?=\s|$))"
    r"|(?i:\blines?\s+\d{1,10}\s*(?:[-–—]|to\b)\s*L?\d{1,10})(?=[^\W\d])"
)
# A path-bound reference whose line spec is malformed must decline like
# the unparsed guards above: ``_GREP_PATH_LINE_REF_RE`` either binds a
# valid numeric prefix (``src/auth.py:101.5`` keeps ``:101``) or fails and
# leaves the digits to act as a generic content selector (``:101x``,
# ``:-1``). Each alternative names one malformed shape — negative or
# decimal start, a glued word follower, a range with a missing,
# non-numeric, decimal or doubly-dashed endpoint, a malformed second
# ``:column`` tail, or a range-shaped spelling the grammar cannot bind
# (``..``, ``~``, prose ``to``) — so the whole ``name:number`` spelling
# is refused rather than partially bound. The optional range/column
# groups before the unsupported separators let the same alternatives
# fire after any spec position: ``:101:3-5`` and ``:105-108:3-7`` put
# the stray tail after the column, ``:100-50..200`` after the range end.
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
# The ``L``/``lines`` grammars have the same partial-parse hazard on
# shapes the range guards cannot see: ``L-1`` and ``lines -1`` carry a
# negative sign the digit patterns reject outright, ``L101.5``/``L101x``
# and ``lines 101.5``/``lines 101x`` leave a decimal or glued follower
# after a prefix the parser could have bound, and ``lines 3-8.5`` /
# ``lines 3-8-9`` extend a bound range with a tail the ``(?!\w)``
# boundary accepts. ``to`` is a live range separator in both grammars,
# so a ``to`` followed by digits is excluded from the glued-follower
# alternatives the way the parsers read it.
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
    grouped_meta: dict = {}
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
        if parsed is _GREP_AMBIGUOUS:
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
    prior_groups: dict[str, tuple] = {}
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
    if other:
        return AdapterResult("grep", text, reason="unparsed lines; unchanged")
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
        if not matched_paths:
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
        matcher.hit(path) or any(r.kind == "m" and matcher.hit(r.text) for r in recs)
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
                        if (r.kind == "m" and matcher.hit(r.text))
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
                r.kind == "m" and matcher.hit(r.text) for r in recs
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


# ---------------------------------------------------------------------------
# Test-runner output.
# ---------------------------------------------------------------------------

_PYTEST_HDR_RE = re.compile(r"^={3,} (.+?) ={3,}$")
_PYTEST_SUMMARY_RE = re.compile(
    r"\b\d+ (?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)\b.*\bin [\d.]+s"
)
_PYTEST_Q_SUMMARY_RE = re.compile(
    r"^\d+ (?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)\b.*\bin [\d.]+s"
)
_PYTEST_PROGRESS_RE = re.compile(r"^\S+\s+([.FEsxX]+)(?:\s+\[\s*\d+%\])?$")
_PYTEST_VERBOSE_RE = re.compile(r"^\S+::\S.*\s(PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\b")
_JEST_BLOCK_RE = re.compile(r"^\s*● (?!Console\b)")
_JEST_SUMMARY_RE = re.compile(
    r"^(?:Test Suites|Tests|Snapshots|Time|Ran all test suites|Test Files)\b"
)
_JEST_TICK_RE = re.compile(r"^\s*[✓✔√]\s")
_JEST_SUITE_LINE_RE = re.compile(r"^\s?(PASS|FAIL) {1,2}\S+\.(?:test|spec)\.[cm]?[jt]sx?\b")
_GO_PKG_RE = re.compile(r"^(?:ok|FAIL|\?)\s+\S+(?:\s|$)")
_CARGO_OK_RE = re.compile(r"^test \S.* \.\.\. ok$")
_CARGO_TEST_RE = re.compile(r"^test \S.* \.\.\. (?:ok|FAILED|ignored(?:, .*)?)$")
_CARGO_RUNNING_RE = re.compile(r"^running \d+ tests?$")
_GO_RESULT_RE = re.compile(r"^(?:ok|FAIL)\s+\S+\s+(?:[\d.]+s|\(cached\))")
_PYTEST_START_RE = re.compile(r"^={3,} test session starts ={3,}$")
_PYTEST_FINAL_RE = re.compile(
    r"^={3,} .*\b\d+ (?:passed|failed|errors?|skipped)\b.* in [\d.]+s.* ={3,}$"
)

_GRADLE_TASK_RE = re.compile(r"^> Task :\S+(?:\s+(UP-TO-DATE|NO-SOURCE|FROM-CACHE|SKIPPED))?$")
_GRADLE_END_RE = re.compile(r"^(?:BUILD (?:SUCCESSFUL|FAILED)\b|FAILURE: Build failed|\d+ tests? completed)")
_GRADLE_TEST_RE = re.compile(r"^\S.* > \S.*\b(PASSED|FAILED|SKIPPED)$")
_RSPEC_SUMMARY_RE = re.compile(r"^\d+ examples?, \d+ failures?")
_RSPEC_PROGRESS_RE = re.compile(r"^[.F*]+$")
_PHPUNIT_HEAD_RE = re.compile(r"^PHPUnit \d[\w.]* by Sebastian Bergmann")
_PHPUNIT_PROGRESS_RE = re.compile(r"^([.FEWRSIND]+)(?:\s+\d+\s*/\s*\d+\s*\(\s*\d+%\))?$")
_DOTNET_SUMMARY_RE = re.compile(r"^\s*(?:Passed|Failed)!\s+-\s+Failed:\s+\d+")
_DOTNET_PASSED_RE = re.compile(r"^\s+Passed \S+")
_K8S_EVENTS_HDR_RE = re.compile(r"^\s*Type\s+Reason\s+Age\s+From\s+Message\s*$")
_K8S_KEEP_TOP = frozenset({
    "Name", "Namespace", "Node", "Status", "Reason", "Message", "Controlled By", "Roles", "Type",
    "Priority Class Name", "IP", "Start Time", "Taints", "Unschedulable", "Non-terminated Pods",
    "Replicas", "Pods Status", "Pods Statuses", "Completions", "Parallelism", "Backoff Limit",
    "Completed At",
})
_K8S_KEEP_CONTAINER = frozenset({
    "Image", "State", "Reason", "Exit Code", "Signal", "Message", "Last State", "Ready", "Restart Count",
    "Started", "Finished", "Command", "Args",
})
_K8S_KEEP_SECTIONS = frozenset({"Conditions", "Capacity", "Allocatable", "Allocated resources", "Addresses"})


_LINE_CAP = 400  # test-runner structure lines are short; a longer line is data


_SUREFIRE_RUN_RE = re.compile(r"^(?:\[(?:INFO|ERROR|WARNING)\] )?Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: \d+")
_SUREFIRE_RUNNING_RE = re.compile(r"^(?:\[INFO\] )?Running \S+$")
# Every runner detect_test_runner can return needs at least one of these literals somewhere in the text.
_RUNNER_HINT_RE = re.compile(
    r"test result: |Test Suites:|--- (?:PASS|FAIL):|=== RUN |^(?:ok|FAIL)\s|==="
    r"|\d (?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)\b"
    r"|> Task :|Tests run: |\d examples?, |PHPUnit |, Assertions: |Failed:|^Events:"
    r"|LAST SEEN\s+TYPE\s+REASON|NAME\s+READY\s+STATUS\s+RESTARTS|^\s?(?:PASS|FAIL) {1,2}\S+\.(?:test|spec)\.",
    re.MULTILINE,
)

_K8S_GET_EVENTS_HDR_RE = re.compile(r"^(?:NAMESPACE\s+)?LAST SEEN\s+TYPE\s+REASON\s+\S")
_K8S_GET_PODS_HDR_RE = re.compile(r"^(?:NAMESPACE\s+)?NAME\s+READY\s+STATUS\s+RESTARTS\s+AGE\b")
_K8S_GET_PODS_ROW_RE = re.compile(r"^\S+\s+(?:\S+\s+)?\d+/\d+\s+\S+\s+\d+")


_LINT_LINE_RE = re.compile(r"^(?:\./)?[\w.@/\\-]+\.\w{1,6}(?::\d+:(?:\d+:)?|\(\d+(?:,\d+){0,3}\):)\s+(\S.*)$")
_LINT_CODE_RE = re.compile(r"^(?:(?:error|warning|note|info):?\s+)?([A-Z]{1,4}\d{2,5})\b")
_LINT_MYPY_CODE_RE = re.compile(r"\[([a-z][a-z0-9-]*)\]\s*$")
_LINT_SEVERITY_RE = re.compile(r"^(error|warning|note|info):\s+")
_LINT_NORM_RE = re.compile(r"\d+|'[^']*'|\"[^\"]*\"")


def _lint_message(line: str):
    m = _LINT_LINE_RE.match(line)
    if not m:
        return None
    message = m.group(1)
    if (
        _LINT_CODE_RE.match(message)
        or _LINT_MYPY_CODE_RE.search(message)
        or _LINT_SEVERITY_RE.match(message)
    ):
        return message
    return None


def _lint_key(message: str) -> str:
    m = _LINT_CODE_RE.match(message)
    if m:
        return m.group(1)
    m = _LINT_MYPY_CODE_RE.search(message)
    if m:
        sev = _LINT_SEVERITY_RE.match(message)
        return f"{sev.group(1)}:{m.group(1)}" if sev else m.group(1)
    sev = _LINT_SEVERITY_RE.match(message)
    return f"{sev.group(1)}{_LINT_NORM_RE.sub('#', message)}"


_SLOWLOG_QT_RE = re.compile(r"^# Query_time:\s*([0-9]+(?:\.[0-9]+)?)\s+Lock_time:\s*[0-9]+(?:\.[0-9]+)?\s+Rows_sent:\s*[0-9]+\s+Rows_examined:\s*([0-9]+)\b")


def _slowlog_median(values):
    if not values:
        return 0.0
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def _detect_slowlog(text: str) -> bool:
    count = 0
    for line in text.splitlines():
        if len(line) > _LINE_CAP:
            continue
        if _SLOWLOG_QT_RE.match(line):
            count += 1
            if count >= 5:
                return True
    return False


def _classify_slowlog(lines):
    total = len(lines)
    if any(
        len(line) > _LINE_CAP and line.startswith(("# Query_time:", "# Time:", "# User@Host:"))
        for line in lines
    ):
        return [True] * total, [0] * total, [0] * total
    keep = [False] * total
    tests = [0] * total
    suites = [0] * total
    if total == 0:
        return keep, tests, suites

    prev_nonblank = [-1] * total
    last = -1
    for i, line in enumerate(lines):
        prev_nonblank[i] = last
        if line.strip():
            last = i

    starts = []
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        if line.startswith("# Time:"):
            starts.append(i)
        elif line.startswith("# User@Host:"):
            p = prev_nonblank[i]
            if p == -1 or not lines[p].startswith("# Time:"):
                starts.append(i)
        elif _SLOWLOG_QT_RE.match(line):
            p = prev_nonblank[i]
            if p == -1 or (not lines[p].startswith("# User@Host:") and not lines[p].startswith("# Time:")):
                starts.append(i)

    if not starts:
        for j, line in enumerate(lines):
            if line.strip():
                keep[j] = True
        return keep, tests, suites

    first = starts[0]
    for j in range(first):
        if lines[j].strip():
            keep[j] = True

    entries = []
    for n, start in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else total
        qt = None
        rows = None
        for j in range(start, end):
            m = _SLOWLOG_QT_RE.match(lines[j])
            if m:
                if len(m.group(2)) > 18:
                    return [True] * total, tests, suites
                qt = float(m.group(1))
                if qt == float("inf"):
                    return [True] * total, tests, suites
                rows = int(m.group(2))
                break
        entries.append((start, end, qt, rows))

    qts = [entry[2] for entry in entries if entry[2] is not None]
    rows_examined = [entry[3] for entry in entries if entry[3] is not None]
    med_t = _slowlog_median(qts) if qts else 0.0
    med_r = _slowlog_median(rows_examined) if rows_examined else 0.0

    keep_indices = set()
    for idx, (start, end, qt, rows) in enumerate(entries):
        if qt is None or rows is None:
            keep_indices.add(idx)
            continue
        if qt >= max(1.0, 10.0 * med_t) or rows >= max(10000, 10.0 * med_r):
            keep_indices.add(idx)

    keep_indices.add(0)
    if qts:
        max_qt = max(qts)
        for idx, (start, end, qt, rows) in enumerate(entries):
            if qt is not None and qt == max_qt:
                keep_indices.add(idx)
                break
    else:
        keep_indices.add(0)

    for idx in sorted(keep_indices):
        start, end, _, _ = entries[idx]
        for j in range(start, end):
            if lines[j].strip():
                keep[j] = True

    return keep, tests, suites


_ENV_LINE_RE = re.compile(r"^(?:export |declare -x )?([A-Za-z_][A-Za-z0-9_.]*)=(.*)$")
_ENV_SECRET_KEY_RE = re.compile(r"(?i)password|passwd|secret|token|api_?key|access_?key|private_?key|credential|auth")
_ENV_DIGITS_RE = _DIGITS_RE
_ENV_LOGFMT_TAIL_RE = re.compile(r"\s[A-Za-z_][\w.]*=")


def _env_is_sensitive(key: str, value: str) -> bool:
    return bool(_ENV_SECRET_KEY_RE.search(key) or (len(value) >= 20 and " " not in value))


def _env_match(line: str):
    if len(line) > _LINE_CAP:
        return None
    m = _ENV_LINE_RE.match(line)
    if m is None:
        return None
    if _ENV_LOGFMT_TAIL_RE.search(m.group(2)):
        return None
    return m


def _detect_env_dump(text: str) -> bool:
    if text.count("=") < 20:
        return False

    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 20:
        return False

    allowed_misses = len(lines) - (len(lines) * 9 + 9) // 10
    env_pairs = []
    misses = 0
    for line in lines:
        m = _env_match(line)
        if m is not None:
            env_pairs.append((m.group(1), m.group(2)))
        else:
            misses += 1
            if misses > allowed_misses:
                return False

    if len(env_pairs) * 10 < len(lines) * 9:
        return False

    group_counts: dict[tuple[str, str], int] = {}
    for key, value in env_pairs:
        group = (_ENV_DIGITS_RE.sub("#", key), value)
        group_counts[group] = group_counts.get(group, 0) + 1

    return any(count >= 5 for count in group_counts.values())


def _classify_env_dump(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    env_counts: dict[tuple[str, str], int] = {}
    for line in lines:
        if not line.strip():
            continue
        m = _env_match(line)
        if m is None:
            continue
        key = m.group(1)
        value = m.group(2)
        group = (_ENV_DIGITS_RE.sub("#", key), value)
        env_counts[group] = env_counts.get(group, 0) + 1

    keep = [False] * len(lines)
    seen_groups: set[tuple[str, str]] = set()
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        m = _env_match(line)
        if m is None:
            keep[i] = True
            continue

        key = m.group(1)
        value = m.group(2)
        group = (_ENV_DIGITS_RE.sub("#", key), value)
        is_first = group not in seen_groups
        if is_first:
            seen_groups.add(group)

        if _env_is_sensitive(key, value):
            keep[i] = False
        elif env_counts.get(group, 0) < 5 or is_first:
            keep[i] = True

    return keep, [0] * len(lines), [0] * len(lines)


def _detect_lint(text: str) -> bool:
    nonblank = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if len(line) > _LINE_CAP:
            continue
        nonblank.append(line)
    if len(nonblank) < 8:
        return False
    messages = []
    for line in nonblank:
        message = _lint_message(line)
        if message is not None:
            messages.append(message)
    if len(messages) < 8 or len(messages) * 5 < len(nonblank) * 3:
        return False
    counts = {}
    for message in messages:
        key = _lint_key(message)
        counts[key] = counts.get(key, 0) + 1
    return any(count >= 5 for count in counts.values())


def _classify_lint(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    keys = [None] * len(lines)
    counts = {}
    first = {}
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        message = _lint_message(line)
        if message is not None:
            key = _lint_key(message)
            keys[i] = key
            counts[key] = counts.get(key, 0) + 1
            if key not in first:
                first[key] = i
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        key = keys[i]
        if key is not None:
            if counts[key] <= 2 or i == first[key]:
                keep[i] = True
        else:
            keep[i] = True
    return keep, tests, suites


_TF_HEADER_RE = re.compile(
    r"^\s*# (\S+) ("
    r"will be (?:created|updated in-place|destroyed|replaced\b|read during apply)"
    r"|(?:is tainted, so (?:it )?)?must be replaced"
    r"|has moved to \S+"
    r")"
)
_TF_DESTRUCTIVE_ACTIONS = frozenset(
    {
        "will be destroyed",
        "must be replaced",
        "will be replaced",
        "is tainted, so must be replaced",
        "is tainted, so it must be replaced",
    }
)


def _detect_terraform_plan(text: str) -> bool:
    if "# " not in text or (" will be " not in text and " must be replaced" not in text):
        return False

    header_count = 0
    has_plan_marker = False
    for line in text.splitlines():
        if _TF_HEADER_RE.match(line):
            header_count += 1
        if not has_plan_marker:
            stripped = line.strip()
            if (
                re.match(r"^Plan: \d+ to add, \d+ to change, \d+ to destroy", stripped)
                or stripped == "Terraform will perform the following actions:"
                or stripped == "OpenTofu will perform the following actions:"
            ):
                has_plan_marker = True

    return header_count >= 6 and has_plan_marker


def _terraform_plan_blocks(lines: list[str]) -> list[tuple[int, int, str, str]]:
    n = len(lines)

    def resource_type(address: str) -> str:
        addr = re.sub(r"^(?:module\.[^.]+)+\.", "", address)
        addr = re.sub(r"\[.*\]", "", addr)
        return addr.split(".", 1)[0] if "." in addr else addr

    blocks: list[tuple[int, int, str, str]] = []
    start: int | None = None
    action = ""
    rtype = ""

    def close_block(end: int) -> None:
        nonlocal start, action, rtype
        if start is not None:
            blocks.append((start, end, action, rtype))
            start = None
            action = ""
            rtype = ""

    for i, line in enumerate(lines):
        m = _TF_HEADER_RE.match(line)
        if m:
            close_block(i)
            start = i
            action = m.group(2)
            rtype = resource_type(m.group(1))
            continue

        if start is not None and line.lstrip().startswith(
            ("Plan:", "Changes to Outputs:", "Warning:", "Error:", "─")
        ):
            close_block(i)

    close_block(n)
    return blocks


def _classify_terraform_plan(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    blocks = _terraform_plan_blocks(lines)

    groups: dict[tuple[str, str], list[int]] = {}
    for idx, (_, _, block_action, block_type) in enumerate(blocks):
        groups.setdefault((block_action, block_type), []).append(idx)

    keep_block = [False] * len(blocks)
    for (block_action, _), idxs in groups.items():
        if block_action in _TF_DESTRUCTIVE_ACTIONS or len(idxs) <= 3:
            for idx in idxs:
                keep_block[idx] = True
        else:
            keep_block[idxs[0]] = True

    for idx, (block_start, block_end, _, _) in enumerate(blocks):
        if keep_block[idx]:
            for i in range(block_start, block_end):
                keep[i] = True
        else:
            for i in range(block_start, block_end):
                keep[i] = False
            special = [
                i
                for i in range(block_start, block_end)
                if "forces replacement" in lines[i] or "Error" in lines[i]
            ]
            if special:
                keep[block_start] = True
                for i in special:
                    keep[i] = True

    return keep, [0] * n, [0] * n


_VITE_ASSET_RE = re.compile(
    r"^\s*(?P<name>\S+)\s+"
    r"(?P<size>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"\s*(?P<unit>B|kB|MB)\b"
    r"(?:\s*[│|].*)?$"
)
_WEBPACK_ASSET_RE = re.compile(
    r"^\s*asset\s+(?P<name>\S+)\s+"
    r"(?P<size>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"\s*(?P<unit>bytes|KiB|MiB)\b"
    r".*$"
)
_ESBUILD_ASSET_RE = re.compile(
    r"^\s*(?P<name>\S+)\s+"
    r"(?P<size>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"\s*(?P<unit>b|kb|mb|gb)\b"
    r".*$"
)
_BUNDLE_ASSET_REGEXES = (_VITE_ASSET_RE, _WEBPACK_ASSET_RE, _ESBUILD_ASSET_RE)


def _bundle_asset_size(line: str) -> float | None:
    for regex in _BUNDLE_ASSET_REGEXES:
        match = regex.match(line)
        if match is None:
            continue
        try:
            value = float(match.group("size").replace(",", ""))
        except ValueError:
            return None
        unit = match.group("unit")
        if unit in ("B", "bytes", "b"):
            return value / 1024.0
        if unit in ("kB", "KiB", "kb"):
            return value
        if unit in ("MB", "MiB", "mb"):
            return value * 1024.0
        if unit == "gb":
            return value * 1024.0 * 1024.0
    return None


def _detect_bundle_assets(text: str) -> bool:
    if not any(token in text for token in (" kB", "KiB", "MiB", "kb", "mb")):
        return False
    non_blank = 0
    asset_lines = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        non_blank += 1
        if _bundle_asset_size(line) is not None:
            asset_lines += 1
    return non_blank > 0 and asset_lines >= 8 and asset_lines * 2 >= non_blank


_BUNDLE_BUILD_ERROR_RE = re.compile(r"^(?:ERROR in |\s*✘ \[ERROR\]|error during build|Module not found: )|\bcompiled with \d+ errors?\b|\bBuild failed with \d+ errors?\b")


def _classify_bundle_assets(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)
    asset_positions: list[int] = []
    asset_sizes: list[float] = []
    build_error = False
    for index, line in enumerate(lines):
        size = _bundle_asset_size(line)
        if size is None:
            keep[index] = True
            if _BUNDLE_BUILD_ERROR_RE.search(line):
                build_error = True
        else:
            asset_positions.append(index)
            asset_sizes.append(size)
    if asset_positions:
        if build_error:
            keep_positions = set()
        else:
            keep_positions = set(asset_positions[:2])
            largest_positions = sorted(
                range(len(asset_positions)),
                key=lambda position: (-asset_sizes[position], asset_positions[position]),
            )[:3]
            keep_positions.update(asset_positions[position] for position in largest_positions)
        flagged_positions = [
            position
            for position, index in enumerate(asset_positions)
            if "[big]" in lines[index] or "⚠" in lines[index]
        ]
        if len(flagged_positions) > 5:
            flagged_positions = sorted(
                flagged_positions,
                key=lambda position: (-asset_sizes[position], asset_positions[position]),
            )[:5]
        keep_positions.update(asset_positions[position] for position in flagged_positions)
        for index in asset_positions:
            if index in keep_positions:
                keep[index] = True
    return keep, [0] * len(lines), [0] * len(lines)


_ANSIBLE_HEADER_RE = re.compile(r"^(PLAY|TASK|RUNNING HANDLER|PLAY RECAP)\b.*\*{3,}\s*$")
_ANSIBLE_HOST_RE = re.compile(r"^(ok|changed|skipping|included):\s+\[[^\]]+\]")
_ANSIBLE_RECAP_ROW_RE = re.compile(r"^\S+\s+:\s+ok=\d+\s+changed=\d+\s+unreachable=(\d+)\s+failed=(\d+)(?:\s+skipped=\d+)?(?:\s+rescued=(\d+))?")


def _detect_ansible(text: str) -> bool:
    if "PLAY [" not in text and "TASK [" not in text:
        return False
    header_count = 0
    result_count = 0
    recap_count = 0
    for line in text.splitlines():
        if _ANSIBLE_HEADER_RE.match(line):
            header_count += 1
        elif _ANSIBLE_HOST_RE.match(line) or _ANSIBLE_RECAP_ROW_RE.match(line):
            result_count += 1
            if _ANSIBLE_RECAP_ROW_RE.match(line):
                recap_count += 1
    return header_count >= 2 and result_count >= 8 and recap_count >= 5


def _classify_ansible(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    seen_statuses: set[str] = set()
    in_recap = False
    seen_recap = False

    for i, line in enumerate(lines):
        if _ANSIBLE_HEADER_RE.match(line):
            if line.startswith("PLAY RECAP"):
                in_recap = True
                seen_recap = False
            else:
                in_recap = False
                seen_statuses.clear()
            keep[i] = True
            continue

        host_match = _ANSIBLE_HOST_RE.match(line)
        if host_match and not in_recap:
            if line[host_match.end():].strip():
                continue
            status = host_match.group(1)
            if status in seen_statuses:
                keep[i] = False
            else:
                seen_statuses.add(status)
                keep[i] = True
            continue

        recap_match = _ANSIBLE_RECAP_ROW_RE.match(line)
        if recap_match and in_recap:
            unsuccessful = any(value and value.strip("0") for value in recap_match.groups())
            if not seen_recap or unsuccessful:
                keep[i] = True
            else:
                keep[i] = False
            seen_recap = True
            continue

        keep[i] = True

    return keep, tests, suites


_PIP_BAR_RE = re.compile(r"^\s*[\u2501\u2578\u257a\u2588-\u258f\-]{10,}\s+[\d.]+/[\d.]+\s*[kKMG]?i?B\b")
_PIP_NOISE_RE = re.compile(r"^\s*(?:Downloading |Using cached |Requirement already satisfied: |Obtaining dependency information |  Preparing metadata|Collecting )")


def _pip_requirement_name(requirement: str) -> str:
    match = re.match(r"[A-Za-z0-9._-]+", requirement)
    return match.group(0).lower() if match else ""


def _detect_pip_install(text: str) -> bool:
    if not ("Collecting " in text or "Requirement already satisfied" in text or "Downloading " in text):
        return False

    bar_matched = 0
    anchored = False
    for line in text.splitlines():
        if _PIP_BAR_RE.match(line):
            bar_matched += 1
        if (
            line.startswith("Collecting ")
            or line.startswith("Requirement already satisfied: ")
            or line.startswith("Installing collected packages")
            or line.startswith("Successfully installed")
        ):
            anchored = True

    return bar_matched >= 3 and anchored


def _classify_pip_install(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)

    noise_indices = [i for i, line in enumerate(lines) if _PIP_NOISE_RE.match(line)]
    keep_noise = set(noise_indices[:2])
    if noise_indices:
        keep_noise.add(noise_indices[-1])

    error_text = "\n".join(
        line
        for line in lines
        if line.lstrip().startswith("ERROR") or "conflict" in line.lower()
    )

    for i, line in enumerate(lines):
        if _PIP_BAR_RE.match(line):
            continue

        if _PIP_NOISE_RE.match(line):
            if i in keep_noise:
                keep[i] = True
                continue

            stripped = line.lstrip()
            if stripped.startswith("Collecting "):
                name = _pip_requirement_name(stripped[len("Collecting "):])
                if name and re.search(
                    rf"(?<![A-Za-z0-9._-]){re.escape(name)}(?![A-Za-z0-9._-])",
                    error_text,
                    re.IGNORECASE,
                ):
                    keep[i] = True
            continue

        keep[i] = True

    return keep, [0] * len(lines), [0] * len(lines)


_RUST_WARNING_RE = re.compile(r"^warning(?:\[[\w-]+\])?: ")
_RUST_LOCATION_RE = re.compile(r"^\s*--> \S+:\d+:\d+")
_RUST_SUMMARY_RE = re.compile(r"^(?:warning: `[^`]+` \(.+\) generated \d+ warnings?|warning: build failed|error: could not compile|error: aborting due to)")
_RUST_ERROR_RE = re.compile(r"^error(?:\[E\d{4}\])?: ")


def _detect_rust_build(text: str) -> bool:
    warning_count = 0
    location_count = 0
    has_error_or_summary = False
    for line in text.splitlines():
        if _RUST_WARNING_RE.match(line) and not _RUST_SUMMARY_RE.match(line):
            warning_count += 1
        if _RUST_LOCATION_RE.match(line):
            location_count += 1
        if _RUST_ERROR_RE.match(line) or _RUST_SUMMARY_RE.match(line):
            has_error_or_summary = True
    return warning_count >= 3 and location_count >= 3 and has_error_or_summary


def _classify_rust_build(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    i = 0
    while i < len(lines):
        line = lines[i]
        if _RUST_WARNING_RE.match(line) and not _RUST_SUMMARY_RE.match(line):
            keep[i] = False
            i += 1
            while i < len(lines):
                current = lines[i]
                if not current.strip():
                    keep[i] = False
                    i += 1
                    break
                if (
                    _RUST_SUMMARY_RE.match(current)
                    or _RUST_WARNING_RE.match(current)
                    or _RUST_ERROR_RE.match(current)
                ):
                    break
                keep[i] = False
                i += 1
        else:
            i += 1
    return keep, [0] * len(lines), [0] * len(lines)

_GIT_STATUS_SECTION_RE = re.compile(r"^(?:Changes to be committed|Changes not staged for commit|Untracked files|Unmerged paths):$")
_GIT_STATUS_HINT_RE = re.compile(r'^\s+\(use "git ')
_GIT_STATUS_CONFLICT_RE = re.compile(r"^\t(?:both (?:modified|added|deleted)|deleted by (?:us|them)|added by (?:us|them)):")
_GIT_STATUS_KEEP_PER_SECTION = 3


def _detect_git_status(text: str) -> bool:
    lines = text.splitlines()
    non_blank = [line for line in lines if line.strip()]
    if not any(
        line.startswith(("On branch ", "HEAD detached "))
        for line in non_blank[:3]
    ):
        return False
    if not any(_GIT_STATUS_SECTION_RE.match(line) for line in lines):
        return False
    if sum(1 for line in lines if line.startswith("\t")) < 10:
        return False
    return True


def _classify_git_status(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep: list[bool] = []
    in_section = False
    unmerged_section = False
    entry_count = 0

    for line in lines:
        if _GIT_STATUS_SECTION_RE.match(line):
            in_section = True
            unmerged_section = line == "Unmerged paths:"
            entry_count = 0
            keep.append(True)
            continue

        if _GIT_STATUS_HINT_RE.match(line):
            keep.append(False)
            continue

        if in_section and line.startswith("\t"):
            entry_count += 1
            if (
                unmerged_section
                or _GIT_STATUS_CONFLICT_RE.match(line)
                or entry_count <= _GIT_STATUS_KEEP_PER_SECTION
            ):
                keep.append(True)
            else:
                keep.append(False)
            continue

        keep.append(True)

    return keep, [0] * len(lines), [0] * len(lines)


_PKG_NOISE_RE = re.compile(
    r"^(?:npm WARN (?:deprecated|old lockfile|EBADENGINE) (\S+?)(?:@[^\s:]*)?:?(?:\s|$)"
    r"|warning (\S+?)@[^\s:]+: "
    r"|  - (?:Locking|Installing|Downloading|Upgrading|Updating|Removing) (\S+) \()"
)
_PKG_ANCHOR_RE = re.compile(
    r"^(?:npm (?:ERR!|error|WARN) |yarn (?:install|add) v\d|\[\d/\d\] |Loading composer repositories|Updating dependencies|Installing dependencies)"
)
_PKG_ERROR_HINT_RE = re.compile(r"ERR!|npm error|^error |Problem \d|requires |conflict|could not|Could not|not found|Couldn't", re.IGNORECASE)


def _detect_package_install(text: str) -> bool:
    noise = 0
    anchor = False
    for line in text.splitlines():
        if _PKG_NOISE_RE.match(line):
            noise += 1
        if not anchor and _PKG_ANCHOR_RE.match(line):
            anchor = True
        if noise >= 5 and anchor:
            return True
    return False


def _classify_package_install(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    error_text = "\n".join(line for line in lines if _PKG_ERROR_HINT_RE.search(line))
    keep: list[bool] = []
    for line in lines:
        match = _PKG_NOISE_RE.match(line)
        if match:
            name = next((group for group in match.groups() if group is not None), "")
            if name and cached_compile(
                rf"(?<![A-Za-z0-9._/-]){re.escape(name)}(?![A-Za-z0-9._-])"
            ).search(error_text):
                keep.append(True)
            else:
                keep.append(False)
        else:
            keep.append(True)

    return keep, [0] * len(lines), [0] * len(lines)


_PS_AUX_HEADER_RE = re.compile(r"^USER\s+PID\s+%CPU\s+%MEM\s+VSZ\s+RSS\s+TTY\s+STAT\s+START\s+TIME\s+COMMAND\s*$")
_PS_CPU_HIGH = 20.0
_PS_MEM_HIGH = 10.0


def _detect_ps_aux(text: str) -> bool:
    non_blank = [line for line in text.splitlines() if line.strip()]
    if len(non_blank) < 11:
        return False
    return bool(_PS_AUX_HEADER_RE.match(non_blank[0]))


def _classify_ps_aux(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)
    parsed: list[tuple[int, float, float, str]] = []

    for index, line in enumerate(lines):
        if not line.strip():
            keep[index] = True
            continue
        if _PS_AUX_HEADER_RE.match(line):
            keep[index] = True
            continue
        parts = line.split(None, 10)
        if len(parts) < 11:
            keep[index] = True
            continue
        try:
            cpu = float(parts[2])
            mem = float(parts[3])
        except ValueError:
            keep[index] = True
            continue
        if not (0 <= cpu < float("inf") and 0 <= mem < float("inf")):
            return [True] * len(lines), [0] * len(lines), [0] * len(lines)
        parsed.append((index, cpu, mem, parts[7]))

    if parsed:
        highest_cpu = max(parsed, key=lambda item: item[1])
        highest_mem = max(parsed, key=lambda item: item[2])
        highest_cpu_index = highest_cpu[0]
        highest_mem_index = highest_mem[0]
    else:
        highest_cpu_index = -1
        highest_mem_index = -1

    for index, cpu, mem, stat in parsed:
        if (
            cpu >= _PS_CPU_HIGH
            or mem >= _PS_MEM_HIGH
            or stat.startswith(("Z", "D"))
            or index == highest_cpu_index
            or index == highest_mem_index
        ):
            keep[index] = True

    return keep, [0] * len(lines), [0] * len(lines)


_DOCKER_PS_HEADER_RE = re.compile(r"^(?:CONTAINER ID\s+IMAGE\s+COMMAND\s+CREATED\s+STATUS\s+PORTS\s+NAMES|NAME\s+IMAGE\s+COMMAND\s+SERVICE\s+CREATED\s+STATUS\s+PORTS)\s*$")
_DOCKER_PS_UP_RE = re.compile(r"\s{2,}Up (?:\d+|About|Less than)[^\n]*?(?=\s{2,}|$)")


def _detect_docker_ps(text: str) -> bool:
    non_blank = [line for line in text.splitlines() if line.strip()]
    if not non_blank or not _DOCKER_PS_HEADER_RE.match(non_blank[0]):
        return False
    return len(non_blank) >= 9


def _classify_docker_ps(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)
    header_index = None
    for i, line in enumerate(lines):
        if line.strip():
            header_index = i
            break
    if header_index is None:
        return keep, [0] * len(lines), [0] * len(lines)

    keep[header_index] = True

    for i, line in enumerate(lines):
        if i == header_index:
            continue
        if not line.strip():
            keep[i] = True
            continue

        m = _DOCKER_PS_UP_RE.search(line)
        if m is not None and not any(
            marker in m.group(0)
            for marker in ("(unhealthy)", "(health: starting)", "(Paused)")
        ):
            continue
        keep[i] = True

    return keep, [0] * len(lines), [0] * len(lines)

_REQUIREMENT_LINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?\s*(?:===|==|>=|<=|~=|!=|>|<|@)\s*\S+(?:\s*;.*)?$")


def _detect_requirements(text: str) -> bool:
    non_blank = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if len(non_blank) < 15:
        return False
    matches = sum(1 for line in non_blank if _REQUIREMENT_LINE_RE.match(line))
    return matches * 10 >= 9 * len(non_blank)


def _classify_requirements(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [not _REQUIREMENT_LINE_RE.match(line.strip()) for line in lines]
    return keep, [0] * len(lines), [0] * len(lines)


_NPM_AUDIT_SEVERITY_RE = re.compile(r"^Severity: (low|moderate|high|critical)\b", re.IGNORECASE)


def _detect_npm_audit(text: str) -> bool:
    if "# npm audit report" not in text:
        return False
    return sum(1 for line in text.splitlines() if _NPM_AUDIT_SEVERITY_RE.match(line.strip())) >= 3


def _classify_npm_audit(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    first_header_seen = False
    i = 0
    n = len(lines)

    while i < n:
        if lines[i].strip() == "":
            i += 1
            continue

        start = i
        while i < n and lines[i].strip() != "":
            i += 1
        end = i - 1
        block = lines[start : end + 1]

        severities = [
            match.group(1).lower()
            for line in block
            if (match := _NPM_AUDIT_SEVERITY_RE.match(line.strip()))
        ]
        is_low_block = severities == ["low"]

        if is_low_block:
            for idx in range(start, end + 1):
                keep[idx] = False
            if end + 1 < n and lines[end + 1].strip() == "":
                keep[end + 1] = False

        for idx, line in enumerate(block, start=start):
            if line.strip() == "# npm audit report":
                if first_header_seen:
                    keep[idx] = False
                    if idx + 1 < n and lines[idx + 1].strip() == "":
                        keep[idx + 1] = False
                else:
                    first_header_seen = True
                    keep[idx] = True

    return keep, [0] * len(lines), [0] * len(lines)


_PLAYWRIGHT_RUNNING_RE = re.compile(r"^Running \d+ tests? using \d+ workers?\b")
_PLAYWRIGHT_PASS_RE = re.compile(r"^\s*(?:\u2713|\u2714|ok)\s+\d+\s+(?:\[[^\]]+\]\s+\u203a\s+)?\S+:\d+:\d+\s+\u203a")


def _detect_playwright(text: str) -> bool:
    non_blank = [line for line in text.splitlines() if line.strip()]
    if not any(_PLAYWRIGHT_RUNNING_RE.match(line.strip()) for line in non_blank[:20]):
        return False
    return sum(1 for line in text.splitlines() if _PLAYWRIGHT_PASS_RE.match(line)) >= 3


def _classify_playwright(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    for i, line in enumerate(lines):
        if _PLAYWRIGHT_PASS_RE.match(line) and "(retry #" not in line:
            keep[i] = False
    return keep, [0] * len(lines), [0] * len(lines)


_TOP_SUMMARY_RE = re.compile(r"^top - \d{1,2}:\d{2}:\d{2} up ")
_TOP_HEADER_RE = re.compile(r"^\s*PID\s+USER\s+PR\s+NI\s+VIRT\s+RES\s+SHR\s+S\s+%CPU\s+%MEM\s+TIME\+\s+COMMAND\s*$")


def _detect_top(text: str) -> bool:
    lines = text.splitlines()
    first = next((line for line in lines if line.strip()), None)
    if first is None or not _TOP_SUMMARY_RE.match(first):
        return False
    header_idx = next((i for i, line in enumerate(lines) if _TOP_HEADER_RE.match(line)), None)
    if header_idx is None:
        return False
    return sum(1 for line in lines[header_idx + 1:] if line.strip()) >= 10


def _classify_top(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    in_rows = False
    current_rows: list[tuple[int, float, float, str]] = []

    def _finalize(rows: list[tuple[int, float, float, str]]) -> None:
        if not rows:
            return
        max_cpu = max(cpu for _, cpu, _, _ in rows)
        max_mem = max(mem for _, _, mem, _ in rows)
        max_cpu_idx = next(idx for idx, cpu, _, _ in rows if cpu == max_cpu)
        max_mem_idx = next(idx for idx, _, mem, _ in rows if mem == max_mem)
        for idx, cpu, mem, state in rows:
            if (
                cpu >= _PS_CPU_HIGH
                or mem >= _PS_MEM_HIGH
                or state.startswith(("Z", "D"))
                or idx == max_cpu_idx
                or idx == max_mem_idx
            ):
                keep[idx] = True
            else:
                keep[idx] = False

    for i, line in enumerate(lines):
        if _TOP_HEADER_RE.match(line):
            _finalize(current_rows)
            current_rows = []
            in_rows = True
            continue
        if _TOP_SUMMARY_RE.match(line):
            _finalize(current_rows)
            current_rows = []
            in_rows = False
            continue
        if in_rows and line.strip():
            parts = line.split(None, 11)
            if len(parts) == 12:
                try:
                    cpu = float(parts[8])
                    mem = float(parts[9])
                except ValueError:
                    continue
                if not (0 <= cpu < float("inf") and 0 <= mem < float("inf")):
                    return [True] * len(lines), [0] * len(lines), [0] * len(lines)
                current_rows.append((i, cpu, mem, parts[7]))

    _finalize(current_rows)
    return keep, [0] * len(lines), [0] * len(lines)


_CMAKE_PROBE_OK_RE = re.compile(r"^-- (?:(?:Looking for|Performing Test|Check(?:ing)? (?:for|if|whether|size of)|Detecting) .+ - (?:found|done|Success|works|yes|skipped)|Found [^:\n]+: .+|The (?:C|CXX|Fortran|CUDA) compiler identification is .+)\s*$")
_CMAKE_SIGNATURE_RE = re.compile(r"^(?:-- Configuring (?:done|incomplete)|-- Generating done|-- Build files have been written to|CMake (?:Error|Warning)\b|-- The (?:C|CXX) compiler identification is )")


def _detect_cmake(text: str) -> bool:
    lines = text.splitlines()
    return (
        sum(1 for line in lines if _CMAKE_PROBE_OK_RE.match(line)) >= 8
        and any(_CMAKE_SIGNATURE_RE.match(line) for line in lines)
    )


_CMAKE_COMPILER_ID_RE = re.compile(r"^-- The (?:C|CXX|Fortran|CUDA) compiler identification is ")


def _classify_cmake(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [not _CMAKE_PROBE_OK_RE.match(line) for line in lines]
    for i, line in enumerate(lines):
        if _CMAKE_COMPILER_ID_RE.match(line):
            keep[i] = True
    return keep, [0] * len(lines), [0] * len(lines)


_NPM_TREE_LINE_RE = re.compile(r"^[│|\s]*(?:[├└]─[─┬]|[+\`]-[-+]) ")
_NPM_TREE_ROOT_RE = re.compile(r"^\S+@\S+(?: \S.*)?$")
_NPM_TREE_PROBLEM_RE = re.compile(r"UNMET (?:OPTIONAL |PEER )?DEPENDENCY|\binvalid\b|\bextraneous\b|\bmissing\b|npm (?:ERR!|error)")


def _detect_npm_tree(text: str) -> bool:
    if "@" not in text or not ("├" in text or "└" in text or "+-" in text or "`-" in text):
        return False
    lines = text.splitlines()
    root_index = None
    for i, line in enumerate(lines):
        if line.strip():
            root_index = i
            break
    if root_index is None:
        return False

    root = lines[root_index]
    if not _NPM_TREE_ROOT_RE.match(root) or _NPM_TREE_LINE_RE.match(root):
        return False

    after = lines[root_index + 1 :]
    non_empty_after = [line for line in after if line.strip()]
    tree_after = [line for line in after if _NPM_TREE_LINE_RE.match(line)]

    if len(tree_after) < 8:
        return False
    if not non_empty_after:
        return False
    return len(tree_after) * 5 >= len(non_empty_after) * 3


def _npm_tree_parents(lines: list[str]) -> dict[int, int | None]:
    """Map each tree line's index to its parent's, ``None`` at the top level."""

    def _prefix(line: str) -> str:
        for i, ch in enumerate(line):
            if ch in "├└+`":
                return line[:i]
        return line

    ancestors: list[tuple[int, int]] = []
    parents: dict[int, int | None] = {}
    for i, line in enumerate(lines):
        if _NPM_TREE_LINE_RE.match(line):
            depth = len(_prefix(line))
            while ancestors and ancestors[-1][0] >= depth:
                ancestors.pop()
            parents[i] = ancestors[-1][1] if ancestors else None
            ancestors.append((depth, i))
    return parents


def _keep_npm_tree_paths(keep: list[bool], parents: dict[int, int | None], indices: list[int]) -> None:
    """Keep each tree line in ``indices`` and the dependency chain above it."""
    for index in indices:
        keep[index] = True
        parent = parents.get(index)
        while parent is not None and not keep[parent]:
            keep[parent] = True
            parent = parents[parent]


def _classify_npm_tree(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    parents = _npm_tree_parents(lines)
    keep = [i not in parents for i in range(len(lines))]
    first_tree = next(iter(parents), None)
    if first_tree is not None:
        keep[first_tree] = True
    _keep_npm_tree_paths(keep, parents, [i for i in parents if _NPM_TREE_PROBLEM_RE.search(lines[i])])
    return keep, [0] * len(lines), [0] * len(lines)


_CURL_REQUEST_RE = re.compile(r"^> [A-Z]+ \S+ HTTP/[\d.]+\s*$")
_CURL_STATUS_RE = re.compile(r"^< HTTP/[\d.]+ \d{3}\b")
_CURL_TRACE_RE = re.compile(r"^(?:[*<>{}](?: |$)|[*<>]$)")
_CURL_TLS_NOISE_RE = re.compile(r"^\* (?:TLSv1(?:\.\d)?|SSLv3) \((?:IN|OUT)\), (?:TLS (?:handshake|change cipher|header|Unknown)|Unknown)\b|^[{}] \[\d+ bytes data\]")
_CURL_KEY_HEADER_RE = re.compile(r"^< (?:content-type|content-length|location|retry-after|www-authenticate|[\w-]*(?:error|reason|status|ratelimit|retry|auth)[\w-]*):", re.IGNORECASE)


def _detect_curl_verbose(text: str) -> bool:
    if "> " not in text or "< HTTP/" not in text:
        return False
    lines = text.splitlines()
    request_lines = 0
    status_lines = 0
    trace_lines = 0
    for line in lines:
        if _CURL_REQUEST_RE.match(line):
            request_lines += 1
        if _CURL_STATUS_RE.match(line):
            status_lines += 1
        if _CURL_TRACE_RE.match(line):
            trace_lines += 1
    return request_lines >= 1 and status_lines >= 1 and trace_lines >= 8


def _classify_curl_verbose(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    for index, line in enumerate(lines):
        if _CURL_TLS_NOISE_RE.match(line):
            keep[index] = False

    response_headers: list[int] = []

    def flush_headers() -> None:
        if len(response_headers) > 6:
            for index in response_headers:
                if not _CURL_KEY_HEADER_RE.match(lines[index]):
                    keep[index] = False
        response_headers.clear()

    for index, line in enumerate(lines):
        if _CURL_STATUS_RE.match(line):
            flush_headers()
        elif re.match(r"^< [!#$%&'*+.^_`|~0-9A-Za-z-]+:", line):
            response_headers.append(index)
    flush_headers()

    return keep, [0] * len(lines), [0] * len(lines)


_ROLLOUT_WAIT_RE = re.compile(r'^Waiting for (?:deployment|daemon set|statefulset|rollout|replication controller) "[^"]+" (?:rollout|spec update|partitioned roll out|update)? ?to (?:finish|be observed)\b')


def _detect_rollout_wait(text: str) -> bool:
    if "Waiting for " not in text:
        return False
    return sum(1 for line in text.splitlines() if _ROLLOUT_WAIT_RE.match(line)) >= 6


def _classify_rollout_wait(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    groups: dict[str, list[int]] = {}
    for index, line in enumerate(lines):
        match = _ROLLOUT_WAIT_RE.match(line)
        if match:
            groups.setdefault(match.group(), []).append(index)
    for matching in groups.values():
        if len(matching) >= 6:
            keep_indices = {matching[0], *matching[-2:]}
            for index in matching:
                if index not in keep_indices:
                    keep[index] = False
    return keep, [0] * len(lines), [0] * len(lines)


_SYSTEMD_BLAME_RE = re.compile(r"^\s*((?:\d+(?:\.\d+)?(?:h|min|s|ms|us|µs)\s?)+)\s+\S+\.(?:service|mount|socket|target|device|timer|slice|swap|path|scope|automount)\s*$")


def _systemd_duration_seconds(spec: str) -> float:
    units = {
        "h": 3600.0,
        "min": 60.0,
        "s": 1.0,
        "ms": 1e-3,
        "us": 1e-6,
        "µs": 1e-6,
    }
    total = 0.0
    for number, unit in re.findall(r"(\d+(?:\.\d+)?)(h|min|ms|us|µs|s)", spec):
        total += float(number) * units[unit]
    return total


_SYSTEMD_UNIT_HINT_RE = re.compile(r"\.(?:service|mount|socket|target|device|timer|slice|swap|path|scope|automount)\b")


def _detect_systemd_blame(text: str) -> bool:
    if _SYSTEMD_UNIT_HINT_RE.search(text) is None:
        return False
    non_empty_lines = [line for line in text.splitlines() if line.strip()]
    if not non_empty_lines:
        return False
    matches = sum(1 for line in non_empty_lines if _SYSTEMD_BLAME_RE.match(line))
    return matches >= 10 and matches >= 0.7 * len(non_empty_lines)


def _classify_systemd_blame(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    blame = []
    for index, line in enumerate(lines):
        match = _SYSTEMD_BLAME_RE.match(line)
        if match:
            duration = _systemd_duration_seconds(match.group(1))
            blame.append((duration, index))
    if len(blame) > 10:
        keep_indices = {index for _, index in sorted(blame, key=lambda item: (-item[0], item[1]))[:10]}
        for _, index in blame:
            if keep[index] and index not in keep_indices:
                keep[index] = False
    return keep, [0] * len(lines), [0] * len(lines)


_ZERO_CELL_RE = re.compile(r"^0+(?:\.0+)?%?$")
_NUMERIC_CELL_RE = re.compile(r"^-?\d+(?:\.\d+)?%?$")


def _zero_row(line: str, width: int) -> bool:
    cells = line.split()
    return len(cells) == width and width >= 4 and all(
        _ZERO_CELL_RE.match(cell) for cell in cells[1:]
    )


def _numeric_row(line: str, width: int) -> bool:
    cells = line.split()
    return len(cells) == width and width >= 4 and all(
        _NUMERIC_CELL_RE.match(cell) for cell in cells[1:]
    )


_ZERO_ROW_HINT_RE = re.compile(r"(?m)^[^\S\n]*\S+(?:[^\S\n]+0+(?:\.0+)?%?){3,}[^\S\n]*$")


def _detect_zero_rows(text: str) -> bool:
    if "0" not in text:
        return False
    if _ZERO_ROW_HINT_RE.search(text) is None:
        return False
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return False

    header = lines[0]
    width = len(header.split())
    if width < 4:
        return False
    if any(_NUMERIC_CELL_RE.match(cell) for cell in header.split()):
        return False

    zero_rows = 0
    data_rows = 0
    for line in lines[1:]:
        data_rows += 1
        if not _numeric_row(line, width):
            return False
        if _zero_row(line, width):
            zero_rows += 1

    if zero_rows < 8:
        return False
    if data_rows == 0:
        return False
    return zero_rows * 2 >= data_rows


def _classify_zero_rows(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    non_empty = [index for index, line in enumerate(lines) if line.strip()]
    if not non_empty:
        return keep, [0] * len(lines), [0] * len(lines)

    width = len(lines[non_empty[0]].split())
    zero_indices = [index for index in non_empty if _zero_row(lines[index], width)]
    for index in zero_indices[1:]:
        keep[index] = False

    return keep, [0] * len(lines), [0] * len(lines)


_PING_REPLY_RE = re.compile(r"^\d+ bytes from .*\bicmp_seq=\d+.*\btime[=<]([\d.]+) ?ms")
_PING_HEADER_RE = re.compile(r"^PING \S+")


def _detect_ping(text: str) -> bool:
    if "PING " not in text or "icmp_seq=" not in text:
        return False
    lines = text.splitlines()
    if not any(_PING_HEADER_RE.match(line) for line in lines):
        return False
    return sum(1 for line in lines if _PING_REPLY_RE.match(line)) >= 8


def _classify_ping(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    reply_indices = [index for index, line in enumerate(lines) if _PING_REPLY_RE.match(line)]
    if not reply_indices:
        return keep, [0] * len(lines), [0] * len(lines)

    keep_indices = set(reply_indices[:2])
    keep_indices.add(reply_indices[-1])

    def _time_ms(index: int) -> float:
        match = _PING_REPLY_RE.match(lines[index])
        return float(match.group(1)) if match else -1.0

    keep_indices.add(max(reply_indices, key=_time_ms))

    for index in reply_indices:
        if index not in keep_indices:
            keep[index] = False

    return keep, [0] * len(lines), [0] * len(lines)


_PROGRESS_LINE_RE = re.compile(r"^\s*(?:\[[=#>\-.*\s]*\d{1,3}(?:\.\d+)?%[=#>\-.*\s]*\]|(?:Verification|Progress:?|Scanning|Processing)?\s*\d{1,3}(?:\.\d+)?%\s*(?:complete|completed|done)?\.?|(?:Downloading|Installing|Preparing|Extracting|Verifying|Uploading)\b[^%\n]{0,80}?:\s*\d{1,3}(?:\.\d+)?%)\s*$", re.IGNORECASE)


def _progress_line(line: str) -> re.Match[str] | None:
    # Trailing padding is stripped once: ``\s*$`` in the pattern would
    # otherwise backtrack quadratically over a long run of spaces.
    return _PROGRESS_LINE_RE.match(line.rstrip())


def _detect_progress(text: str) -> bool:
    if "%" not in text:
        return False
    return sum(1 for line in text.splitlines() if _progress_line(line)) >= 8


def _classify_progress(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    i = 0
    n = len(lines)
    while i < n:
        if _progress_line(lines[i]):
            start = i
            while i < n and (_progress_line(lines[i]) or lines[i].strip() == ""):
                i += 1

            last = i - 1
            while last >= start and lines[last].strip() == "":
                last -= 1

            for j in range(start, i):
                if _progress_line(lines[j]) and j != last:
                    keep[j] = False
        else:
            i += 1

    return keep, [0] * n, [0] * n


_TRACEROUTE_HEADER_RE = re.compile(r"^\s*(?:traceroute6? to |Tracing route to )")
_TRACEROUTE_TIMEOUT_RE = re.compile(r"^\s*\d+\s+(?:\*\s+){2}\*(?:\s+Request timed out\.)?\s*$")


def _detect_traceroute(text: str) -> bool:
    if "*" not in text:
        return False

    header_seen = False
    timeout_count = 0
    for line in text.splitlines():
        if not header_seen and _TRACEROUTE_HEADER_RE.match(line):
            header_seen = True
        if _TRACEROUTE_TIMEOUT_RE.match(line):
            timeout_count += 1
        if header_seen and timeout_count >= 3:
            return True
    return False


def _classify_traceroute(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    i = 0
    while i < n:
        if _TRACEROUTE_TIMEOUT_RE.match(lines[i]):
            start = i
            while i < n and _TRACEROUTE_TIMEOUT_RE.match(lines[i]):
                i += 1
            end = i - 1
            if end - start + 1 >= 3:
                for j in range(start + 1, end):
                    keep[j] = False
        else:
            i += 1

    return keep, [0] * n, [0] * n


_SCLIENT_PKEY_RE = re.compile(r"^\s+a:PKEY: ")


def _detect_openssl_sclient(text: str) -> bool:
    if "CONNECTED(" not in text:
        return False

    has_connected = False
    has_result = False
    for line in text.splitlines():
        if line.startswith("CONNECTED("):
            has_connected = True
        if "Verify return code:" in line or "Certificate chain" in line:
            has_result = True
        if has_connected and has_result:
            return True

    return False


def _classify_openssl_sclient(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    stripped_lines = [line.strip() for line in lines]

    has_end_after = [False] * n
    seen_end = False
    for i in range(n - 1, -1, -1):
        has_end_after[i] = seen_end
        if stripped_lines[i] == "-----END CERTIFICATE-----":
            seen_end = True

    in_certificate = False
    for i, line in enumerate(lines):
        stripped = stripped_lines[i]
        if stripped == "-----BEGIN CERTIFICATE-----":
            in_certificate = has_end_after[i]
            continue
        if stripped == "-----END CERTIFICATE-----":
            in_certificate = False
            continue

        if in_certificate or _SCLIENT_PKEY_RE.match(line):
            keep[i] = False

    return keep, [0] * n, [0] * n


_PS_DASH_RE = re.compile(r"^\s*-{2,}(?:\s+-{2,})+\s*$")


def _ps_row_signature(line: str) -> str:
    return _DIGITS_RE.sub("0", " ".join(line.split()))


def _ps_dash_index(lines: list[str]) -> int | None:
    for i, line in enumerate(lines):
        if i == 0:
            continue
        if _PS_DASH_RE.match(line):
            previous = lines[i - 1]
            if previous.strip() and not _PS_DASH_RE.match(previous):
                return i
    return None


def _detect_ps_table(text: str) -> bool:
    if "--" not in text:
        return False
    lines = text.splitlines()
    d = _ps_dash_index(lines)
    if d is None:
        return False
    return sum(1 for line in lines[d + 1:] if line.strip()) >= 10


def _classify_ps_table(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    d = _ps_dash_index(lines)
    if d is None:
        return keep, [0] * n, [0] * n

    groups: dict[str, list[int]] = {}
    for i in range(d + 1, n):
        if lines[i].strip():
            groups.setdefault(_ps_row_signature(lines[i]), []).append(i)

    for indices in groups.values():
        if len(indices) >= 5:
            for i in indices[1:-1]:
                keep[i] = False

    return keep, [0] * n, [0] * n


_PS_ERROR_RECORD_RE = re.compile(r"^\s+\+ (?:CategoryInfo|FullyQualifiedErrorId)\s+: ")


def _detect_ps_error(text: str) -> bool:
    if "+ " not in text:
        return False
    lines = text.splitlines()
    if len(lines) < 12:
        return False
    return any(_PS_ERROR_RECORD_RE.match(line) for line in lines)


def _classify_ps_error(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    i = 0
    while i < n:
        if not lines[i].strip():
            i += 1
            continue
        sig = _ps_row_signature(lines[i])
        j = i + 1
        while j < n and lines[j].strip() and _ps_row_signature(lines[j]) == sig:
            j += 1
        if j - i >= 5:
            for k in range(i + 1, j - 1):
                keep[k] = False
        i = j
    return keep, [0] * n, [0] * n


_MSI_ROUTINE_RE = re.compile(r"^(?:MSI \([sc]\) \([0-9A-F]{2}:[0-9A-F]{2}\) \[[\d:]+\]: Doing action: \S+\s*$|Action start \d{1,2}:\d{2}:\d{2}: \S+\.\s*$|Action ended \d{1,2}:\d{2}:\d{2}: \S+\. Return value [01]\.\s*$)")


def _detect_msi_log(text: str) -> bool:
    if "Action " not in text:
        return False

    has_marker = False
    routine_count = 0
    for line in text.splitlines():
        if "=== Verbose logging started" in line or "MSI (s)" in line or "MSI (c)" in line:
            has_marker = True
        if _MSI_ROUTINE_RE.match(line):
            routine_count += 1

    return has_marker and routine_count >= 10


def _classify_msi_log(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    for i, line in enumerate(lines):
        if _MSI_ROUTINE_RE.match(line):
            keep[i] = False
    return keep, [0] * n, [0] * n


_NETSTAT_HEADER_RE = re.compile(r"^\s*Proto\s+(?:Recv-Q\s+Send-Q\s+)?Local Address\s+Foreign Address\b")
_NETSTAT_ROW_RE = re.compile(r"^\s*(tcp6?|udp6?|TCP|UDP)\s+\S")
_NETSTAT_STATE_RE = re.compile(r"\b(ESTABLISHED|LISTENING|LISTEN|TIME_WAIT|CLOSE_WAIT|SYN_SENT|SYN_RECV|SYN_RECEIVED|FIN_WAIT_?[12]|LAST_ACK|CLOSING|CLOSED)\b")


def _detect_netstat(text: str) -> bool:
    if "Local Address" not in text:
        return False
    header_seen = False
    row_count = 0
    for line in text.splitlines():
        if not header_seen and _NETSTAT_HEADER_RE.match(line):
            header_seen = True
        if _NETSTAT_ROW_RE.match(line):
            row_count += 1
    return header_seen and row_count >= 10


def _classify_netstat(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    groups: dict[tuple[str, str], list[int]] = {}
    for i, line in enumerate(lines):
        match = _NETSTAT_ROW_RE.match(line)
        if match is None:
            continue
        proto = match.group(1).lower()
        state_match = _NETSTAT_STATE_RE.search(line)
        state = state_match.group(1) if state_match else ""
        groups.setdefault((proto, state), []).append(i)
    for indices in groups.values():
        if len(indices) >= 5:
            for index in indices[1:-1]:
                keep[index] = False
    return keep, [0] * n, [0] * n


_IPCONFIG_ADAPTER_RE = re.compile(r"^\S.*\badapter\b.*:\s*$")
_IPCONFIG_DISCONNECTED_RE = re.compile(r"^\s+Media State[ .]*: Media disconnected\s*$")


def _detect_ipconfig(text: str) -> bool:
    if "Windows IP Configuration" not in text:
        return False
    return sum(1 for line in text.splitlines() if _IPCONFIG_ADAPTER_RE.match(line)) >= 4


def _classify_ipconfig(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    headers = [i for i, line in enumerate(lines) if _IPCONFIG_ADAPTER_RE.match(line)]
    disconnected_sections = []
    for position, start in enumerate(headers):
        end = headers[position + 1] if position + 1 < len(headers) else n
        if any(_IPCONFIG_DISCONNECTED_RE.match(line) for line in lines[start:end]):
            disconnected_sections.append((start, end))
    if len(disconnected_sections) < 3:
        return keep, [0] * n, [0] * n
    for start, end in disconnected_sections[1:]:
        for index in range(start + 1, end):
            keep[index] = False
    return keep, [0] * n, [0] * n


_INDEXED_ITEM_RE = re.compile(r"^\s+\[\d{1,4}\]: \S")


def _detect_indexed_list(text: str) -> bool:
    if "]: " not in text:
        return False
    run = 0
    for line in text.splitlines():
        if _INDEXED_ITEM_RE.match(line):
            run += 1
            if run >= 8:
                return True
        else:
            run = 0
    return False


def _classify_indexed_list(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    i = 0
    while i < n:
        if _INDEXED_ITEM_RE.match(lines[i]):
            start = i
            while i < n and _INDEXED_ITEM_RE.match(lines[i]):
                i += 1
            end = i
            if end - start >= 8:
                for index in range(start + 2, end - 1):
                    keep[index] = False
        else:
            i += 1
    return keep, [0] * n, [0] * n


_NMAP_PORT_RE = re.compile(r"^\d{1,5}/(?:tcp|udp|sctp)\s+(\S+)\s")


def _detect_nmap(text: str) -> bool:
    if "Nmap scan report for" not in text:
        return False
    return sum(1 for line in text.splitlines() if _NMAP_PORT_RE.match(line)) >= 8


def _classify_nmap(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    i = 0
    while i < n:
        match = _NMAP_PORT_RE.match(lines[i])
        if match is None:
            i += 1
            continue
        state = match.group(1)
        start = i
        while i + 1 < n:
            next_match = _NMAP_PORT_RE.match(lines[i + 1])
            if next_match is not None and next_match.group(1) == state:
                i += 1
            else:
                break
        end = i
        if state != "open" and end - start + 1 >= 6:
            for index in range(start + 1, end):
                keep[index] = False
        i += 1
    return keep, [0] * n, [0] * n


_PSQL_RULE_RE = re.compile(r"^-+(?:\+-+)+\s*$")


def _pg_settings_layout(lines: list[str]) -> tuple[int, int] | None:
    for index in range(min(5, len(lines) - 1)):
        line = lines[index]
        if "|" not in line:
            continue
        cells = [cell.strip().lower() for cell in line.split("|")]
        source_positions = [position for position, cell in enumerate(cells) if cell == "source"]
        if len(source_positions) != 1:
            continue
        if _PSQL_RULE_RE.match(lines[index + 1]):
            return index, source_positions[0]
    return None


def _detect_pg_settings(text: str) -> bool:
    if "source" not in text or "| default" not in text:
        return False
    lines = text.splitlines()
    layout = _pg_settings_layout(lines)
    if layout is None:
        return False
    header_index, source_column = layout
    header = lines[header_index]
    data_rows = [
        line
        for line in lines[header_index + 2 :]
        if "|" in line and line.count("|") == header.count("|")
    ]
    if len(data_rows) < 20:
        return False
    default_rows = 0
    for line in data_rows:
        cells = line.split("|")
        if len(cells) > source_column and cells[source_column].strip() == "default":
            default_rows += 1
    return default_rows * 5 >= len(data_rows) * 3


def _classify_pg_settings(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    layout = _pg_settings_layout(lines)
    if layout is None:
        return keep, [0] * len(lines), [0] * len(lines)
    header_index, source_column = layout
    header = lines[header_index]
    dropped = 0
    for index in range(header_index + 2, len(lines)):
        line = lines[index]
        if "|" not in line or line.count("|") != header.count("|"):
            continue
        cells = line.split("|")
        if len(cells) > source_column and cells[source_column].strip() == "default":
            keep[index] = False
            dropped += 1
    if dropped < 10:
        return [True] * len(lines), [0] * len(lines), [0] * len(lines)
    return keep, [0] * len(lines), [0] * len(lines)


_MACOS_LOG_RE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+[+-]\d{4}\s+0x[0-9a-f]+\s+(Default|Info|Debug|Error|Fault|Activity)\s")
_MACOS_LOG_COMPACT_RE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+\s+(Df|I|Db|E|Fa|A)\s+\S+\[\d+:[0-9a-f]+\]")


def _macos_log_level(line: str) -> str | None:
    match = _MACOS_LOG_RE.match(line)
    if match is not None:
        return match.group(1)
    match = _MACOS_LOG_COMPACT_RE.match(line)
    if match is not None:
        return match.group(1)
    return None


def _detect_macos_log(text: str) -> bool:
    if "0x" not in text and "[" not in text:
        return False

    lines = text.splitlines()
    level_lines = 0
    year_lines = 0
    year_level_lines = 0
    has_error = False

    for line in lines:
        level = _macos_log_level(line)
        if level is not None:
            level_lines += 1
            if level in ("Error", "Fault", "E", "Fa"):
                has_error = True

        if len(line) > 4 and line[:4].isdigit() and line[4] == "-":
            year_lines += 1
            if level is not None:
                year_level_lines += 1

    if level_lines < 10 or not has_error:
        return False
    if year_lines and year_level_lines * 5 < year_lines * 4:
        return False
    return True


def _classify_macos_log(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    levels = [_macos_log_level(line) for line in lines]
    error_levels = ("Error", "Fault", "E", "Fa")

    routine_indices = [
        i for i, level in enumerate(levels)
        if level is not None and level not in error_levels
    ]
    if routine_indices:
        keep[routine_indices[0]] = True
        keep[routine_indices[-1]] = True

    for i, level in enumerate(levels):
        if level is None:
            keep[i] = True
        elif level in error_levels:
            keep[i] = True
            if i > 0 and levels[i - 1] is not None and levels[i - 1] not in error_levels:
                keep[i - 1] = True
            if i + 1 < n and levels[i + 1] is not None and levels[i + 1] not in error_levels:
                keep[i + 1] = True

    if sum(not kept for kept in keep) < 5:
        keep = [True] * n

    return keep, [0] * n, [0] * n


_VMSTAT_HEADER_RE = re.compile(r"^\s*r\s+b\s+swpd\s+free\s+")
_VMSTAT_ROW_RE = re.compile(r"^\s*\d+(?:\s+\d+){15,17}\s*$")


def _detect_vmstat(text: str) -> bool:
    if "swpd" not in text or "procs" not in text:
        return False
    lines = text.splitlines()
    has_header = any(_VMSTAT_HEADER_RE.match(line) for line in lines)
    row_count = sum(1 for line in lines if _VMSTAT_ROW_RE.match(line))
    return has_header and row_count >= 10


def _classify_vmstat(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    row_indices = [i for i, line in enumerate(lines) if _VMSTAT_ROW_RE.match(line)]
    if len(row_indices) < 10:
        return [True] * n, [0] * n, [0] * n

    keep = [False] * n
    row_set = set(row_indices)
    for i in range(n):
        if i not in row_set:
            keep[i] = True

    parsed_rows = [[int(part) for part in lines[i].split()] for i in row_indices]
    min_columns = min(len(row) for row in parsed_rows)
    medians = [
        statistics.median([row[c] for row in parsed_rows])
        for c in range(min_columns)
    ]

    outlier_flags = []
    for row in parsed_rows:
        is_outlier = False
        for c, value in enumerate(row):
            if c >= min_columns:
                break
            median = medians[c]
            if (value >= 5 * max(median, 1) and value - median >= 5) or (
                median >= 50 and value * 5 <= median
            ):
                is_outlier = True
                break
        outlier_flags.append(is_outlier)

    if not any(outlier_flags):
        return [True] * n, [0] * n, [0] * n

    keep[row_indices[0]] = True
    keep[row_indices[-1]] = True
    for index, is_outlier in zip(row_indices, outlier_flags):
        if is_outlier:
            keep[index] = True

    return keep, [0] * n, [0] * n


_APT_UPGRADABLE_RE = re.compile(r"^(\S+)/(\S+) \S+ \S+ \[upgradable from: [^\]]+\]\s*$")


def _detect_apt_upgradable(text: str) -> bool:
    if "[upgradable from: " not in text:
        return False
    return sum(1 for line in text.splitlines() if _APT_UPGRADABLE_RE.match(line)) >= 10


def _classify_apt_upgradable(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    index = 0
    while index < n:
        match = _APT_UPGRADABLE_RE.match(lines[index])
        if match is None:
            keep[index] = True
            index += 1
            continue
        if "-security" in match.group(2):
            keep[index] = True
            index += 1
            continue
        start = index
        while index < n:
            run_match = _APT_UPGRADABLE_RE.match(lines[index])
            if run_match is not None and "-security" not in run_match.group(2):
                index += 1
            else:
                break
        if index - start < 6:
            for run_index in range(start, index):
                keep[run_index] = True
        else:
            keep[start] = True
            keep[index - 1] = True
    return keep, [0] * n, [0] * n




def detect_test_runner_uncached(text: str) -> str | None:
    """``"cargo"``, ``"go"``, ``"jest"``, ``"pytest"``, ``"gradle"``, ``"rspec"``,
    ``"phpunit"``, ``"dotnet"``, ``"lint"``, ``"slowlog"``, ``"env_dump"``,
    ``"terraform_plan"``, ``"bundle_assets"``, ``"ansible"``, ``"pip_install"``, ``"rust_build"``, ``"git_status"``, ``"package_install"``, ``"ps_aux"``, ``"docker_ps"``, ``"requirements"``, ``"npm_audit"``, ``"playwright"``, ``"top"``, ``"cmake"``, ``"npm_tree"``, ``"curl_verbose"``, ``"rollout_wait"``, ``"systemd_blame"``, ``"zero_rows"``, ``"ping"``, ``"progress"``, ``"traceroute"``, ``"openssl_sclient"``, ``"ps_table"``, ``"ps_error"``, ``"msi_log"``, ``"netstat"``, ``"ipconfig"``, ``"indexed_list"``, ``"nmap"``, ``"pg_settings"``, ``"macos_log"``, ``"vmstat"``, ``"apt_upgradable"`` or ``"kubectl"`` for recognised output.

    Vitest-style ``Tests  N passed`` output is left to the legacy path.
    One pass over the lines, each capped at ``_LINE_CAP`` characters (a long
    line with many ``N passed`` fragments made the old whole-text regex cubic).
    """
    if _RUNNER_HINT_RE.search(text) is None:
        return _detect_non_runner_format(text)
    running = cargo_result = jest_suites = jest_tests = go = pytest_open = pytest_sum = False
    cargo_test = False
    gradle_task = gradle_end = rspec = phpunit = dotnet = pytest_q = pytest_prog = False
    first = None
    surefire_run = surefire_running = False
    k8s_events = False
    jest_badge = 0
    jest_badge_fail = False
    jest_block = False
    for ln in text.split("\n"):
        if len(ln) > _LINE_CAP:
            continue
        if first is None and ln.strip():
            first = ln
        if ln[:6].lstrip().startswith(("PASS", "FAIL")):
            m = _JEST_SUITE_LINE_RE.match(ln)
            if m:
                jest_badge += 1
                if m.group(1) == "FAIL":
                    jest_badge_fail = True
        if not jest_block and "●" in ln and _JEST_BLOCK_RE.match(ln):
            jest_block = True
        if not gradle_task and ln.startswith("> Task :") and _GRADLE_TASK_RE.match(ln):
            gradle_task = True
        if not gradle_end and (ln[:1] in ("B", "F") or ln[:1].isdigit()) and _GRADLE_END_RE.match(ln):
            gradle_end = True
        if not rspec and ln[:1].isdigit() and _RSPEC_SUMMARY_RE.match(ln):
            rspec = True
        if not phpunit and (ln.startswith("PHPUnit ") and _PHPUNIT_HEAD_RE.match(ln) or ln.startswith("Tests: ") and ", Assertions: " in ln):
            phpunit = True
        if not dotnet and "Failed:" in ln and _DOTNET_SUMMARY_RE.match(ln):
            dotnet = True
        if not pytest_q and ln.lstrip()[:1].isdigit() and _PYTEST_Q_SUMMARY_RE.match(ln.strip()):
            pytest_q = True
        if not pytest_prog and _PYTEST_PROGRESS_RE.match(ln):
            pytest_prog = True
        if not k8s_events and ln.startswith("Events:"):
            k8s_events = True
        if not surefire_run and "Tests run: " in ln and _SUREFIRE_RUN_RE.match(ln):
            surefire_run = True
        if not surefire_running and "Running " in ln and _SUREFIRE_RUNNING_RE.match(ln):
            surefire_running = True
        if not cargo_test and _CARGO_TEST_RE.match(ln):
            cargo_test = True
        if ln.startswith("running ") and _CARGO_RUNNING_RE.match(ln):
            running = True
        elif ln.startswith("test result: "):
            cargo_result = True
        elif ln.startswith("Test Suites:") and ln[12:13] in (" ", "\t"):
            jest_suites = True
        elif ln.startswith("Tests:") and ln[6:7] in (" ", "\t"):
            jest_tests = True
        elif ln.startswith(("--- PASS:", "--- FAIL:", "=== RUN ")) or _GO_RESULT_RE.match(ln):
            go = True
        elif ln.startswith("===="):
            if _PYTEST_START_RE.match(ln):
                pytest_open = True
            elif _PYTEST_FINAL_RE.match(ln):
                pytest_sum = True
    if (running or cargo_test) and cargo_result:
        return "cargo"
    if jest_suites and jest_tests:
        return "jest"
    if jest_badge >= 3 and jest_badge_fail and jest_block:
        return "jest"
    if go:
        return "go"
    if gradle_task and gradle_end:
        return "gradle"
    if surefire_run and surefire_running:
        return "maven"
    if rspec:
        return "rspec"
    if phpunit:
        return "phpunit"
    if dotnet:
        return "dotnet"
    if pytest_open or pytest_sum or (pytest_q and pytest_prog):
        return "pytest"
    if first is not None and first.startswith("Name:") and k8s_events:
        return "kubectl"
    if first is not None and _K8S_GET_EVENTS_HDR_RE.match(first):
        seen = 0
        for ln in text.split("\n", 50):
            if not ln.strip():
                continue
            if seen == 0 and not _K8S_GET_EVENTS_HDR_RE.match(ln):
                break
            seen += 1
            if seen == 3:
                return "kubectl_events"
    if first is not None and _K8S_GET_PODS_HDR_RE.match(first):
        rows = 0
        for ln in text.split("\n", 50):
            if not ln.strip():
                continue
            if rows == 0:
                if not _K8S_GET_PODS_HDR_RE.match(ln):
                    break
                rows = 1
                continue
            if _K8S_GET_PODS_ROW_RE.match(ln):
                rows += 1
                if rows == 3:
                    return "kubectl_pods"
            else:
                break
    return _detect_non_runner_format(text)

def _classify_kubectl_pods(lines):
    n = len(lines)
    keep = [False] * n
    header_idx = None
    for i, line in enumerate(lines):
        if line.strip():
            header_idx = i
            break
    if header_idx is None:
        return [False] * n, [0] * n, [0] * n
    keep[header_idx] = True

    healthy = []
    for i, line in enumerate(lines):
        if i == header_idx or not line.strip():
            continue
        if not _K8S_GET_PODS_ROW_RE.match(line):
            keep[i] = True
            continue

        tokens = line.split()
        ready_idx = None
        for j, tok in enumerate(tokens):
            if re.fullmatch(r"\d+/\d+", tok):
                ready_idx = j
                break
        if ready_idx is None or ready_idx + 2 >= len(tokens):
            keep[i] = True
            continue

        ready = tokens[ready_idx]
        status = tokens[ready_idx + 1]
        restarts_token = tokens[ready_idx + 2]
        if not re.fullmatch(r"\d+", restarts_token):
            keep[i] = True
            continue

        try:
            x, y = (int(part) for part in ready.split("/"))
            restarts = int(restarts_token)
        except ValueError:
            keep[i] = True
            continue

        if (
            status not in {"Running", "Completed", "Succeeded"}
            or (status == "Running" and x != y)
            or restarts > 0
        ):
            keep[i] = True
        elif status == "Running" and x == y and restarts == 0:
            healthy.append(i)

    if healthy:
        keep[healthy[0]] = True
        keep[healthy[-1]] = True

    return keep, [0] * n, [0] * n


def _render_kept(
    lines: list[str],
    keep: list[bool],
    tests: list[int],
    suites: list[int],
    gap_marker: GapMarker | None,
    total: int,
    captured: list[int] | None = None,
    other_label: str | None = None,
) -> str:
    out: list[str] = []
    run: list[int] = []

    def flush() -> None:
        if not run:
            return
        n_tests = sum(tests[i] for i in run)
        n_suites = sum(suites[i] for i in run)
        omitted = len("\n".join(lines[i] for i in run))
        if gap_marker is not None:
            dropped = "\n".join(lines[i] for i in run)
            if omitted and dropped.strip():
                gap_kind = (
                    "tests" if n_tests else "suites" if n_suites
                    else "captured" if captured is not None and any(captured[i] for i in run)
                    else "other"
                )
                marker = str(call_gap_marker(gap_marker, omitted, total, gap_kind))
                if _inlines(gap_marker, marker, dropped):
                    out.extend(lines[i] for i in run)
                else:
                    out.append(marker)
        elif n_tests:
            out.append(f"[… {n_tests} passing {'test' if n_tests == 1 else 'tests'} omitted …]")
        elif n_suites:
            out.append(f"[… {n_suites} passing {'suite' if n_suites == 1 else 'suites'} omitted …]")
        elif captured is not None and any(captured[i] for i in run):
            n_captured = sum(1 for i in run if lines[i].strip())
            if n_captured:
                out.append(f"[… {n_captured} captured lines omitted …]")
        elif other_label is not None:
            n_other = sum(1 for i in run if lines[i].strip())
            if n_other:
                out.append(f"[… {n_other} {other_label} omitted …]")
        run.clear()

    for i, ln in enumerate(lines):
        if keep[i]:
            flush()
            out.append(ln)
        else:
            run.append(i)
    flush()
    return "\n".join(out)


# Section headers pytest itself prints between "=" rules. A "=== x ===" line
# inside a failure block that is NOT one of these is the test's own captured
# output ("===== Report ====="), not a section boundary.
_PYTEST_KNOWN_HDR_RE = re.compile(
    r"test session starts|warnings? summary(?: \(final\))?|passes|xfailures|xpasses"
    r"|slowest(?: \d+)? durations|rerun test summary info|short test summary info"
    r"|failures|errors|no tests ran(?: in [\d.]+s(?:\s*\([^)]+\))?)?",
    re.IGNORECASE,
)
# Lines of a dropped pytest section that still name a failure ("collected 3
# items / 1 error", "ERROR: ...", an exception from a ``-s`` run).
_PYTEST_FAILURE_WORD_RE = re.compile(
    r"\b(?:errors?|failed|failures?|traceback|exceptions?|fatal|panic)\b|Error\b",
    re.IGNORECASE,
)

# v1.4.1: captured-output sub-sections inside a pytest failure block.
_PYTEST_CAPTURED_HDR_RE = re.compile(
    r"^-{3,} Captured (?:log|stdout|stderr) (?:setup|call|teardown) -{3,}$"
)
_PYTEST_RULE_HDR_RE = re.compile(r"^[=-]{3,}\s.*\s[=-]{3,}$|^[=-]{3,}$")
_PYTEST_TEST_BLOCK_HDR_RE = re.compile(r"^_{3,} .+ _{3,}$")
_PYTEST_LOG_LEVEL_RE = re.compile(r"^(WARNING|ERROR|CRITICAL|FATAL)\b")


def _classify_pytest(lines: list[str]) -> tuple[list[bool], list[int], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    tests = [0] * n
    suites = [0] * n
    captured = [0] * n
    # "" (before the first header, and after the final summary) keeps what it
    # does not recognise: `make`/`tox`/compiler output around a pytest run
    # carries the errors that explain the run ("make: *** [test] Error 1").
    section = ""
    i = 0
    while i < n:
        ln = lines[i]
        m = _PYTEST_HDR_RE.match(ln)
        if m:
            name = m.group(1).lower()
            if _PYTEST_SUMMARY_RE.search(name):
                keep[i] = True
                section = ""
            elif name in {"failures", "errors"} or name.startswith("short test summary"):
                keep[i] = True
                section = "keep"
            elif section == "keep" and not _PYTEST_KNOWN_HDR_RE.fullmatch(name):
                keep[i] = True  # captured output inside a failure block
            else:
                section = "drop"
            i += 1
            continue
        if section == "keep":
            if _PYTEST_CAPTURED_HDR_RE.match(ln):
                keep[i] = True
                j = i + 1
                # A captured section runs to the next rule, test-block header
                # or pytest section header; captured stdout may hold blank
                # lines, so a blank line does not end it.
                while j < n:
                    nxt = lines[j]
                    if (
                        _PYTEST_RULE_HDR_RE.match(nxt)
                        or _PYTEST_TEST_BLOCK_HDR_RE.match(nxt)
                        or _PYTEST_HDR_RE.match(nxt)
                    ):
                        break
                    j += 1
                body_start = i + 1
                body_end = j
                while body_end > body_start and not lines[body_end - 1].strip():
                    body_end -= 1  # trailing blank lines separate the next block
                if body_end - body_start > 6:
                    from .compress_context import error_fingerprints

                    keep_idx = set()
                    for k in (body_start, body_end - 1):  # first and last line
                        if body_start <= k < body_end:
                            keep_idx.add(k)
                    for k in range(body_start, body_end):
                        if k in keep_idx:
                            keep[k] = True
                        else:
                            line = lines[k]
                            if error_fingerprints(line) or _PYTEST_LOG_LEVEL_RE.match(line):
                                keep[k] = True
                            else:
                                keep[k] = False
                                captured[k] = 1
                else:
                    for k in range(body_start, body_end):
                        keep[k] = True
                for k in range(body_end, j):
                    keep[k] = True  # the blank separator lines, as before
                i = j
                continue
            keep[i] = True
            i += 1
            continue
        if _PYTEST_Q_SUMMARY_RE.match(ln.strip()):
            keep[i] = True
            i += 1
            continue
        v = _PYTEST_VERBOSE_RE.match(ln)
        if v:
            if v.group(1) in {"FAILED", "ERROR"}:
                keep[i] = True
            else:
                tests[i] = 1
            i += 1
            continue
        p = _PYTEST_PROGRESS_RE.match(ln)
        if p:
            if "F" in p.group(1) or "E" in p.group(1):
                keep[i] = True  # names the file a failure is in (--tb=no has no block)
            else:
                tests[i] = p.group(1).count(".")
            i += 1
            continue
        if (section == "" and ln.strip()) or (
            section == "drop" and _PYTEST_FAILURE_WORD_RE.search(ln)
        ):
            keep[i] = True
        i += 1
    return keep, tests, suites, captured


def _classify_jest(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    tests = [0] * n
    suites = [0] * n
    in_block = False
    for i, ln in enumerate(lines):
        if _JEST_BLOCK_RE.match(ln):
            in_block = True
            keep[i] = True
        elif ln.lstrip(" ")[:5] in ("PASS ", "FAIL ") and len(ln) - len(ln.lstrip(" ")) <= 1:
            in_block = False
            if ln.lstrip(" ").startswith("FAIL "):
                keep[i] = True
            else:
                suites[i] = 1
        elif _JEST_SUMMARY_RE.match(ln) or ln.startswith(("Summary of all failing", "Snapshot Summary")):
            in_block = False
            keep[i] = True
        elif re.match(r"^\s*● Console\b", ln):
            in_block = False
        elif re.match(r"^\s*› ", ln) or in_block:
            keep[i] = True
        elif _JEST_TICK_RE.match(ln):
            tests[i] = 1
        elif ln.strip() and ln[:1] not in (" ", "\t"):
            # An unindented line outside every block ("npm ERR! Test failed",
            # a build error printed around the run) is not jest's own report.
            keep[i] = True
    return keep, tests, suites


_GO_PKG_OK_RE = re.compile(r"^ok\s+(\S+)\s+(?:[\d.]+s|\(cached\))")
_GO_PKG_NOTEST_RE = re.compile(r"^\?\s+\S+\s+\[no test files\]")
_GO_PKG_FOLD_MIN = 5
_GO_EVENT_RE = re.compile(r"^=== (?:RUN|PAUSE|CONT|NAME)\s+(\S+)")
_GO_RESULT_NAME_RE = re.compile(r"^--- (?:PASS|SKIP|FAIL): (\S+)")


def _go_take_pending(pending: dict[str | None, list[int]], name: str | None) -> list[int]:
    """Remove and return the log lines of ``name`` and its subtests, with the
    lines no ``=== `` line attributed. An unreadable name takes everything."""
    taken: list[int] = []
    for key in list(pending):
        if name is None or key is None or key == name or key.startswith(name + "/"):
            taken.extend(pending.pop(key))
    return taken


def _classify_go(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    fold_pkgs = sum(1 for ln in lines if _GO_PKG_OK_RE.match(ln)) >= _GO_PKG_FOLD_MIN
    keep = [True] * n
    tests = [0] * n
    suites = [0] * n
    # Indented log lines, by the test the last `=== ` line named. With
    # t.Parallel() the output of several tests interleaves, so a `--- PASS:`
    # may only drop the lines of the test it names.
    pending: dict[str | None, list[int]] = {}
    current: str | None = None
    dropping = False  # inside the indented children of a passing/skipped test
    failed = False  # inside the indented children of a failed test
    for i, ln in enumerate(lines):
        indented = ln[:1] in {" ", "\t"}
        if ln.startswith(("--- PASS:", "--- SKIP:")):
            named = _GO_RESULT_NAME_RE.match(ln)
            for j in _go_take_pending(pending, named.group(1) if named else None):
                keep[j] = False  # `t.Log` output of a test that passed
            keep[i] = False
            tests[i] = 1 if ln.startswith("--- PASS:") else 0
            dropping = True
            failed = False
        elif ln.startswith("--- FAIL:"):
            named = _GO_RESULT_NAME_RE.match(ln)
            _go_take_pending(pending, named.group(1) if named else None)
            dropping = False
            failed = True
        elif ln.startswith("=== "):
            keep[i] = False  # RUN / PAUSE / CONT / NAME
            event = _GO_EVENT_RE.match(ln)
            current = event.group(1) if event else None
            dropping = False
            failed = False
        elif ln == "PASS":
            keep[i] = False
            pending = {}
            dropping = False
            failed = False
        elif indented and dropping:
            keep[i] = False
            if ln.lstrip().startswith("--- PASS:"):
                tests[i] = 1
        elif indented and failed:
            # Subtest results under a failed test: the failures stay, a
            # passing sibling is counted like any other passing test.
            if ln.lstrip().startswith(("--- PASS:", "--- SKIP:")):
                keep[i] = False
                tests[i] = 1 if ln.lstrip().startswith("--- PASS:") else 0
        elif indented:
            pending.setdefault(current, []).append(i)
        elif fold_pkgs and _GO_PKG_OK_RE.match(ln):
            m = _GO_PKG_OK_RE.match(ln)
            keep[i] = False
            suites[i] = 1
            pending = {}
            dropping = False
            failed = False
            if i > 0 and keep[i - 1] and lines[i - 1] == f"# {m.group(1)}":
                keep[i - 1] = False
        elif fold_pkgs and _GO_PKG_NOTEST_RE.match(ln):
            keep[i] = False
            pending = {}
            dropping = False
            failed = False
        else:
            pending = {}
            dropping = False
            failed = False
    return keep, tests, suites


_CARGO_PANIC_RE = re.compile(r"^thread '[^']*' (?:\(\d+\) )?panicked at ")


def _classify_cargo(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    tests = [0] * n
    suites = [0] * n
    in_failures = False
    in_error = False  # a compiler/cargo `error...` diagnostic, up to its blank line
    in_panic = False  # a panic report printed between the test rows (`--nocapture`)
    for i, ln in enumerate(lines):
        if in_failures:
            keep[i] = True
            if ln.startswith("test result:"):
                in_failures = False
            continue
        if in_error:
            if ln.strip():
                keep[i] = True
                continue
            in_error = False
        if in_panic:
            if ln.strip() and not ln.startswith("test "):
                keep[i] = True
                continue
            in_panic = False
        if ln == "failures:":
            in_failures = True
            keep[i] = True
        elif ln.startswith(("test result:", "running ", "     Running ", "   Doc-tests ")) or (
            ln.startswith("---- ") and ln.endswith(" ----")
        ):
            keep[i] = True
        elif _CARGO_OK_RE.match(ln):
            tests[i] = 1
        elif ln.startswith("test ") and ln.endswith("FAILED"):
            keep[i] = True
        elif ln.startswith(("error:", "error[")):
            # `error[E0432]: unresolved import`, `error: could not compile`,
            # `error: test failed, to rerun pass ...`: never reduced away.
            keep[i] = True
            in_error = True
        elif ln == "Caused by:":
            # cargo's reason for the `error:` above it, after a blank line:
            # the exit signal of a test binary that crashed.
            keep[i] = True
            in_error = True
        elif _CARGO_PANIC_RE.match(ln):
            keep[i] = True
            in_panic = True
    return keep, tests, suites


def _classify_maven(lines):
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    for i, ln in enumerate(lines):
        if _SUREFIRE_RUNNING_RE.match(ln):
            keep[i] = False
            suites[i] = 1
            continue
        m = _SUREFIRE_RUN_RE.match(ln)
        if m:
            failures = m.group(2)
            errors = m.group(3)
            if failures == "0" and errors == "0" and "Time elapsed" in ln:
                keep[i] = False
                tests[i] = int(m.group(1))
            continue
        if ln in ("[INFO]", "[INFO] "):
            keep[i] = False
    return keep, tests, suites


def _classify_gradle(lines):
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    for i, ln in enumerate(lines):
        m = _GRADLE_TASK_RE.match(ln)
        if m:
            keep[i] = False
            continue
        m = _GRADLE_TEST_RE.match(ln)
        if m:
            if m.group(1) == "PASSED":
                keep[i] = False
                tests[i] = 1
            elif m.group(1) == "SKIPPED":
                keep[i] = False
    return keep, tests, suites


def _classify_rspec(lines):
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    failures = False
    for i, ln in enumerate(lines):
        if not failures and ln.strip() == "Failures:":
            failures = True
            continue
        if failures:
            continue
        m = _RSPEC_PROGRESS_RE.match(ln)
        if m and "F" not in ln:
            keep[i] = False
            tests[i] = ln.count(".")
        elif ln.startswith(" ") and ln.strip() and "FAILED" not in ln and "PENDING" not in ln and "Error" not in ln:
            keep[i] = False
            tests[i] = 1
    return keep, tests, suites


def _classify_phpunit(lines):
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    for i, ln in enumerate(lines):
        m = _PHPUNIT_PROGRESS_RE.match(ln)
        if m and not any(g in m.group(1) for g in "FEWR"):
            keep[i] = False
            tests[i] = m.group(1).count(".")
    i = 0
    while i < len(lines):
        if lines[i].strip() == "--- Expected":
            end = i + 1
            while end < len(lines) and lines[end].strip():
                end += 1
            keep_diff = set()
            diff_lines = []
            for j in range(i, end):
                stripped = lines[j].strip()
                if stripped.startswith(("-", "+")):
                    diff_lines.append(j)
                if (
                    stripped == "--- Expected"
                    or stripped == "+++ Actual"
                    or stripped.startswith("@@")
                ):
                    keep_diff.add(j)
            for j in diff_lines:
                keep_diff.add(j)
                if j - 1 >= i:
                    keep_diff.add(j - 1)
                if j + 1 < end:
                    keep_diff.add(j + 1)
            for j in range(i, end):
                if j not in keep_diff:
                    keep[j] = False
            i = end
        else:
            i += 1
    return keep, tests, suites


def _classify_dotnet(lines):
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    for i, ln in enumerate(lines):
        if _DOTNET_PASSED_RE.match(ln):
            keep[i] = False
            tests[i] = 1
    return keep, tests, suites


def _is_k8s_separator(stripped: str) -> bool:
    parts = stripped.split()
    return bool(parts) and all(len(part) >= 2 and set(part) == {"-"} for part in parts)


def _is_k8s_header(stripped: str) -> bool:
    if not stripped:
        return False
    first = stripped[0]
    return (
        first.isascii()
        and first.isupper()
        and stripped.endswith(":")
        and ":" not in stripped[:-1]
    )


def _classify_kubectl(lines):
    keep = [False] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    section = ""
    normal_events = []
    nonnormal_events = []
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if not stripped:
            keep[i] = False
            continue
        if _is_k8s_separator(stripped):
            keep[i] = False
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        base = False
        if indent == 0 and _is_k8s_header(stripped):
            key = stripped[:-1].strip()
            section = key
            base = key in _K8S_KEEP_SECTIONS or key in (
                "Containers", "Init Containers", "Events", "Conditions"
            )
        elif section == "Events":
            first = stripped.split(None, 1)[0]
            if _K8S_EVENTS_HDR_RE.match(ln) or first != "Normal":
                base = True
                if not _K8S_EVENTS_HDR_RE.match(ln) and first != "Normal":
                    nonnormal_events.append(i)
            else:
                normal_events.append(i)
        elif indent == 0:
            key = stripped.split(":", 1)[0].strip()
            base = key in _K8S_KEEP_TOP
            section = ""
        elif section in ("Containers", "Init Containers"):
            key = stripped.split(":", 1)[0].strip() if ":" in stripped else stripped
            base = (indent == 2 and stripped.endswith(":")) or key in _K8S_KEEP_CONTAINER
        elif section in _K8S_KEEP_SECTIONS:
            base = True
        else:
            base = False
        keep[i] = base or is_diagnostic_line(ln)
    for i in normal_events[-2:]:
        keep[i] = True
    if nonnormal_events:
        groups = {}
        for i in nonnormal_events:
            toks = lines[i].split()
            message = " ".join(toks[4:]) if len(toks) >= 5 else ""
            key = (
                toks[0] if toks else "",
                toks[1] if len(toks) > 1 else "",
                _DIGITS_RE.sub("#", message),
            )
            groups.setdefault(key, []).append(i)
        for indices in groups.values():
            if len(indices) > 2:
                for i in indices[1:-1]:
                    keep[i] = False
    conditions_sections = []
    current_conditions = None
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if not stripped or _is_k8s_separator(stripped):
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if indent == 0 and _is_k8s_header(stripped):
            if current_conditions is not None:
                conditions_sections.append(current_conditions)
                current_conditions = None
            if stripped[:-1].strip() == "Conditions":
                current_conditions = []
            continue
        if current_conditions is not None:
            if indent == 0 and not _is_k8s_header(stripped):
                conditions_sections.append(current_conditions)
                current_conditions = None
                continue
            current_conditions.append(i)
    if current_conditions is not None:
        conditions_sections.append(current_conditions)

    for section_rows in conditions_sections:
        header_idx = None
        for i in section_rows:
            if lines[i].split(None, 1)[0] == "Type":
                header_idx = i
                break
        data_rows = [
            i
            for i in section_rows
            if i != header_idx and not _is_k8s_separator(lines[i].strip())
        ]
        if len(data_rows) <= 5:
            continue
        if header_idx is not None:
            keep[header_idx] = True
        for i in data_rows:
            toks = lines[i].split()
            first = toks[0] if toks else ""
            status = toks[1] if len(toks) > 1 else ""
            if status in ("True", "False", "Unknown"):
                if first == "Ready" or status != "False" or is_diagnostic_line(lines[i]) and status != "False":
                    keep[i] = True
                else:
                    keep[i] = False
            else:
                keep[i] = is_diagnostic_line(lines[i])
    return keep, tests, suites


def _classify_kubectl_events(lines):
    keep = set()
    header_idx = None
    for i, line in enumerate(lines):
        if line.strip():
            header_idx = i
            break
    if header_idx is None:
        return [False] * len(lines), [0] * len(lines), [0] * len(lines)
    header = lines[header_idx]
    keep.add(header_idx)
    type_offset = header.find("TYPE")
    if type_offset < 0:
        type_offset = 0
    nonnormal = {}
    normal = []
    for i, line in enumerate(lines):
        if i == header_idx or not line.strip():
            continue
        spans = list(re.finditer(r"\S+", line))
        if len(spans) < 3:
            if is_diagnostic_line(line):
                keep.add(i)
            continue
        type_token = None
        covering = [m for m in spans if m.start() <= type_offset < m.end()]
        if covering:
            type_token = covering[0].group()
        else:
            after = [m for m in spans if m.start() >= type_offset]
            if after:
                type_token = after[0].group()
        if type_token not in {"Normal", "Warning"}:
            for m in spans:
                if m.group() in {"Normal", "Warning"}:
                    type_token = m.group()
                    break
        if type_token is None:
            if is_diagnostic_line(line):
                keep.add(i)
            continue
        if type_token == "Normal":
            normal.append(i)
            continue
        if is_diagnostic_line(line):
            keep.add(i)
        type_idx = None
        for j, m in enumerate(spans):
            if m.group() == type_token:
                type_idx = j
                break
        if type_idx is None:
            type_idx = 0
        reason = spans[type_idx + 1].group() if type_idx + 1 < len(spans) else ""
        message = " ".join(m.group() for m in spans[type_idx + 2:])
        key = (type_token, reason, _DIGITS_RE.sub("#", message))
        if key in nonnormal:
            nonnormal[key][1] = i
        else:
            nonnormal[key] = [i, i]
    for first_i, last_i in nonnormal.values():
        keep.add(first_i)
        keep.add(last_i)
    for i in normal[-2:]:
        keep.add(i)
    return [i in keep for i in range(len(lines))], [0] * len(lines), [0] * len(lines)


def _status_table_numeric(value):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(m|Mi|Gi|Ki|G|M|K|T|%|ms|s)?", value)
    if not m:
        return None
    return float(m.group(1)), m.group(2) or ""

def _status_table_median(values):
    values = sorted(values)
    mid = len(values) // 2
    if len(values) % 2:
        return values[mid]
    return (values[mid - 1] + values[mid]) / 2.0

_DOCKER_CLASSIC_STEP_RE = re.compile(r"^Step \d+/\d+ : ")
_DOCKER_BUILDKIT_LINE_RE = re.compile(r"^#(\d+) ")
_DOCKER_BUILDKIT_STAGE_RE = re.compile(r"^#\d+ \[")
_DOCKER_FAIL_RE = re.compile(
    r"\bERROR\b|\berror:|returned a non-zero code|"
    r"did not complete successfully|exit code: [1-9]"
)
_DOCKER_IMAGE_RE = re.compile(
    r"writing image sha256:|naming to |Successfully built |"
    r"Successfully tagged |exporting to image"
)


def _docker_is_diagnostic(line):
    fn = globals().get("is_diagnostic_line")
    return bool(fn(line)) if fn else False


def _docker_line_fails(line):
    return bool(_DOCKER_FAIL_RE.search(line) or _docker_is_diagnostic(line))


def _detect_docker_build(text):
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 8:
        return False
    if sum(1 for ln in lines if _DOCKER_CLASSIC_STEP_RE.match(ln)) >= 3:
        return True
    if sum(1 for ln in lines if _DOCKER_BUILDKIT_LINE_RE.match(ln)) >= 5:
        if sum(1 for ln in lines if _DOCKER_BUILDKIT_STAGE_RE.match(ln)) >= 2:
            return True
    return False


def _classify_docker_build(lines):
    n = len(lines)
    keep = [False] * n
    classic_starts = [i for i, ln in enumerate(lines) if _DOCKER_CLASSIC_STEP_RE.match(ln)]
    if classic_starts:
        first = classic_starts[0]
        last = classic_starts[-1]
        for i in range(first):
            keep[i] = True
        keep[first] = True
        for i in range(last, n):
            keep[i] = True
        for pos, start in enumerate(classic_starts):
            end = classic_starts[pos + 1] if pos + 1 < len(classic_starts) else n
            if any(_docker_line_fails(lines[j]) for j in range(start, end)):
                for j in range(start, end):
                    keep[j] = True
        for i, ln in enumerate(lines):
            if _DOCKER_IMAGE_RE.search(ln) or _docker_line_fails(ln):
                keep[i] = True
        return keep, [0] * n, [0] * n

    first_idx = None
    current = None
    step_first = {}
    step_lines = {}
    for i, ln in enumerate(lines):
        m = _DOCKER_BUILDKIT_LINE_RE.match(ln)
        if m:
            num = int(m.group(1))
            if first_idx is None:
                first_idx = i
            if num != current:
                current = num
                step_first.setdefault(num, i)
            step_lines.setdefault(num, []).append(i)
        elif current is not None:
            step_lines.setdefault(current, []).append(i)
    if first_idx is None:
        return [True] * n, [0] * n, [0] * n
    last_start = step_first.get(current, first_idx)
    for i in range(first_idx):
        keep[i] = True
    keep[first_idx] = True
    for i in range(last_start, n):
        keep[i] = True
    for idxs in step_lines.values():
        if any(_docker_line_fails(lines[j]) for j in idxs):
            for j in idxs:
                keep[j] = True
    for i, ln in enumerate(lines):
        if _DOCKER_IMAGE_RE.search(ln) or _docker_line_fails(ln):
            keep[i] = True
    return keep, [0] * n, [0] * n


def _detect_status_table(text):
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 16:
        return False
    header = lines[0]
    if "," in header or "\t" in header:
        return False
    tokens = header.split()
    if len(tokens) < 2:
        return False
    if any(re.fullmatch(r"\d+", tok) for tok in tokens):
        return False
    if sum(1 for tok in tokens if tok[:1].isupper()) < 0.8 * len(tokens):
        return False
    rows = lines[1:]
    if len(rows) < 15:
        return False
    counts = {}
    for ln in rows:
        c = len(ln.split())
        counts[c] = counts.get(c, 0) + 1
    modal = max(counts, key=counts.get)
    if modal < 2 or counts[modal] < 0.9 * len(rows):
        return False
    if _K8S_GET_PODS_HDR_RE.match(header):
        return False
    return True

def _classify_status_table(lines):
    n = len(lines)
    keep = [False] * n
    header_idx = None
    for i, ln in enumerate(lines):
        if ln.strip():
            header_idx = i
            break
    if header_idx is None:
        return [False] * n, [0] * n, [0] * n
    keep[header_idx] = True
    rows = [(i, ln) for i, ln in enumerate(lines) if i != header_idx and ln.strip()]
    if not rows:
        return keep, [0] * n, [0] * n
    counts = {}
    for _, ln in rows:
        c = len(ln.split())
        counts[c] = counts.get(c, 0) + 1
    modal = max(counts, key=counts.get)
    parsed = []
    for i, ln in rows:
        if len(ln.split()) != modal:
            keep[i] = True
            continue
        parsed.append((i, ln.split()))
    if not parsed:
        return keep, [0] * n, [0] * n
    loop_rows = {i for i, tokens in parsed if tokens[0].startswith("/dev/loop")}
    outliers = set()
    for col in range(len(parsed[0][1])):
        values = [tokens[col] for _, tokens in parsed]
        if len(set(values)) <= 5:
            val_counts = {}
            for v in values:
                val_counts[v] = val_counts.get(v, 0) + 1
            dominant, freq = max(val_counts.items(), key=lambda kv: kv[1])
            if freq >= 0.75 * len(values):
                for (i, _), v in zip(parsed, values):
                    if v != dominant:
                        outliers.add(i)
        numeric = [_status_table_numeric(v) for v in values]
        if sum(1 for x in numeric if x is not None) >= 0.9 * len(values):
            nums = [x[0] for x in numeric if x is not None]
            if nums:
                med = _status_table_median(nums)
                for (i, _), item in zip(parsed, numeric):
                    if item is None:
                        continue
                    v, unit = item
                    # Snap squashfs loop devices are always 100% full; exclude them
                    # from the high-usage outlier rule so real disks remain visible.
                    if (med > 0 and v >= 5 * med) or (unit == "%" and v >= 90 and i not in loop_rows):
                        outliers.add(i)
    if not outliers or len(outliers) > 0.2 * len(rows):
        return [True] * n, [0] * n, [0] * n
    for i in outliers:
        keep[i] = True
    return keep, [0] * n, [0] * n

# A graph commit has '*'; indentation alone can introduce a SHA inside a note.
_GIT_ONELINE_RE = r"^(?:[|/\\ ]*\*[|/\\ ]*)?[0-9a-f]{7,64} \S"
_GIT_COMMIT_RE = r"^commit [0-9a-f]{4,64}\b"


def _git_subject_template(subject: str) -> str:
    return _DIGITS_RE.sub("#", subject.lower())


def _detect_git_log(text: str) -> bool:
    lines = text.splitlines()
    nonblank = [line for line in lines if line.strip()]
    if len(nonblank) >= 10:
        matches = sum(1 for line in nonblank if re.match(_GIT_ONELINE_RE, line))
        if matches / len(nonblank) >= 0.9:
            return True
    commit_lines = sum(1 for line in lines if re.match(_GIT_COMMIT_RE, line))
    author_lines = sum(1 for line in lines if line.startswith("Author: "))
    return commit_lines >= 3 and author_lines >= 3


def _classify_git_log(lines):
    n = len(lines)
    keep = [True] * n
    is_full = any(re.match(_GIT_COMMIT_RE, line) for line in lines)
    commits = []

    if is_full:
        starts = [i for i, line in enumerate(lines) if re.match(_GIT_COMMIT_RE, line)]
        for idx, start in enumerate(starts):
            end = starts[idx + 1] if idx + 1 < len(starts) else n
            date_idx = None
            for j in range(start, end):
                if lines[j].startswith("Date:"):
                    date_idx = j
                    break
            search_from = date_idx + 1 if date_idx is not None else start + 1
            subject_idx = None
            for j in range(search_from, end):
                if lines[j].startswith("    ") and lines[j].strip():
                    subject_idx = j
                    break
            subject = lines[subject_idx].strip() if subject_idx is not None else ""
            commits.append({
                "start": start,
                "end": end,
                "subject_idx": subject_idx,
                "template": _git_subject_template(subject),
            })
    else:
        starts = [i for i, line in enumerate(lines) if re.match(_GIT_ONELINE_RE, line)]
        for idx, start in enumerate(starts):
            end = starts[idx + 1] if idx + 1 < len(starts) else n
            m = re.match(r"^(?:[*|/\\ ]+)?[0-9a-f]{7,64} (.*)$", lines[start])
            subject = m.group(1).strip() if m else lines[start].strip()
            commits.append({
                "start": start,
                "end": end,
                "subject_idx": start,
                "template": _git_subject_template(subject),
            })

    if len(commits) < 10:
        return keep, [0] * n, [0] * n

    counts = {}
    first = {}
    for commit in commits:
        template = commit["template"]
        counts[template] = counts.get(template, 0) + 1
        if template not in first:
            first[template] = commit

    routine_templates = {template for template, count in counts.items() if count >= 3}
    if not routine_templates:
        return keep, [0] * n, [0] * n

    keep = [False] * n
    for i in range(commits[0]["start"]):
        keep[i] = True

    for commit in commits:
        if commit['template'] in routine_templates and commit is not first[commit['template']]:
            continue
        for i in range(commit['start'], commit['end']):
            keep[i] = True

    return keep, [0] * n, [0] * n


_NON_RUNNERS = (
    ("lint", _detect_lint, _classify_lint),
    ("slowlog", _detect_slowlog, _classify_slowlog),
    ("env_dump", _detect_env_dump, _classify_env_dump),
    ("terraform_plan", _detect_terraform_plan, _classify_terraform_plan),
    ("bundle_assets", _detect_bundle_assets, _classify_bundle_assets),
    ("ansible", _detect_ansible, _classify_ansible),
    ("pip_install", _detect_pip_install, _classify_pip_install),
    ("rust_build", _detect_rust_build, _classify_rust_build),
    ("git_status", _detect_git_status, _classify_git_status),
    ("package_install", _detect_package_install, _classify_package_install),
    ("ps_aux", _detect_ps_aux, _classify_ps_aux),
    ("docker_ps", _detect_docker_ps, _classify_docker_ps),
    ("requirements", _detect_requirements, _classify_requirements),
    ("npm_audit", _detect_npm_audit, _classify_npm_audit),
    ("playwright", _detect_playwright, _classify_playwright),
    ("top", _detect_top, _classify_top),
    ("cmake", _detect_cmake, _classify_cmake),
    ("npm_tree", _detect_npm_tree, _classify_npm_tree),
    ("curl_verbose", _detect_curl_verbose, _classify_curl_verbose),
    ("rollout_wait", _detect_rollout_wait, _classify_rollout_wait),
    ("systemd_blame", _detect_systemd_blame, _classify_systemd_blame),
    ("zero_rows", _detect_zero_rows, _classify_zero_rows),
    ("ping", _detect_ping, _classify_ping),
    ("progress", _detect_progress, _classify_progress),
    ("traceroute", _detect_traceroute, _classify_traceroute),
    ("openssl_sclient", _detect_openssl_sclient, _classify_openssl_sclient),
    ("ps_table", _detect_ps_table, _classify_ps_table),
    ("ps_error", _detect_ps_error, _classify_ps_error),
    ("msi_log", _detect_msi_log, _classify_msi_log),
    ("netstat", _detect_netstat, _classify_netstat),
    ("ipconfig", _detect_ipconfig, _classify_ipconfig),
    ("indexed_list", _detect_indexed_list, _classify_indexed_list),
    ("nmap", _detect_nmap, _classify_nmap),
    ("pg_settings", _detect_pg_settings, _classify_pg_settings),
    ("macos_log", _detect_macos_log, _classify_macos_log),
    ("vmstat", _detect_vmstat, _classify_vmstat),
    ("apt_upgradable", _detect_apt_upgradable, _classify_apt_upgradable),
    ("git_log", _detect_git_log, _classify_git_log),
    ("docker_build", _detect_docker_build, _classify_docker_build),
    ("status_table", _detect_status_table, _classify_status_table),
)


def _detect_non_runner_format(text: str) -> str | None:
    for name, detect, _classify in _NON_RUNNERS:
        if detect(text):
            return name
    return None


_RUNNERS = {
    "pytest": _classify_pytest,
    "jest": _classify_jest,
    "go": _classify_go,
    "cargo": _classify_cargo,
    "gradle": _classify_gradle,
    "maven": _classify_maven,
    "rspec": _classify_rspec,
    "phpunit": _classify_phpunit,
    "dotnet": _classify_dotnet,
    "kubectl": _classify_kubectl,
    "kubectl_events": _classify_kubectl_events,
    "kubectl_pods": _classify_kubectl_pods,
}
_RUNNERS.update({name: classify for name, _detect, classify in _NON_RUNNERS})


def _strip_object_name_terms(query: str, lines: list[str]) -> str:
    """Return ``query`` without words from the ``Name:`` value.

    This keeps "why is checkout-api crashing" from re-keeping every line
    that mentions pod checkout-api-7d9f8c6b5d-x2k4q.
    """
    name = ""
    for ln in lines[:5]:
        if ln.startswith("Name:"):
            name = ln[5:].strip().lower()
            break
    if not name:
        return query
    words = query.split()
    return " ".join(
        w
        for w in words
        if len(w) < 3 or w.strip("?.,:;!\"'()").lower() not in name
    )


_PYTEST_BANNER_RE = re.compile(r"^([=_])\1{9,} (.+?) \1{9,}$")
_PYTEST_RULE_RE = re.compile(r"^([=_])\1{19,}$")


def _shorten_pytest_banner(line: str) -> str:
    m = _PYTEST_BANNER_RE.match(line)
    if m:
        c = m.group(1)
        title = m.group(2)
        if is_diagnostic_line(line) or re.search(r"(?i)\berror\b", title):
            return line
        return f"{c * 3} {title} {c * 3}"
    m = _PYTEST_RULE_RE.match(line)
    if m:
        return m.group(1) * 3
    return line


@content_memo("detect-test-runner", version=lambda: _engine_version(), cache_strings=True)
def _detect_test_runner_memo(text: str) -> str | None:
    return detect_test_runner_uncached(text)


def detect_test_runner(text: str) -> str | None:
    return _scan_cached("test-runner", text, lambda: _detect_test_runner_memo(text))


def preprocess_test_output(
    text: str,
    query: str = "",
    *,
    gap_marker: GapMarker | None = None,
    force: bool = False,
    total_chars: int | None = None,
) -> str | None:
    """Reduce pytest / jest / go / cargo / gradle / maven / rspec / phpunit / dotnet test output to the failures and summary lines, and `kubectl describe` output to its state, conditions and warning events; passing per-test lines become a count marker.

    ``None`` when the output is not a recognised runner's, or nothing would be
    dropped. A dropped line that mentions the query is kept. ``force`` is the
    ``content_hint="test"`` case; it only matters to callers (a recognised
    runner is processed either way), so detection is never skipped.
    """
    del force
    runner = detect_test_runner(text)
    if runner is None:
        return None
    lines = text.split("\n")
    result = _RUNNERS[runner](lines)
    captured = None
    if len(result) == 4:
        keep, tests, suites, captured = result
    else:
        keep, tests, suites = result
    if runner in ("kubectl", "kubectl_events", "kubectl_pods"):
        drop = {
            i
            for i, (k, line) in enumerate(zip(keep, lines))
            if not k and line.strip() and _is_k8s_separator(line.strip())
        }
        if drop:
            lines = [line for i, line in enumerate(lines) if i not in drop]
            keep = [k for i, k in enumerate(keep) if i not in drop]
            tests = [t for i, t in enumerate(tests) if i not in drop]
            suites = [s for i, s in enumerate(suites) if i not in drop]
            if captured is not None:
                captured = [c for i, c in enumerate(captured) if i not in drop]
    if runner == "kubectl" and query:
        query = _strip_object_name_terms(query, lines)
    matcher = _matcher_for(query)
    requirement_hits = []
    if not matcher.empty:
        dropped = [i for i, ln in enumerate(lines) if not keep[i] and ln.strip()]
        candidates = [
            (i, lines[i])
            for i in dropped
            if not (runner == "npm_audit" and _NPM_AUDIT_SEVERITY_RE.search(lines[i].strip()))
        ]
        # A query word that appears on a large share of the dropped lines
        # ("test" in "test tests::ok_17 ... ok") selects nothing: evaluate the
        # 20% cap per selector so a saturated term is ignored without vetoing
        # selective identifiers in the same query.
        hits = matcher.selective_hits(candidates, len(dropped))
        if hits:
            requirement_hits = hits
            if runner == "npm_tree":
                _keep_npm_tree_paths(keep, _npm_tree_parents(lines), hits)
            else:
                for i in hits:
                    keep[i] = True
    if runner == 'git_log':
        starts = [i for i, line in enumerate(lines) if re.match(_GIT_COMMIT_RE, line)]
        if not starts:
            starts = [i for i, line in enumerate(lines) if re.match(_GIT_ONELINE_RE, line)]
        for index, start in enumerate(starts):
            end = starts[index + 1] if index + 1 < len(starts) else len(lines)
            if any(keep[start:end]):
                keep[start:end] = [True] * (end - start)
    elif runner == "terraform_plan" and requirement_hits:
        hit_idx = 0
        num_hits = len(requirement_hits)
        for block_start, block_end, _, _ in _terraform_plan_blocks(lines):
            while hit_idx < num_hits and requirement_hits[hit_idx] < block_start:
                hit_idx += 1
            if hit_idx < num_hits and requirement_hits[hit_idx] < block_end:
                keep[block_start:block_end] = [True] * (block_end - block_start)
    if runner == "requirements" and not requirement_hits:
        return None
    if all(keep):
        return None
    out = _render_kept(
        lines,
        keep,
        tests,
        suites,
        gap_marker,
        total_chars or len(text),
        captured=captured,
        other_label=(
            "unchanged diff lines"
            if runner == "phpunit"
            else ("event rows" if runner == "kubectl_events"
                  else ("pod rows" if runner == "kubectl_pods"
                        else ("build lines" if runner == "docker_build"
                              else ("table rows" if runner == "status_table"
                                    else ("nonblank git lines" if runner == "git_log" else "describe lines" if runner == "kubectl" else ("lint lines" if runner == "lint" else ("slow log lines" if runner == "slowlog" else ("env lines" if runner == "env_dump" else ("plan lines" if runner == "terraform_plan" else ("asset lines" if runner == "bundle_assets" else ("host lines" if runner == "ansible" else ("install lines" if runner == "pip_install" else ("rustc warning lines" if runner == "rust_build" else ("gradle tasks" if runner == "gradle" else ("git status entries" if runner == "git_status" else ("package lines" if runner == "package_install" else ("process rows" if runner == "ps_aux" else ("running container rows" if runner == "docker_ps" else ("requirement lines" if runner == "requirements" else ("low-severity advisory lines" if runner == "npm_audit" else ("passed test lines" if runner == "playwright" else ("process rows" if runner == "top" else ("configure check lines" if runner == "cmake" else ("dependency tree lines" if runner == "npm_tree" else ("TLS and header trace lines" if runner == "curl_verbose" else ("rollout progress lines" if runner == "rollout_wait" else ("faster unit lines" if runner == "systemd_blame" else ("all-zero rows" if runner == "zero_rows" else ("ping reply lines" if runner == "ping" else ("progress lines" if runner == "progress" else ("timed-out hops" if runner == "traceroute" else ("certificate body and key lines" if runner == "openssl_sclient" else ("repeated table rows" if runner == "ps_table" else ("repeated progress lines" if runner == "ps_error" else ("successful installer actions" if runner == "msi_log" else ("connection rows" if runner == "netstat" else ("disconnected adapter lines" if runner == "ipconfig" else ("numbered list items" if runner == "indexed_list" else ("non-open port lines" if runner == "nmap" else ("default-valued settings" if runner == "pg_settings" else ("routine log lines" if runner == "macos_log" else ("ordinary sample rows" if runner == "vmstat" else ("non-security package updates" if runner == "apt_upgradable" else None)))))))))))))))))))))))))))))))))))))))))))
        ),
    )
    if runner == "pytest":
        trailing = len(out) - len(out.rstrip("\n"))
        lines = out.splitlines()
        last_nonblank = None
        for index in range(len(lines) - 1, -1, -1):
            if lines[index].strip():
                last_nonblank = index
                break
        if last_nonblank is not None:
            lines = [
                line if index == last_nonblank else _shorten_pytest_banner(line)
                for index, line in enumerate(lines)
            ]
        out = "\n".join(lines)
        if trailing:
            out += "\n" * trailing
    return out if len(out) < len(text) else None


# ---------------------------------------------------------------------------
# Entry point for compress_context.
# ---------------------------------------------------------------------------


def apply_agent_adapters(
    text: str,
    query: str,
    *,
    hint: str | None = None,
    gap_marker: GapMarker | None = None,
    weak_query: bool = False,
    protected_lines: tuple[str, ...] = (),
) -> tuple[str, dict[str, object] | None]:
    """Run the diff / grep adapter that ``hint`` names or detection finds.

    Returns ``(text, info)``; ``info`` is ``None`` (and ``text`` untouched)
    unless an adapter produced a strictly shorter text. A query with no content
    word at all (``weak_query=True`` and no selector survives: "continue",
    "thanks", "") licenses no cut: only a lossless result is accepted.

    A weak query that does carry words ("where was frobnicate changed?") is
    not filler: the adapter stays in charge (v1.5.0), because the generic block
    scorer would cut a diff mid-hunk and drop the definition line of a
    saturated grep. A diff is cut by whole hunks only (when no hunk mentions a
    weak query its first and last hunk per file are kept); a grep result needs
    at least one match that hits, as before. A distinctive query that hits
    nothing still licenses no cut.
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if hint not in (None, "diff", "grep"):
        return text, None
    result: AdapterResult | None = None
    if hint in (None, "diff") and detect_unified_diff(text):
        result = adapt_unified_diff(text, query, gap_marker=gap_marker)
    elif hint in (None, "grep"):
        result = adapt_grep_lines(
            text,
            query,
            gap_marker=gap_marker,
            protected_lines=protected_lines,
            declared_grep=hint == "grep",
        )
    if result is None:
        return text, None
    if len(result.text) >= len(text):
        if result.preserve_input and result.text == text:
            # Input rows defy safe selection (unresolved grep source
            # locations): a generic keep-set could drop a row the query
            # named, so claim the input and keep every block instead of
            # falling through to scoring. ``preserved`` marks this as
            # verbatim preservation, not a completed reduction.
            return text, {
                "name": result.format,
                "total_records": result.total_records,
                "kept_records": result.kept_records,
                "reason": result.reason,
                "preserved": True,
            }
        if (
            result.format == "grep"
            and result.text != text
            and _grouped_grep_parsed(text, {}) is not None
        ):
            # A canonical grouped extract whose regrouped body cannot
            # shrink (e.g. a recompacted context-only file that owes its
            # prior omission marker) must not fall through to generic
            # scoring either: kept context rows and omission counts would
            # lose the file heading that names them. Preserve verbatim.
            return text, {
                "name": result.format,
                "total_records": result.total_records,
                "kept_records": result.kept_records,
                "reason": "grouped extract cannot shrink; unchanged",
                "preserved": True,
            }
        return text, None
    if result.kept_records < result.total_records:
        contentless = weak_query and _matcher_for(query).empty
        # An empty/filler query -- or a distinctive one that selects nothing
        # in this output -- licenses no cut (E6): only a lossless regroup
        # (every match kept) may apply. A weak query made of plain words
        # selects nothing by design, so for a diff (never left to the generic
        # scorer) the first/last-hunk orientation cut stands.
        if contentless or (not result.hit and not (weak_query and result.format == "diff")):
            return text, None
    return result.text, {
        "name": result.format,
        "total_records": result.total_records,
        "kept_records": result.kept_records,
        "reason": result.reason,
    }
