"""Numbered-gutter and code detection — strangler S4a relocation from agent_formats.

Byte-identical move: strip line-number gutters, detect code/diagnostics/stack
traces, veto code-as-table misreads.
"""
from __future__ import annotations

import csv
import re
from typing import Iterator

from ..analysis.fingerprints import is_diagnostic_line
from ..foundation.text import GUTTER_RE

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
