"""Unified diff adapter — strangler S4a relocation from agent_formats.

Byte-identical move: whole hunks, never a split -/+ pair.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Callable

from ..analysis.terms import query_has_distinctive_selectors
from ..foundation.gap_kind import call_gap_marker
from ..foundation.regex_cache import cached_compile
from ..foundation.unicode_profile import matching_shadow
from .detectors import detect_unified_diff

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

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

_DIFF_STATS_RE = re.compile(r"^# \S.*: \+\d+ -\d+ in \d+ hunks?$")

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
    untouched_run: list[_DiffFile] = []

    def _identifying_header_line(f: _DiffFile) -> str:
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
