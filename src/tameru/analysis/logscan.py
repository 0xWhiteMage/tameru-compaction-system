"""Log-line scan primitives (C01b) — strangler relocation.

Byte-identical move of the progress-bar and fingerprint scan primitives from
core.classify and core.fingerprints so format adapters (C02) can consume them
without a forbidden C02->C03 edge. The core modules re-import these names
(C03->C01b is legal); behaviour is exactly preserved.
"""
from __future__ import annotations

import re

from ..foundation.scan_cache import _RX_LINE_CAP as _RX_LINE_CAP, _scan_line_cached as _scan_line_cached
from .mask import mask_template as mask_template


_PROGRESS_RE = re.compile(
    r"^\[?[=#_>\-*\s]{3,}\d{1,3}%[^\n]*$"
    r"|^Compiling [\w-]+ v[\d.]+"
    r"|^Downloading\b"
    r"|^Downloading crates"
    r"|^Pulling fs layer"
    r"|^Step \d+/\d+",
)


_ACCESS_LOG_LINE_RE = re.compile(
    r'^\S+ \S+ \S+ \[\d{1,2}/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] "([A-Z]+) \S+ HTTP/[\d.]+" (\d)\d\d '
)


_PROGRESS_BAR_RE = re.compile(r"(\[[=#>\-. ]*\]\s*)?\d{1,3}\s*(%|/\s*\d+)")


_COMPILING_RE = re.compile(r"^Compiling [\w-]+ ")


_PROGRESS_WORD_RE = re.compile(
    r"\b(downloading|uploading|fetching|extracting|receiving|resolving|"
    r"writing|counting|compressing|copying|processing|progress|"
    r"pulling|installing|unpacking)\b",
    re.IGNORECASE,
)


_LETTERS_RE = re.compile(r"[A-Za-z]")


def _log_fingerprint_uncached(line: str) -> str | None:
    """Template form of a log line: volatile fields -> placeholders.

    Returns None for marker lines ([\u00d7N] ...) so re-running preprocessing
    never re-collapses its own output markers (NTK idempotency invariant).
    """
    if line.lstrip().startswith(("[\u00d7", "[last] ")):
        return None
    stripped = _PROGRESS_RE.match(line.strip())
    if stripped:
        return None
    # v1.4.0 (E10): volatile fields (ids, ips, timestamps, durations, quoted
    # strings, paths) are masked before the digits, by the same function the
    # error fingerprint uses.
    # Access-log 2xx/3xx fold by method/status class; 4xx/5xx stay verbatim.
    access = _ACCESS_LOG_LINE_RE.match(line.strip())
    if access and access.group(2) in "45":
        return None
    s = mask_template(line[:_RX_LINE_CAP].lower())
    if access:
        s = f"{s[:220]} <{access.group(1)} {access.group(2)}xx>"
    return s[:240] or None


def _log_fingerprint(line: str) -> str | None:
    return _scan_line_cached("logfp", line, lambda: _log_fingerprint_uncached(line))


def _is_progress_bar(line: str) -> bool:
    t = line.strip()
    if not t:
        return False
    # (the pattern needs a literal "%" or "/": most lines have neither)
    if ("%" in t or "/" in t) and _PROGRESS_BAR_RE.search(t):
        has_progress_word = _PROGRESS_WORD_RE.search(t) is not None
        for m in _PROGRESS_BAR_RE.finditer(t):
            if "%" in m.group(0) or m.group(1) is not None:
                return True
            if has_progress_word:
                return True
            if not _LETTERS_RE.search(t.replace(m.group(0), "", 1)):
                return True
    return bool(_COMPILING_RE.match(t))

