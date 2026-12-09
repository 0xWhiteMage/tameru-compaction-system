"""Volatile-field masking for log-line templates and fingerprints.

Single source for ``mask_template`` (S1b): quoted strings holding a digit,
timestamps, UUIDs, IPs, digit-bearing paths, durations, hex runs. ASCII fast
path skips regexes ruled out by character census. Previously in folding.py.
"""
from __future__ import annotations

import re
from collections.abc import Callable

from ..foundation.scan_cache import _scan_cached
from ..foundation.text import _DIGITS_RE as _DIGITS_RE  # single source of truth (S1.6)

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HEXRUN_RE = re.compile(r"[0-9a-f]{6,}")


_M_DQ = re.compile(r'"[^"\n]{0,200}"')
_M_SQ = re.compile(r"(?<![\w'])'[^'\n]{0,200}'(?![\w'])")
_M_TS = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:z|[+-]\d{2}:?\d{2})?)?"
    r"|\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d{1,9})?"
)
_M_IP4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
_M_IP6 = re.compile(r"(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}(?![\w:])")
_M_PATH = re.compile(r"(?<![\w<>/.:=-])(?:/[\w.@+~%,=-]{1,128}){3,}/?")
_M_DUR = re.compile(r"\b\d+(?:\.\d+)?(?:ms|us|µs|s|m|h)\b")
def _volatile(placeholder: str) -> Callable[[re.Match[str]], str]:
    """A substitution that masks a quoted value or path only when it holds a digit (an id, a temp dir,
    a port): ``table "orders"`` and ``table "payments"``, or ``/srv/data/a.db`` and ``/srv/data/b.db``,
    are different messages, not one template."""
    def sub(m: re.Match[str]) -> str:
        return placeholder if any(ch.isdigit() for ch in m.group(0)) else m.group(0)
    return sub
_FIND_DIGIT = re.compile(r"\d").search
def mask_template_uncached(s: str) -> str:
    """Mask the volatile fields of one (already lowercased) log line.

    Quoted strings holding a digit -> ``"<str>"``, ISO-8601 timestamps and ``HH:MM:SS(.fff)``
    -> ``<ts>``, UUIDs -> ``<uuid>``, IPv4/IPv6 -> ``<ip>``, paths of three or
    more segments holding a digit -> ``<path>``, durations -> ``<dur>``, hex runs of 6+ ->
    ``<hex>``, then digits -> ``#`` and whitespace collapsed. Callers apply
    their own length cap.
    """
    if s.isascii():
        # Perf (v1.5.0): on ASCII text every substitution needs characters it
        # can be ruled out by (a digit, a quote, ``-``, ``:``, ``/``, ``.``), so
        # most of the ten regexes are skipped for a typical line. The result is
        # the same as running them all.
        digit = _FIND_DIGIT(s) is not None
        if digit:
            if '"' in s:
                s = _M_DQ.sub(_volatile('"<str>"'), s)
            if "'" in s:
                s = _M_SQ.sub(_volatile('"<str>"'), s)
            if s.count("-") >= 2 or s.count(":") >= 2:  # a date needs two "-", a clock two ":"
                s = _M_TS.sub("<ts>", s)
        if s.count("-") >= 4:  # a UUID has four
            s = _UUID_RE.sub("<uuid>", s)
        if digit and s.count(".") >= 3:  # an IPv4 address has three dots
            s = _M_IP4.sub("<ip>", s)
        if s.count(":") >= 2:  # an IPv6 address has at least two colons
            s = _M_IP6.sub("<ip>", s)
        if digit:
            if s.count("/") >= 3:  # a path of three segments has three slashes
                s = _M_PATH.sub(_volatile("<path>"), s)
            s = _M_DUR.sub("<dur>", s)
        if len(s) >= 6:
            s = _HEXRUN_RE.sub("<hex>", s)
        if digit:
            s = _DIGITS_RE.sub("#", s)
        return " ".join(s.split())
    s = _M_DQ.sub(_volatile('"<str>"'), s)
    s = _M_SQ.sub(_volatile('"<str>"'), s)
    s = _M_TS.sub("<ts>", s)
    s = _UUID_RE.sub("<uuid>", s)
    s = _M_IP4.sub("<ip>", s)
    s = _M_IP6.sub("<ip>", s)
    s = _M_PATH.sub(_volatile("<path>"), s)
    s = _M_DUR.sub("<dur>", s)
    s = _HEXRUN_RE.sub("<hex>", s)
    s = _DIGITS_RE.sub("#", s)
    return " ".join(s.split())
def mask_template(s: str) -> str:
    if len(s) <= 512:
        return _scan_cached("mask-template", s, lambda: mask_template_uncached(s))
    return mask_template_uncached(s)
