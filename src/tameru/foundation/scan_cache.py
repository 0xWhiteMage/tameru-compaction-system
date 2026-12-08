"""Per-request scan cache: a ContextVar funnel shared across components.

compression opens one scan scope per request; analysis code in the evidence
graph, the pipeline and the format adapters all read through it. Layer-0 by
necessity: it is the only layer every component may import (spec conflict C-3).
"""

import contextvars
from collections.abc import Callable
from typing import Any, TypeVar, cast

from .state_registry import register

T = TypeVar("T")


_SCAN_CACHE: contextvars.ContextVar[dict[Any, Any] | None] = contextvars.ContextVar(
    "tameru_supersession_scan_cache", default=None
)


def _begin_scan_cache() -> contextvars.Token[dict[Any, Any] | None]:
    return _SCAN_CACHE.set({})


def _end_scan_cache(token: contextvars.Token[dict[Any, Any] | None]) -> None:
    _SCAN_CACHE.reset(token)


def _scan_cached(kind: str, key: Any, compute: Callable[[], T]) -> T:
    cache = _SCAN_CACHE.get()
    if cache is None:
        return compute()
    cache_key = (kind, key)
    if cache_key not in cache:
        cache[cache_key] = compute()
    return cast(T, cache[cache_key])


_RX_LINE_CAP = 2000
"""Maximum line length fed to a scan-cached classifier; longer lines are
truncated before scanning so a pathological paste cannot blow up scan cost.
Single-sourced here (foundation) because both the analysis kernel and the
trust screen cap lines before classification."""

_BOOL_SCAN_BITS = {
    "directive": (1, 2),
    "trust": (4, 8),
    "error": (16, 32),
}


def _scan_bool_cached(kind: str, key: str, compute: Callable[[], bool]) -> bool:
    cache = _SCAN_CACHE.get()
    if cache is None:
        return compute()
    present, truthy = _BOOL_SCAN_BITS[kind]
    entry = cache.get(key, 0)
    if entry & present:
        return bool(entry & truthy)
    result = compute()
    # Generic scan entries use tuple keys, so the raw line cannot collide
    # with them. One integer per line holds all three boolean classifiers.
    cache[key] = entry | present | (truthy if result else 0)
    return result


def _reset_scan_cache() -> None:
    _SCAN_CACHE.set(None)


register("scan_cache.contextvar", __name__, "contextvar", _reset_scan_cache)


def _scan_line_cached(kind: str, line: str, compute: Callable[[], T]) -> T:
    if len(line) <= 512:
        if kind in {"directive", "trust", "error"}:
            # the bool kinds are fixed strings; callers pass bool-returning
            # compute for them, so the generic parameter is bool there.
            return cast(T, _scan_bool_cached(kind, line, cast(Callable[[], bool], compute)))
        return _scan_cached(kind, line, compute)
    return compute()
