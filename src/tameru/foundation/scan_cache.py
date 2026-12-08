"""Per-request scan cache: a ContextVar funnel shared across components.

compression opens one scan scope per request; analysis code in the evidence
graph, the pipeline and the format adapters all read through it. Layer-0 by
necessity: it is the only layer every component may import (spec conflict C-3).
"""

import contextvars

from .state_registry import register


_SCAN_CACHE = contextvars.ContextVar("tameru_supersession_scan_cache", default=None)


def _begin_scan_cache():
    return _SCAN_CACHE.set({})


def _end_scan_cache(token) -> None:
    _SCAN_CACHE.reset(token)


def _scan_cached(kind: str, key, compute):
    cache = _SCAN_CACHE.get()
    if cache is None:
        return compute()
    cache_key = (kind, key)
    if cache_key not in cache:
        cache[cache_key] = compute()
    return cache[cache_key]


register("scan_cache.contextvar", __name__, "contextvar", lambda: _SCAN_CACHE.set(None))
