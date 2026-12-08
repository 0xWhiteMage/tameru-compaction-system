"""Call a caller's gap marker, passing ``kind`` only when it declares a parameter of that name (1.10.0)."""
import functools
import inspect
from collections.abc import Callable
from typing import Any

from .state_registry import register

@functools.lru_cache(maxsize=64)
def _accepts_kind_cached(fn: Any) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    param = params.get("kind")
    return param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY,
    )


def gap_accepts_kind(fn: Any) -> bool:
    """True when ``fn`` declares a ``kind`` parameter; plain functions use a bounded cache."""
    if fn is None:
        return False
    if not (inspect.isfunction(fn) or inspect.isbuiltin(fn)):
        return _accepts_kind_cached.__wrapped__(fn)
    try:
        return _accepts_kind_cached(fn)
    except TypeError:  # unhashable callable: decide without the cache
        return _accepts_kind_cached.__wrapped__(fn)


def call_gap_marker(fn: Callable[..., str] | None, omitted: int, total: int, kind: str = "lines") -> str:
    """Call a caller's gap marker, passing ``kind`` only when it declares one.

    A buggy callback must not crash compaction: any exception falls back to
    the engine's default marker so the gap is still marked honestly."""
    if fn is not None:
        try:
            if gap_accepts_kind(fn):
                return fn(omitted, total, kind=kind)
            return fn(omitted, total)
        except Exception:
            pass
    return f"[\u2026 {omitted} chars omitted \u2026]"

register("gap_kind.accepts_kind", __name__, "lru_cache", _accepts_kind_cached.cache_clear)
