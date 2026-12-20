"""Byte-capped LRU for query-independent content analyses (S7).

The pre-1.11 memos were entry-count LRUs keyed by the full input string: a handful of
6-entry caches could still pin hundreds of MB in a long-lived host (a 1M-char text as a
dict key is the whole text retained). ``ContentCache`` instead keys every record by a
``content_key`` digest — the text itself is never stored, neither as key nor in the record
— and evicts by *weight* (``sys.getsizeof``-based live record weight, as computed
by ``weight_of``), default 64 MB per process.

Records are the compact analyses the engine already computed: bools, ints, fingerprint
maps, fact tuples, line bundles. They aim at a few percent of the source text and never
contain the text itself; anything that would not fit the cap is simply not stored.
"""

from __future__ import annotations

import functools
import hashlib
import os
import sys
import threading
from collections import OrderedDict
from typing import Any, Callable, TypeVar

from .state_registry import register

_DEFAULT_MAX_BYTES = 64 << 20
_MAX_ANALYSIS_COUNTS = 4096
_MISS = object()


def _env_max_bytes() -> int:
    raw = os.environ.get("TAMERU_CACHE_MAX_BYTES", "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            pass
    return _DEFAULT_MAX_BYTES


def weight_of(value: Any, _seen: set[int] | None = None) -> int:
    """Live memory of a record — the accounting weight the cache evicts on.

    ``_seen`` breaks reference cycles. Only CONTAINERS are deduplicated by
    identity: two references to the same list are one allocation, but two
    equal strings are not — CPython interns short strings, so whether a
    repeated value shares an ``id`` depends on process history, not on the
    record. Deduplicating strings made the weight, and therefore the cache's
    eviction order, vary between runs on identical input: the same call could
    hit or miss depending on what had been interned earlier, and the golden
    corpus caught that as a run-to-run drift.

    Iterative: a deeply nested record must not hit ``RecursionError``.
    """
    if _seen is None:
        _seen = set()
    total = 0
    stack = [value]
    while stack:
        item = stack.pop()
        identity = id(item)
        if identity in _seen:
            continue
        _seen.add(identity)
        total += sys.getsizeof(item)
        if item is None or isinstance(item, (int, float, bool, str, bytes)):
            continue
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple, set, frozenset)):
            stack.extend(item)
        elif hasattr(item, "__dict__"):
            stack.append(vars(item))
    return total


def _weight_is_interning_free(value: Any) -> bool:
    """True when ``weight_of`` would give the same answer twice in one process.

    ``weight_of`` deduplicates by ``id``. For containers that is right (two
    references to one list are one allocation). For strings it is not: CPython
    interns some short strings, so whether two equal strings share an ``id``
    depends on what the process interned earlier, not on the record. A record
    whose weight varies that way makes the cache's eviction order vary, and
    the same call then hits or misses depending on process history.

    The scored-blocks record is the one that matters in practice (a hit
    replays a score list; a miss re-scores). Its values are ints, floats,
    bools, ``None`` and strings, so a stable weight is just the plain sum of
    ``getsizeof`` over the record — no identity dedup, no interning.
    """
    stack = [value]
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, (str, bytes, int, float, bool)) or item is None:
            continue
        if id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple, set, frozenset)):
            stack.extend(item)
        elif hasattr(item, "__dict__"):
            stack.append(vars(item))
        else:
            return False
    return True


def stable_weight_of(value: Any, _seen: set[int] | None = None) -> int:
    """``weight_of`` without interning-sensitive dedup — deterministic per record.

    ``weight_of`` deduplicates by ``id``, which for strings depends on what
    the process interned earlier rather than on the record. A record whose
    weight varies that way makes the cache's eviction order vary, so the same
    call hits or misses depending on process history (the golden corpus caught
    this as run-to-run drift). This version deduplicates only CONTAINERS by
    identity — the correct reading for cycles and shared lists — and counts
    every string, so the same record weighs the same in every process.

    Iterative: a deeply nested record must not hit ``RecursionError``.
    """
    if _seen is None:
        _seen = set()
    total = 0
    stack = [value]
    while stack:
        item = stack.pop()
        if item is None or isinstance(item, (str, bytes, int, float, bool)):
            total += sys.getsizeof(item)
            continue
        identity = id(item)
        if identity in _seen:
            continue
        _seen.add(identity)
        total += sys.getsizeof(item)
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple, set, frozenset)):
            stack.extend(item)
        elif hasattr(item, "__dict__"):
            stack.append(vars(item))
    return total


class ContentCache:
    """Thread-safe LRU evicting by accumulated record weight."""

    def __init__(self, max_bytes: int | None = None, *, stable_weight: bool = False) -> None:
        if max_bytes is not None and (
            not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 0
        ):
            raise ValueError(f"max_bytes must be a non-negative integer, got {max_bytes!r}")
        self.max_bytes = _env_max_bytes() if max_bytes is None else max_bytes
        # A record whose weight can change between processes (any record
        # holding strings) makes eviction order — and so whether a call hits —
        # depend on process history. ``stable_weight`` opts into the
        # interning-free accounting for caches whose hit/miss must be
        # reproducible (the scored-blocks cache).
        self._stable_weight = stable_weight
        self._lock = threading.Lock()
        self._items: OrderedDict[str, tuple[Any, int]] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.analyses = 0
        self.evictions = 0
        self.bytes = 0
        self.analysis_counts: dict[str, int] = {}

    def get(self, key: str) -> Any:
        """The stored record or ``_MISS``; never returns ``None`` so ``None`` may be stored."""
        if not isinstance(key, str):
            raise TypeError(f"key must be str, got {type(key).__name__}")
        with self._lock:
            item = self._items.get(key)
            if item is None:
                self.misses += 1
                return _MISS
            self._items.move_to_end(key)
            self.hits += 1
            return item[0]

    def set(self, key: str, value: Any) -> None:
        if not isinstance(key, str):
            raise TypeError(f"key must be str, got {type(key).__name__}")
        weight = stable_weight_of(value) if self._stable_weight else weight_of(value)
        with self._lock:
            old = self._items.pop(key, None)
            if old is not None:
                self.bytes -= old[1]
            self.analyses += 1
            self.analysis_counts[key] = self.analysis_counts.get(key, 0) + 1
            if len(self.analysis_counts) > _MAX_ANALYSIS_COUNTS:
                self.analysis_counts.pop(next(iter(self.analysis_counts)))
            if weight > self.max_bytes or self.max_bytes <= 0:
                self.evictions += 1
                return
            self._items[key] = (value, weight)
            self.bytes += weight
            while self.bytes > self.max_bytes:
                _k, (_v, w) = self._items.popitem(last=False)
                self.bytes -= w
                self.evictions += 1

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
            self.bytes = 0

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "max_bytes": self.max_bytes,
                "bytes": self.bytes,
                "entries": len(self._items),
                "hits": self.hits,
                "misses": self.misses,
                "analyses": self.analyses,
                "evictions": self.evictions,
                "analysis_counts": dict(self.analysis_counts),
            }


def content_key(version: str, name: str, text: str, extra: tuple[Any, ...] = ()) -> str:
    """``sha256(engine version, analysis name, text, options)`` — the key leaks nothing."""
    for arg_name, arg in (("version", version), ("name", name), ("text", text)):
        if not isinstance(arg, str):
            raise TypeError(f"{arg_name} must be str, got {type(arg).__name__}")
    digest = hashlib.sha256()
    for part in (version, name, *(str(e) for e in extra), text):
        encoded = part.encode("utf-8", errors="surrogatepass")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return digest.hexdigest()[:32]


# The process-wide cache the engine's query-independent analyses share. ``compress_context``
# also keeps a second instance for the scored-blocks memo (its key includes the query).
# Both account weight with ``stable_weight_of``: eviction order decides whether a call
# hits, and an interning-sensitive weight would make that depend on process history.
CACHE = ContentCache(stable_weight=True)
register("content_cache.shared", __name__, "content_cache", CACHE.clear)


F = TypeVar("F", bound=Callable[..., Any])


def content_memo(
    name: str, *, max_chars: int | None = None, version: Any = "", cache_strings: bool = False
) -> Callable[[F], F]:
    """Decorator: cache ``fn(text, *extra)`` in ``CACHE`` under a ``content_key`` digest.

    Texts longer than ``max_chars`` bypass the cache (same bound the old memos had).
    String results are not cached by default because some analyses return large text;
    ``cache_strings`` is for small immutable results such as classifier names.
    ``version`` may be a string or a zero-arg callable (for lazy ``ENGINE_VERSION`` lookups
    in modules ``compress_context`` itself imports). The wrapper's ``cache_clear``
    clears the whole shared ``CACHE``, not just this analysis."""

    def deco(fn: F) -> F:
        register("content_memo." + name, __name__, "content_cache", CACHE.clear)

        @functools.wraps(fn)
        def wrapper(text: Any, *extra: Any) -> Any:
            if type(text) is not str or (max_chars is not None and len(text) > max_chars):
                return fn(text, *extra)
            v = version() if callable(version) else version
            key = content_key(str(v), name, text, extra)
            hit = CACHE.get(key)
            if hit is _MISS:
                hit = fn(text, *extra)
                if cache_strings or not isinstance(hit, str):
                    CACHE.set(key, hit)
            return hit

        wrapper.cache_clear = CACHE.clear  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return deco


@functools.lru_cache(maxsize=1)
def _engine_version() -> str:
    from .version import ENGINE_VERSION

    return ENGINE_VERSION


# Standard memo sizing policy for the compression pipeline (S1b): texts smaller
# than the minimum are cheap enough to recompute, texts larger than the maximum are
# not pinned in the process-wide cache. Single-sourced here; compress_context and
# contract_gates import them back.
_MEMO_MIN_CHARS = 2048
_MEMO_MAX_CHARS = 1_000_000
_QUERY_MEMO_CHARS = 8192  # was 2048: a tool call plus a 2000-character user message is longer than that
