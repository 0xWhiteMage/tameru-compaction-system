"""Private compiled-regex cache for patterns built from queries or input text.

Python's ``re`` module cache is small; dynamic patterns routed through it evict each
other (and tameru's literal patterns) on large workloads. ``cached_compile`` keeps
them in a dedicated LRU cache instead.
"""

from __future__ import annotations

import functools
import re

from .state_registry import register


@functools.lru_cache(maxsize=4096)
def cached_compile(pattern: str, flags: int = 0) -> re.Pattern[str]:
    """``re.compile(pattern, flags)``, memoised independently of the ``re`` cache."""
    return re.compile(pattern, flags)


register(
    "regex_cache.compiled_patterns",
    __name__,
    "lru_cache",
    cached_compile.cache_clear,
    # census only: the sweep must not drop compiled patterns — they are
    # behaviour-neutral memoisation of immutable regexps and clearing them
    # measurably slows the very tests that sweep.
    sweep=False,
)
