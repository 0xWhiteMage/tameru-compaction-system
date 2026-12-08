"""Compatibility shim — implementation lives in ``tameru.core.protect_patterns`` (strangler S4a).

Pure re-export preserving the pre-v2 flat import surface byte-for-byte.
"""

from .core.protect_patterns import (
    _ATOMIC as _ATOMIC,
    _MAX_CHARS as _MAX_CHARS,
    _MAX_COST as _MAX_COST,
    _MAX_PATTERNS as _MAX_PATTERNS,
    _MAX_REPEAT as _MAX_REPEAT,
    _MAX_TOTAL_COST as _MAX_TOTAL_COST,
    _REPEATS as _REPEATS,
    _TERMINALS as _TERMINALS,
    _compile as _compile,
    annotations as annotations,
    compile_pin_patterns as compile_pin_patterns,
    const as const,
    functools as functools,
    parser as parser,
    re as re,
)
