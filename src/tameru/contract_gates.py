"""Cost/contract gate evaluation — compatibility shim (renamed core.gates in S5).

Pure re-export preserving the pre-v2 flat import surface byte-for-byte,
including the unicode-pattern laziness contract (test_package_exports).
"""
from __future__ import annotations

from .core.gates import (
    GENERIC_WORDS as GENERIC_WORDS,
    HAN_STOP as HAN_STOP,
    HAN_STOP_CHARS as HAN_STOP_CHARS,
    LATIN_IDENT_RE as LATIN_IDENT_RE,
    QUERY_BASES as QUERY_BASES,
    QueryProfile as QueryProfile,
    SemanticContractVerdict as SemanticContractVerdict,
    _HAN_UNIT_CAP as _HAN_UNIT_CAP,
    _HYPHEN_RE as _HYPHEN_RE,
    _OTHER_SCRIPTS as _OTHER_SCRIPTS,
    _QUERY_MEMO_CHARS as _QUERY_MEMO_CHARS,
    _TOOL_NAME_RE as _TOOL_NAME_RE,
    _UNICODE_PATTERNS as _UNICODE_PATTERNS,
    _distinctive_query_terms as _distinctive_query_terms,
    _distinctive_query_terms_cached as _distinctive_query_terms_cached,
    _engine_version as _engine_version,
    _looks_like_tool_call as _looks_like_tool_call,
    _source_blob as _source_blob,
    _unicode_pattern as _unicode_pattern,
    annotations as annotations,
    content_memo as content_memo,
    dataclass as dataclass,
    distinctive_query_terms as distinctive_query_terms,
    evaluate_semantic_contract as evaluate_semantic_contract,
    field as field,
    functools as functools,
    han_units as han_units,
    matching_shadow as matching_shadow,
    nonlatin_units as nonlatin_units,
    query_has_distinctive_selectors as query_has_distinctive_selectors,
    query_profile as query_profile,
    re as re,
    script_of as script_of,
    search_units as search_units,
)


def __getattr__(name: str):
    if name in ("NON_LATIN_RE", "HAN_RUN_RE"):
        from .core import gates as _owner
        # forward through the owner so both modules memoize the SAME object;
        # laziness contract: the name enters vars() only after non-ASCII input
        # forces compilation (mirrors core.gates.__getattr__).
        pattern = getattr(_owner, name)
        globals()[name] = pattern
        return pattern
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | {"NON_LATIN_RE", "HAN_RUN_RE"})


__all__ = [name for name in dir() if not name.startswith("_")]
