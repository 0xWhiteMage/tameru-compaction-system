"""Compatibility shim: unicode profiling moved to tameru.foundation.unicode_profile.

Incidental module attributes are part of the importable surface the strangler
contract freezes; the shim keeps them until the compat layer is retired at S1.9.
"""

from __future__ import annotations

import functools as functools  # noqa: F401 — surface re-export
import re as re  # noqa: F401 — surface re-export
import unicodedata as unicodedata  # noqa: F401 — surface re-export

from .foundation.unicode_profile import (
    Callable as Callable,
    Iterator as Iterator,
    UnicodeProfile as UnicodeProfile,
    _ASCII_TOKEN_CLASS as _ASCII_TOKEN_CLASS,
    _BIDI_CONTROLS as _BIDI_CONTROLS,
    _BIDI_DELETE as _BIDI_DELETE,
    _BIDI_OVERRIDES as _BIDI_OVERRIDES,
    _EMOJI_MODIFIER_RANGE as _EMOJI_MODIFIER_RANGE,
    _FULL_RUN_MAX_CHARS as _FULL_RUN_MAX_CHARS,
    _LINE_CONTENT_RE as _LINE_CONTENT_RE,
    _NO_SPACE_SCRIPTS as _NO_SPACE_SCRIPTS,
    _REGIONAL_RANGE as _REGIONAL_RANGE,
    _TAG_RANGE as _TAG_RANGE,
    _UNITS_MEMO_MAX_CHARS as _UNITS_MEMO_MAX_CHARS,
    _VARIATION_RANGES as _VARIATION_RANGES,
    _VERTICAL_RE as _VERTICAL_RE,
    _WORD_JOINERS as _WORD_JOINERS,
    _ZWJ as _ZWJ,
    _ZWNJ as _ZWNJ,
    _char_flags as _char_flags,
    _engine_version as _engine_version,
    _flush_run as _flush_run,
    _in_ranges as _in_ranges,
    _is_surrogate as _is_surrogate,
    _looks_vertical_ocr as _looks_vertical_ocr,
    _representative as _representative,
    _sample_nonblank_lines as _sample_nonblank_lines,
    _search_units as _search_units,
    _search_units_cached as _search_units_cached,
    _token_units_gen as _token_units_gen,
    asdict as asdict,
    content_memo as content_memo,
    count_token_units as count_token_units,
    dataclass as dataclass,
    graphemes as graphemes,
    islice as islice,
    iter_graphemes as iter_graphemes,
    matching_shadow as matching_shadow,
    profile_text as profile_text,
    script_of as script_of,
    search_units as search_units,
    token_units as token_units,
    unicode_safety_counts as unicode_safety_counts,
)
