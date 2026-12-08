"""Compatibility shim: unicode profiling moved to tameru.foundation.unicode_profile.

Incidental module attributes are part of the importable surface the strangler
contract freezes; the shim keeps them until the compat layer is retired at S1.9.
"""

from __future__ import annotations

import functools as functools  # noqa: F401 — surface re-export
import re as re  # noqa: F401 — surface re-export
import unicodedata as unicodedata  # noqa: F401 — surface re-export

from .foundation.unicode_profile import (
    Callable,
    Iterator,
    UnicodeProfile,
    _ASCII_TOKEN_CLASS,
    _BIDI_CONTROLS,
    _BIDI_DELETE,
    _BIDI_OVERRIDES,
    _EMOJI_MODIFIER_RANGE,
    _FULL_RUN_MAX_CHARS,
    _LINE_CONTENT_RE,
    _NO_SPACE_SCRIPTS,
    _REGIONAL_RANGE,
    _TAG_RANGE,
    _UNITS_MEMO_MAX_CHARS,
    _VARIATION_RANGES,
    _VERTICAL_RE,
    _WORD_JOINERS,
    _ZWJ,
    _ZWNJ,
    _char_flags,
    _engine_version,
    _flush_run,
    _in_ranges,
    _is_surrogate,
    _looks_vertical_ocr,
    _representative,
    _sample_nonblank_lines,
    _search_units,
    _search_units_cached,
    _token_units_gen,
    asdict,
    content_memo,
    count_token_units,
    dataclass,
    graphemes,
    islice,
    iter_graphemes,
    matching_shadow,
    profile_text,
    script_of,
    search_units,
    token_units,
    unicode_safety_counts,
)
