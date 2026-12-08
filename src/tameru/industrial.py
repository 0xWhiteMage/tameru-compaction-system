"""Industrial preflight, limits, profiling, and format orchestration.

Strangler shim: the implementation split in S1.8 — pure-data records live in
``tameru.foundation.limits`` and the profiling/orchestration machinery in
``tameru.formats.profiles``. This module re-exports the exact historical
surface; new code should import from the layered homes.
``IndustrialLimits.format_limits`` is restored as a compatibility bridge in
``tameru.formats.profiles`` (spec conflict C-4): the foundation record itself
stays format-free, and ``tameru.formats.profiles.format_limits(limits)``
remains the canonical free function.
"""
from __future__ import annotations as annotations

import hashlib as hashlib
from dataclasses import asdict as asdict, dataclass as dataclass, replace as replace
from typing import Callable as Callable, Mapping as Mapping

from .format_adapters import (
    FormatLimits as FormatLimits,
    FormatResult as FormatResult,
    adapt_format as adapt_format,
    adapt_report as adapt_report,
    detect_format as detect_format,
    yaml_requires_original as yaml_requires_original,
)
from .foundation.content_cache import _engine_version as _engine_version, content_memo as content_memo
from .foundation.limits import (
    _DEFAULT_INDUSTRIAL_LIMITS as _DEFAULT_INDUSTRIAL_LIMITS,
    _format_result_summary as _format_result_summary,
    IndustrialLimits as IndustrialLimits,
    IndustrialResult as IndustrialResult,
    InputProfile as InputProfile,
)
from .foundation.unicode_profile import profile_text as profile_text, unicode_safety_counts as unicode_safety_counts
from .formats.profiles import (
    _PROFILE_MEMO_MAX_CHARS as _PROFILE_MEMO_MAX_CHARS,
    _PROFILE_MEMO_MIN_CHARS as _PROFILE_MEMO_MIN_CHARS,
    _coerce_limits as _coerce_limits,
    _profile_input as _profile_input,
    _profile_input_cached as _profile_input_cached,
    _profile_sample as _profile_sample,
    industrial_preprocess as industrial_preprocess,
    profile_input as profile_input,
)
