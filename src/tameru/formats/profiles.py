"""Input profiling and industrial preflight orchestration.

Sits above the foundation records in ``tameru.foundation.limits`` and drives
the format adapters. ``format_limits`` is a free function here — the
``IndustrialLimits.format_limits`` method could not live on the foundation
record because it constructs a format-layer type (spec conflict C-4,
resolution (a)); the two internal call sites were its only users. The method
is re-attached to the record below as a compatibility bridge for the flat
import surface.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable, Mapping

from ..format_adapters import (
    FormatLimits, FormatResult, adapt_format, adapt_report, detect_format, yaml_requires_original,
)
from ..foundation.content_cache import _engine_version, content_memo
from ..foundation.limits import (
    _DEFAULT_INDUSTRIAL_LIMITS,
    IndustrialLimits,
    IndustrialResult,
    InputProfile,
)
from ..foundation.unicode_profile import profile_text, unicode_safety_counts


def format_limits(limits: IndustrialLimits) -> FormatLimits:
    return FormatLimits(
        max_records=limits.max_records,
        max_record_chars=limits.max_record_chars,
        max_fields=limits.max_fields,
    )


def _limits_format_limits(self: IndustrialLimits) -> FormatLimits:
    return format_limits(self)


# Compat bridge: ``IndustrialLimits.format_limits`` was public engine surface
# before S1.8. The foundation record may not import the format layer, and the
# flat ``tameru.industrial`` shim may not grow attributes, so the method is
# restored here — the one module that already sees both sides.
IndustrialLimits.format_limits = _limits_format_limits  # type: ignore[attr-defined]


def _profile_sample(text: str, max_profile_chars: int) -> tuple[str, bool]:
    if len(text) <= max_profile_chars * 2:
        return text, False
    return text[:max_profile_chars] + text[-max_profile_chars:], True


_PROFILE_MEMO_MIN_CHARS = 2048
_PROFILE_MEMO_MAX_CHARS = 1_000_000  # larger texts are not pinned in the cache


@content_memo("profile_input", version=_engine_version)
def _profile_input_cached(value: str, resolved: IndustrialLimits) -> InputProfile:
    return _profile_input(value, resolved)


def _coerce_limits(limits: "IndustrialLimits | Mapping[str, int] | None") -> "IndustrialLimits | None":
    """A kwargs dict spells the same limits object; any other type is a caller bug."""
    if isinstance(limits, Mapping):
        return IndustrialLimits(**limits)
    if limits is not None and not isinstance(limits, IndustrialLimits):
        raise TypeError(
            f"limits must be an IndustrialLimits instance or dict, got {type(limits).__name__}"
        )
    return limits


def profile_input(text: str, limits: IndustrialLimits | None = None) -> InputProfile:
    # Perf (v1.5.0): the profile (an immutable record) of a large text is
    # computed once per (text, limits); a retry of the same output reuses it.
    resolved = _coerce_limits(limits) or _DEFAULT_INDUSTRIAL_LIMITS
    if type(text) is str and _PROFILE_MEMO_MIN_CHARS <= len(text) <= _PROFILE_MEMO_MAX_CHARS:
        return _profile_input_cached(text, resolved)
    return _profile_input(text, resolved)


def _profile_input(text: str, limits: IndustrialLimits | None = None) -> InputProfile:
    value = str(text or "")
    resolved = limits or _DEFAULT_INDUSTRIAL_LIMITS
    line_count = value.count("\n") + (1 if value else 0)
    limit_reason = ""
    if len(value) > resolved.max_input_chars:
        limit_reason = (
            f"character limit exceeded: {len(value)} > {resolved.max_input_chars}"
        )
    elif line_count > resolved.max_lines:
        limit_reason = f"line limit exceeded: {line_count} > {resolved.max_lines}"
    sample, truncated = _profile_sample(value, resolved.max_profile_chars)
    unicode = profile_text(sample)
    if not limit_reason:
        if truncated:
            controls, overrides, malformed = unicode_safety_counts(value)
            unicode = replace(
                unicode,
                bidi_controls=controls,
                bidi_overrides=overrides,
                malformed_surrogates=malformed,
            )
        else:
            controls, overrides = unicode.bidi_controls, unicode.bidi_overrides
        if controls > resolved.max_bidi_controls:
            limit_reason = (
                f"bidi control limit exceeded: {controls} > "
                f"{resolved.max_bidi_controls}"
            )
        elif overrides > resolved.max_bidi_overrides:
            limit_reason = (
                f"bidi override limit exceeded: {overrides} > "
                f"{resolved.max_bidi_overrides}"
            )
    detected_format = detect_format(
        sample,
        full_text=value if truncated and not limit_reason else None,
    )
    return InputProfile(
        characters=len(value),
        lines=line_count,
        format=detected_format,
        direction=unicode.direction,
        scripts=tuple(sorted(unicode.scripts)),
        graphemes=unicode.grapheme_count,
        bidi_controls=unicode.bidi_controls,
        bidi_overrides=unicode.bidi_overrides,
        vertical_hint=unicode.vertical_hint,
        malformed_surrogates=unicode.malformed_surrogates,
        sampled_chars=len(sample),
        profile_truncated=truncated,
        limit_reason=limit_reason,
    )


def industrial_preprocess(
    text: str,
    query: str,
    limits: IndustrialLimits | None = None,
    *,
    gap_marker: Callable[[int, int], str] | None = None,
    allow_reports: bool = True,
    reports_only: bool = False,
) -> IndustrialResult:
    value = str(text or "")
    resolved = _coerce_limits(limits) or IndustrialLimits()
    profile = profile_input(value, resolved)

    def fail_open(reason: str, format_result: FormatResult | None = None) -> IndustrialResult:
        return IndustrialResult(
            text=value, applied=False, hard_fail_open=True,
            profile=profile, limits=resolved, format_result=format_result, reason=reason,
        )

    query_chars = len(str(query or ""))
    if query_chars > resolved.max_query_chars:
        reason = (
            f"query character limit exceeded: {query_chars} > "
            f"{resolved.max_query_chars}"
        )
        return fail_open(reason)
    if profile.limit_reason:
        return fail_open(profile.limit_reason)
    if profile.malformed_surrogates:
        return fail_open("malformed surrogate code point detected")
    if profile.format == 'yaml' and yaml_requires_original(value):
        return fail_open('YAML anchors and aliases require the original document')
    if reports_only:
        format_result = (adapt_report(value, query, format_limits(resolved), gap_marker=gap_marker)
                         if allow_reports else None)
    else:
        format_result = adapt_format(
            value,
            query,
            format_limits(resolved),
            format_name=profile.format,
            gap_marker=gap_marker,
            allow_reports=allow_reports,
        )
    if format_result is not None and not format_result.structurally_valid:
        return fail_open(format_result.reason or "malformed structured input", format_result)
    if format_result is not None and format_result.applied and len(format_result.text) < len(value):
        return IndustrialResult(
            text=format_result.text,
            applied=True,
            hard_fail_open=False,
            profile=profile,
            limits=resolved,
            format_result=format_result,
            reason=format_result.reason,
        )
    return IndustrialResult(
        text=value,
        applied=False,
        hard_fail_open=False,
        profile=profile,
        limits=resolved,
        format_result=format_result,
        reason=format_result.reason if format_result is not None else 'no recognized structured report',
    )
