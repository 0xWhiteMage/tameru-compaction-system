"""Industrial preflight, limits, profiling, and format orchestration."""
from __future__ import annotations

from .content_cache import _engine_version, content_memo
import csv
import hashlib
import io
from dataclasses import asdict, dataclass, replace
from typing import Callable, Mapping

from .format_adapters import (
    FormatLimits, FormatResult, adapt_format, adapt_report, detect_format, yaml_requires_original,
)
from .unicode_profile import profile_text, unicode_safety_counts


@dataclass(frozen=True)
class IndustrialLimits:
    max_input_chars: int = 8_000_000
    max_lines: int = 250_000
    max_records: int = 100_000
    max_record_chars: int = 1_000_000
    max_fields: int = 4_096
    max_profile_chars: int = 16_384
    max_bidi_controls: int = 10_000
    max_bidi_overrides: int = 128
    max_query_chars: int = 32_768
    max_blocks: int = 20_000
    max_receipt_ids: int = 512

    def __post_init__(self) -> None:
        for name, value in asdict(self).items():
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive integer, got {value!r}")

    def format_limits(self) -> FormatLimits:
        return FormatLimits(
            max_records=self.max_records,
            max_record_chars=self.max_record_chars,
            max_fields=self.max_fields,
        )

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


_DEFAULT_INDUSTRIAL_LIMITS = IndustrialLimits()



@dataclass(frozen=True)
class InputProfile:
    characters: int
    lines: int
    format: str
    direction: str
    scripts: tuple[str, ...]
    graphemes: int
    bidi_controls: int
    bidi_overrides: int
    vertical_hint: bool
    malformed_surrogates: int
    sampled_chars: int
    profile_truncated: bool
    limit_reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class IndustrialResult:
    text: str
    applied: bool
    hard_fail_open: bool
    profile: InputProfile
    limits: IndustrialLimits
    format_result: FormatResult | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "applied": self.applied,
            "hard_fail_open": self.hard_fail_open,
            "reason": self.reason,
            "profile": self.profile.to_dict(),
            "limits": self.limits.to_dict(),
            "format_result": _format_result_summary(self.format_result),
        }


def _format_result_summary(result: FormatResult | None) -> dict[str, object] | None:
    """``FormatResult.to_dict()`` without the text itself.

    The receipt is audit metadata that hosts log and store. The adapter's text
    is the whole input (or its reduction): copying it there duplicated every
    input (up to the 8 MB limit) and put credentials from lines the output had
    dropped into a field nobody screens. The length and digest identify it.
    """
    if result is None:
        return None
    summary = result.to_dict()
    text = str(summary.pop("text", "") or "")
    summary["text_chars"] = len(text)
    summary["text_sha256"] = hashlib.sha256(
        text.encode("utf-8", errors="surrogatepass")
    ).hexdigest()
    return summary


def _profile_sample(text: str, max_profile_chars: int) -> tuple[str, bool]:
    if len(text) <= max_profile_chars * 2:
        return text, False
    return text[:max_profile_chars] + text[-max_profile_chars:], True


_PROFILE_MEMO_MIN_CHARS = 2048
_PROFILE_MEMO_MAX_CHARS = 1_000_000  # larger texts are not pinned in the cache


@content_memo("profile_input", version=_engine_version)
def _profile_input_cached(value: str, resolved: IndustrialLimits) -> InputProfile:
    return _profile_input(value, resolved)


def _coerce_limits(limits: "IndustrialLimits | Mapping | None") -> "IndustrialLimits | None":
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
    return InputProfile(
        characters=len(value),
        lines=line_count,
        format=detect_format(sample),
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


def _delimited_has_multiline_records(value: str, format_name: str) -> bool:
    """Whether CSV/TSV records contain embedded newlines that line selection cannot cut safely."""
    if format_name not in {"csv", "tsv"}:
        return False
    try:
        rows = csv.reader(
            io.StringIO(value.replace("\r\n", "\n").replace("\r", "\n")),
            delimiter="," if format_name == "csv" else "	",
        )
        return any(
            "\n" in field or "\r" in field
            for row in rows
            for field in row
        )
    except csv.Error:
        # A parser/field-size failure is uncertainty about record framing;
        # pinned input must not fall through to line selection either.
        return True


def industrial_preprocess(
    text: str,
    query: str,
    limits: IndustrialLimits | None = None,
    *,
    gap_marker: Callable[[int, int], str] | None = None,
    allow_reports: bool = True,
    reports_only: bool = False,
    preserve_pins: bool = False,
    selector_terms: tuple[str, ...] | None = None,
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
    if selector_terms is not None and len(selector_terms) > 128:
        return fail_open(
            f"query selector limit exceeded: {len(selector_terms)} > 128"
        )
    if profile.limit_reason:
        return fail_open(profile.limit_reason)
    if profile.malformed_surrogates:
        return fail_open("malformed surrogate code point detected")
    if profile.format == 'yaml' and yaml_requires_original(value):
        return fail_open('YAML anchors and aliases require the original document')
    if preserve_pins and _delimited_has_multiline_records(value, profile.format):
        return fail_open("pinned multiline delimited records require the original document")
    if preserve_pins:
        # Caller-pinned blocks are positional source evidence. Row/report
        # adapters select and re-emit records before block pinning runs, so
        # even a correct adapter can erase the exact block it was asked to
        # preserve; leave structured reduction to the pin-aware line path.
        format_result = None
    elif reports_only:
        format_result = (
            adapt_report(
                value,
                query,
                resolved.format_limits(),
                gap_marker=gap_marker,
                selector_terms=selector_terms,
            )
            if allow_reports else None
        )
    else:
        format_result = adapt_format(
            value,
            query,
            resolved.format_limits(),
            format_name=profile.format,
            gap_marker=gap_marker,
            allow_reports=allow_reports,
            selector_terms=selector_terms,
        )
    if format_result is not None and (
        format_result.preserve_original or not format_result.structurally_valid
    ):
        return fail_open(
            format_result.reason or "structured input requires the original document",
            format_result,
        )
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
        reason=(
            'format adaptation disabled for pinned input'
            if preserve_pins
            else format_result.reason if format_result is not None else 'no recognized structured report'
        ),
    )
