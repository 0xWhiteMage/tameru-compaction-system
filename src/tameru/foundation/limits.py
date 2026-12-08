"""Industrial limits and profile result records (pure data).

Layer-0 records: dataclasses and the audit-summary shaping only. The format
machinery that fills these records lives in ``tameru.formats`` — annotations
naming it resolve lazily under ``from __future__ import annotations`` and
never import upward at runtime.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..format_adapters import FormatResult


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

    Duck-typed on purpose: this is pure data shaping over whatever carries a
    ``to_dict``, so the foundation never imports the format layer.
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
