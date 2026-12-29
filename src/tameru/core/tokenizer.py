"""TokenizerPort (C03, WP-P0-05) — explicit-provenance token counting.

Every token number the engine acts on carries its provenance: ``exact`` is
true only when a real tokenizer or provider counter produced it. The default
port is ``estimate:v1`` — the deterministic heuristic in core.segment, never
exact, zero dependencies. Hosts with a real tokenizer inject their own port;
the pipeline's behaviour is otherwise identical, so accounting can prove
which numbers were measured and which were modelled.

The port is a structural protocol: anything with a matching ``count`` method
satisfies it, no inheritance required.
"""
from __future__ import annotations

import math
import re
from typing import Protocol, runtime_checkable

from ..model.records import TokenCount
from .segment import estimate_tokens

ESTIMATE_V1 = "estimate:v1"
ESTIMATE_V2 = "estimate:v2"

# Opt-in script- and punctuation-aware heuristic targeting BPE tokenizers
# (cl100k_base / o200k_base class). Unlike estimate:v1, identifiers joined by
# _-./:@+ are split into sub-tokens, digits count in short runs, JSON delimiter
# clusters and newlines/indentation are priced like BPE merges, and non-Latin
# scripts carry per-profile token/char weights.
_V2_PIECE_RE = re.compile(
    r"[\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff]"           # Han
    r"|[\u3040-\u30ff]+"                                    # Kana run
    r"|[\uac00-\ud7af]+"                                    # Hangul run
    r"|[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff]+"          # Arabic/Persian run
    r"|[\u0590-\u05ff]+"                                    # Hebrew run
    r"|[\u0900-\u0d7f]+"                                    # Indic run
    r"|[\u0e00-\u0e7f]+"                                    # Thai run
    r"|[\u0e80-\u0eff]+"                                    # Lao run
    r"|[\u1780-\u17ff]+"                                    # Khmer run
    r"|[\u1000-\u109f]+"                                    # Myanmar run
    r"|[\u0400-\u04ff]+"                                    # Cyrillic run
    r"|[\u0370-\u03ff]+"                                    # Greek run
    r"|[\u0530-\u058f\u10a0-\u10ff]+"                       # Armenian / Georgian run
    r"|[\u1200-\u137f]+"                                    # Ethiopic run
    r"|[\u1800-\u18af]+"                                    # Mongolian run
    r"|\n[ \t]*"                                            # newline + indent
    r"|[A-Za-z]+"                                           # ASCII word piece
    r"|\d+"                                                 # digit run
    r"|[^\s]"                                               # single punctuation/symbol
)

_V2_SCRIPT_WEIGHTS: dict[str, dict[str, float]] = {
    "balanced": {
        "han": 0.90, "kana": 0.80, "hangul": 0.90,
        "arabic": 0.60, "hebrew": 0.75, "indic": 0.85,
        "thai": 0.65, "lao": 2.00, "khmer": 1.10, "myanmar": 1.25,
        "cyrillic": 0.40, "greek": 0.70, "arm_geo": 1.20,
        "ethiopic": 2.50, "mongolian": 0.55,
    },
    "cl100k": {
        "han": 1.00, "kana": 0.95, "hangul": 1.25,
        "arabic": 0.80, "hebrew": 1.15, "indic": 1.50,
        "thai": 0.95, "lao": 2.10, "khmer": 1.60, "myanmar": 2.00,
        "cyrillic": 0.50, "greek": 1.05, "arm_geo": 2.10,
        "ethiopic": 2.90, "mongolian": 0.70,
    },
    "o200k": {
        "han": 0.62, "kana": 0.70, "hangul": 0.60,
        "arabic": 0.40, "hebrew": 0.43, "indic": 0.33,
        "thai": 0.35, "lao": 1.97, "khmer": 0.66, "myanmar": 0.53,
        "cyrillic": 0.27, "greek": 0.39, "arm_geo": 0.33,
        "ethiopic": 2.23, "mongolian": 0.36,
    },
}
_JSON_DELIM_CHARS = frozenset('{}[]":,;')
# Separators BPE merges into a following short alpha word: -_.:/+=
# ('foo-bar'->'foo','-bar'; 'a.b'->'a','.b'; 'key:value'->'key',':value').
_V2_MERGE_SEPS = frozenset(("-", "_", ".", ":", "/", "+", "="))


def _v2_punct_cost(run: str) -> float:
    n = len(run)
    if n <= 1:
        return 1.0
    # Common BPE delimiter clusters in JSON/YAML/logs merge ~3–4 chars per token
    # (e.g. '":"', '","', '":{"', '{"', '":').
    if all(c in _JSON_DELIM_CHARS for c in run):
        return float(math.ceil(n / 3.5))
    return float(math.ceil(n / 2.2))


def estimate_tokens_v2(text: str, *, profile: str = "balanced") -> int:
    """Opt-in deterministic heuristic closer to modern BPE token counts.

    Pure stdlib, O(n), never exact. Leaves ``estimate:v1`` unchanged so
    existing golden corpora and benchmarks stay byte-identical. ``profile``
    selects script weights: ``"balanced"`` (default), ``"cl100k"``, or
    ``"o200k"``.
    """
    if profile not in _V2_SCRIPT_WEIGHTS:
        raise ValueError(
            f"unknown estimate:v2 profile {profile!r} "
            f"(expected one of {', '.join(sorted(_V2_SCRIPT_WEIGHTS))})"
        )
    if not text:
        return 0
    w = _V2_SCRIPT_WEIGHTS[profile]
    total = 0.0
    punct: list[str] = []
    prev_end = -1
    prev_was_word = False
    for m in _V2_PIECE_RE.finditer(text):
        piece = m.group()
        start = m.start()
        ch = piece[0]
        o = ord(ch)
        if ch == "\n":
            if punct:
                total += _v2_punct_cost("".join(punct))
                punct.clear()
            indent = len(piece) - 1
            if indent == 0:
                total += 0.5 if start == prev_end and not prev_was_word else 1.0
            else:
                total += 1.0 + max(0.0, (indent - 2) / 4.0)
            prev_end = m.end()
            prev_was_word = False
            continue
        if len(piece) == 1 and not ch.isalnum() and o < 128:
            if start == prev_end and punct:
                punct.append(ch)
            else:
                if punct:
                    total += _v2_punct_cost("".join(punct))
                punct = [ch]
            prev_end = m.end()
            prev_was_word = False
            continue
        if punct:
            pstr = "".join(punct)
            # A single separator directly before a short alpha word usually merges
            # into one BPE token ('foo-bar' -> 'foo','-bar'; 'path/to' -> 'path','/to').
            # Measured on cl100k/o200k: no merge before digits or after '@'.
            if not (pstr in _V2_MERGE_SEPS and start == prev_end
                    and ch.isalpha() and len(piece) <= 6):
                total += _v2_punct_cost(pstr)
            punct.clear()
        prev_end = m.end()
        if o < 128:
            if ch.isdigit():
                total += math.ceil(len(piece) / 3.0)
                prev_was_word = False
            else:
                # Short/common words are ~1 tok; long camel/hex runs split ~3.5 chars/tok.
                total += 1.0 if len(piece) <= 6 else (1.0 + (len(piece) - 6) / 3.5)
                prev_was_word = True
            continue
        prev_was_word = False
        if 0x4E00 <= o <= 0x9FFF or 0x3400 <= o <= 0x4DBF or 0xF900 <= o <= 0xFAFF:
            total += w["han"]
        elif 0x3040 <= o <= 0x30FF:
            total += len(piece) * w["kana"]
        elif 0xAC00 <= o <= 0xD7AF:
            total += len(piece) * w["hangul"]
        elif 0x0600 <= o <= 0x08FF:
            total += len(piece) * w["arabic"]
        elif 0x0590 <= o <= 0x05FF:
            total += len(piece) * w["hebrew"]
        elif 0x0900 <= o <= 0x0D7F:
            total += len(piece) * w["indic"]
        elif 0x0E00 <= o <= 0x0E7F:
            total += len(piece) * w["thai"]
        elif 0x0E80 <= o <= 0x0EFF:
            total += len(piece) * w["lao"]
        elif 0x1780 <= o <= 0x17FF:
            total += len(piece) * w["khmer"]
        elif 0x1000 <= o <= 0x109F:
            total += len(piece) * w["myanmar"]
        elif 0x0400 <= o <= 0x04FF:
            total += len(piece) * w["cyrillic"]
        elif 0x0370 <= o <= 0x03FF:
            total += len(piece) * w["greek"]
        elif 0x0530 <= o <= 0x058F or 0x10A0 <= o <= 0x10FF:
            total += len(piece) * w["arm_geo"]
        elif 0x1200 <= o <= 0x137F:
            total += len(piece) * w["ethiopic"]
        elif 0x1800 <= o <= 0x18AF:
            total += len(piece) * w["mongolian"]
        else:
            total += 1.5
    if punct:
        total += _v2_punct_cost("".join(punct))
    return max(1, int(round(total)))


@runtime_checkable
class TokenizerPort(Protocol):
    """The host-injectable token-counting contract."""

    def count(self, text: str) -> TokenCount:
        """Count tokens in text, with explicit exactness and source."""
        ...


class EstimateV1Tokenizer:
    """Default port: deterministic heuristic estimation, never exact."""

    source = ESTIMATE_V1

    def count(self, text: str) -> TokenCount:
        return TokenCount(value=estimate_tokens(text), exact=False, source=ESTIMATE_V1)


DEFAULT_TOKENIZER: TokenizerPort = EstimateV1Tokenizer()


class EstimateV2Tokenizer:
    """Opt-in port: script- and punctuation-aware heuristic, never exact."""

    def __init__(self, profile: str = "balanced") -> None:
        if profile not in _V2_SCRIPT_WEIGHTS:
            raise ValueError(
                f"unknown estimate:v2 profile {profile!r} "
                f"(expected one of {', '.join(sorted(_V2_SCRIPT_WEIGHTS))})"
            )
        self.profile = profile
        self.source = ESTIMATE_V2 if profile == "balanced" else f"{ESTIMATE_V2}:{profile}"

    def count(self, text: str) -> TokenCount:
        return TokenCount(
            value=estimate_tokens_v2(text, profile=self.profile),
            exact=False,
            source=self.source,
        )
