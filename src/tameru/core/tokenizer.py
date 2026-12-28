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
# _-./:@+ are split into sub-tokens, digits count in short runs, and
# Arabic/Indic/Cyrillic/Greek/Hangul are priced above one unit per whole word.
_V2_PIECE_RE = re.compile(
    r"[\u4e00-\u9fff\u3400-\u4dbf\uf900-\ufaff]"           # Han (~1.3 tok/char, priced below)
    r"|[\u3040-\u30ff]+"                                    # Kana run
    r"|[\uac00-\ud7af]+"                                    # Hangul run
    r"|[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff]+"          # Arabic run
    r"|[\u0590-\u05ff]+"                                    # Hebrew run
    r"|[\u0900-\u0d7f]+"                                    # Indic run
    r"|[\u0e00-\u0e7f]+"                                    # Thai run
    r"|[\u0400-\u04ff]+"                                    # Cyrillic run
    r"|[\u0370-\u03ff]+"                                    # Greek run
    r"|[A-Za-z]+"                                           # ASCII word piece
    r"|\d+"                                                 # digit run
    r"|[^\s]"                                               # single punctuation/symbol
)


def estimate_tokens_v2(text: str) -> int:
    """Opt-in deterministic heuristic closer to modern BPE token counts.

    Pure stdlib, O(n), never exact. Leaves ``estimate:v1`` unchanged so
    existing golden corpora and benchmarks stay byte-identical.
    """
    if not text:
        return 0
    total = 0.0
    punct_run = 0
    prev_end = -1
    for m in _V2_PIECE_RE.finditer(text):
        piece = m.group()
        start = m.start()
        ch = piece[0]
        o = ord(ch)
        if len(piece) == 1 and not ch.isalnum() and o < 128:
            # Contiguous ASCII punctuation shares tokens roughly 1 per 2 chars.
            if start == prev_end:
                punct_run += 1
            else:
                if punct_run:
                    total += math.ceil(punct_run / 2.0)
                punct_run = 1
            prev_end = m.end()
            continue
        if punct_run:
            total += math.ceil(punct_run / 2.0)
            punct_run = 0
        prev_end = m.end()
        if o < 128:
            if ch.isdigit():
                total += math.ceil(len(piece) / 3.0)
            else:
                # Short/common words are ~1 tok; long camel/hex runs split ~4 chars/tok.
                total += 1.0 if len(piece) <= 6 else (1.0 + (len(piece) - 6) / 4.0)
        elif 0x4E00 <= o <= 0x9FFF or 0x3400 <= o <= 0x4DBF or 0xF900 <= o <= 0xFAFF:
            total += 1.25
        elif 0x3040 <= o <= 0x30FF:
            total += len(piece) * 0.9
        elif 0xAC00 <= o <= 0xD7AF:
            total += len(piece) * 1.1
        elif 0x0600 <= o <= 0x08FF or 0x0590 <= o <= 0x05FF:
            total += len(piece) * 0.55
        elif 0x0900 <= o <= 0x0DFF:
            total += len(piece) * 0.75
        elif 0x0400 <= o <= 0x04FF or 0x0370 <= o <= 0x03FF:
            total += max(1.0, len(piece) / 2.5)
        else:
            total += 1.5
    if punct_run:
        total += math.ceil(punct_run / 2.0)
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

    source = ESTIMATE_V2

    def count(self, text: str) -> TokenCount:
        return TokenCount(value=estimate_tokens_v2(text), exact=False, source=ESTIMATE_V2)
