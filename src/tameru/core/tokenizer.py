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

from typing import Protocol, runtime_checkable

from ..model.records import TokenCount
from .segment import estimate_tokens

ESTIMATE_V1 = "estimate:v1"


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
