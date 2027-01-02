"""Cache-state model (WP-P0-06, KV09): reusable-prefix upper bounds.

Reusable prefix = verified complete matching blocks only, rounded DOWN to
the block boundary. Any identity mismatch — model, adapter, scope, template,
modality, positions, codec — gates reuse to ZERO. These are upper bounds,
never observed hits; ``unknown`` is a first-class state, never silently
zero and never silently full-confidence (ADT03).
"""
from __future__ import annotations

from dataclasses import dataclass

CACHE_STATES = ("warm", "cold", "partial", "unknown")


@dataclass(frozen=True)
class CacheIdentity:
    """The identity tuple a reusable prefix must match exactly."""

    model_ref: str
    backend_ref: str
    template_ref: str
    adapter_ref: str = ""
    scope: str = ""
    modality: str = "text"
    codec: str = ""
    tokenizer_ref: str = ""

    def matches(self, other: "CacheIdentity") -> bool:
        return self == other


@dataclass(frozen=True)
class PrefixReuse:
    """Upper-bound reusable prefix: eligible/matched/unmatched token counts."""

    state: str  # one of CACHE_STATES
    eligible_tokens: int
    unmatched_tokens: int
    verified: bool  # False when the value is an estimate, not a verified match


def reusable_prefix(
    *,
    total_tokens: int,
    earliest_changed_token: int,
    cache_block_size: int,
    identity_matches: bool,
    exact: bool = True,
) -> PrefixReuse:
    """KV09 rounding: complete matching blocks before the edit, floor-aligned.

    ``earliest_changed_token`` is the single-count rewrite position. Edit at
    position 0 means nothing is reusable; identity mismatch gates everything
    to zero.  ``exact`` propagates ``EarliestChange.exact`` into
    ``PrefixReuse.verified`` so non-exact estimates are never mislabelled as
    verified token-stream matches.
    """
    if earliest_changed_token < 0 or total_tokens < 0:
        raise ValueError("token counts must be non-negative")
    if cache_block_size <= 0:
        raise ValueError("block size must be positive")
    if not isinstance(exact, bool):
        raise ValueError("exact must be a bool")
    if not identity_matches:
        return PrefixReuse(state="cold", eligible_tokens=0,
                           unmatched_tokens=total_tokens, verified=True)
    edit = min(earliest_changed_token, total_tokens)
    eligible = (edit // cache_block_size) * cache_block_size
    unmatched = total_tokens - eligible
    if eligible == 0:
        state = "cold"
    elif unmatched == 0:
        state = "warm"
    else:
        state = "partial"
    return PrefixReuse(state=state, eligible_tokens=eligible,
                       unmatched_tokens=unmatched, verified=exact)


def unknown_prefix(total_tokens: int) -> PrefixReuse:
    """ADT03: unknown is first-class — never silent zero, never silent full.

    Conservatively reports zero reusable tokens while carrying the unknown
    state so cost accounting degrades rather than fabricates confidence.
    """
    return PrefixReuse(state="unknown", eligible_tokens=0,
                       unmatched_tokens=total_tokens, verified=False)
