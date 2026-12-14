"""Earliest-changed-token diff (C11, WP-P1-04).

``diff`` answers one question for the planner: the earliest rendered-token
position at which ``new`` diverges from ``prev``. Declared prefix inputs
(system prompt, tool-schema order, chat-template id, tokenizer id) are
checked first — any change there is a full invalidation at index 0.

Token coordinates are only ever provider-rendered ones. Pass
``provider_tokens`` — the ``(prev, new)`` token-id streams produced by the
provider's own template and tokenizer — and the index is the first
differing stream position floored to the target's cache-block boundary.
A host that already knows its verified reusable prefix can instead pass
``verified_common_prefix``; the floored boundary is returned as a
conservative lower bound on the first change. Without either, the only
honest answer is index 0: independently counting text fragments is never
exact because it omits template framing, roles, tool structure, non-text
parts and tokenizer merges across part boundaries.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .render import Projection


@dataclass(frozen=True)
class EarliestChange:
    """The earliest divergence: token index, exactness, tokenizer, reason."""

    index: int
    exact: bool
    tokenizer_ref: str
    reason: str


def _aligned(index: int, block_size: int) -> int:
    block = max(1, block_size)
    return (index // block) * block


def _first_token_diff(a: Sequence[int], b: Sequence[int]) -> int:
    """First stream position where the sequences diverge — the common
    prefix length when one is a prefix of the other."""
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))


def diff(
    prev: Projection,
    new: Projection,
    *,
    tokenizer_ref: str = "estimate:v1",
    provider_tokens: tuple[Sequence[int], Sequence[int]] | None = None,
    verified_common_prefix: int | None = None,
) -> EarliestChange:
    """Earliest changed rendered token between two projections.

    ``provider_tokens`` carries the provider-formatted token-id streams for
    ``prev`` and ``new`` — the only evidence exact enough for
    ``exact=True``. ``verified_common_prefix`` is a provider-vouched count
    of leading tokens known identical; it yields a conservative floored
    bound. ``provider_tokens`` takes precedence when both are supplied.
    With neither, the result is the conservative index 0.
    """
    if verified_common_prefix is not None and verified_common_prefix < 0:
        raise ValueError("verified_common_prefix must be non-negative")

    pi = prev.prefix_inputs
    ni = new.prefix_inputs
    for field_name, reason in (
        ("chat_template_id", "chat-template-changed"),
        ("tokenizer_id", "tokenizer-changed"),
        ("system_prompt", "system-prompt-changed"),
    ):
        if getattr(pi, field_name) != getattr(ni, field_name):
            return EarliestChange(0, True, tokenizer_ref, reason)
    if pi.tool_schemas != ni.tool_schemas:
        return EarliestChange(0, True, tokenizer_ref,
                              "tool-schema-changed")

    if provider_tokens is not None:
        prev_stream, new_stream = provider_tokens
        if prev.digest == new.digest:
            return EarliestChange(
                _aligned(len(new_stream), new.target.cache_block_size),
                True, tokenizer_ref, "identical")
        first = _first_token_diff(prev_stream, new_stream)
        if first == len(new_stream) == len(prev_stream):
            # the projections differ only in fields the provider never
            # renders — every rendered token is reusable
            return EarliestChange(
                _aligned(len(new_stream), new.target.cache_block_size),
                True, tokenizer_ref, "provider-tokens-identical")
        return EarliestChange(
            _aligned(first, new.target.cache_block_size),
            True, tokenizer_ref, "provider-token-diff")

    if verified_common_prefix is not None:
        return EarliestChange(
            _aligned(verified_common_prefix, new.target.cache_block_size),
            True, tokenizer_ref, "provider-verified-prefix")

    if prev.digest == new.digest:
        return EarliestChange(0, False, tokenizer_ref,
                              "unverified-cache-conservative")
    return EarliestChange(0, False, tokenizer_ref,
                          "conservative-unverified")
