"""Earliest-changed-token diff (C11, WP-P1-04).

``diff`` answers one question for the planner: the earliest rendered-token
position at which ``new`` diverges from ``prev``. Declared prefix inputs
(system prompt, tool-schema order, chat-template id, tokenizer id) are
checked first — any change there is a full invalidation at index 0.

Token coordinates are only ever provider-rendered ones. Pass
``provider_tokens`` — the ``(prev, new)`` token-id streams produced by the
provider's own template and tokenizer — and the index is the exact first
differing stream position. A host that already knows its verified reusable
prefix can instead pass ``verified_common_prefix``; the index is then that
vouched lower bound, reported with ``exact=False`` because the true first
change may lie later. The index is never block-floored here: rounding down
to complete cache blocks is the consumer's job (``reusable_prefix``), which
holds the verified ``cache_block_size`` — flooring on an unverified block
size could claim reusable tokens no complete provider block covers.
Without either input, the only honest answer is index 0:
independently counting text fragments is never exact because it omits
template framing, roles, tool structure, non-text parts and tokenizer
merges across part boundaries.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .render import Projection


@dataclass(frozen=True)
class EarliestChange:
    """The earliest divergence: token index, exactness, tokenizer, reason.

    ``index`` is the first rendered-token position known to differ (or the
    verified common-prefix bound). It is NOT floored to a cache-block
    boundary — consumers round down with their own verified block size.
    ``exact`` is True only when the position is proven by comparing the
    full provider token streams or by a declared prefix-input change.
    """

    index: int
    exact: bool
    tokenizer_ref: str
    reason: str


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
    ``exact=True``. The streams are always compared positionally: a
    matching projection digest does NOT prove matching tokens (the digest
    excludes provider and model identity), so equal digests with diverging
    streams still report the real first difference. ``verified_common_prefix``
    is a provider-vouched count of leading tokens known identical; it is a
    lower bound, so it yields ``exact=False``. ``provider_tokens`` takes
    precedence when both are supplied. With neither, the result is the
    conservative index 0.
    """
    if verified_common_prefix is not None and (
            isinstance(verified_common_prefix, bool)
            or not isinstance(verified_common_prefix, int)
            or verified_common_prefix < 0):
        raise ValueError("verified_common_prefix must be a non-negative int")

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
        first = _first_token_diff(prev_stream, new_stream)
        if first == len(new_stream) == len(prev_stream):
            # the projections differ only in fields the provider never
            # renders — every rendered token is reusable
            return EarliestChange(
                first, True, tokenizer_ref, "provider-tokens-identical")
        return EarliestChange(
            first, True, tokenizer_ref, "provider-token-diff")

    if verified_common_prefix is not None:
        return EarliestChange(
            verified_common_prefix, False, tokenizer_ref,
            "provider-verified-prefix")

    if prev.digest == new.digest:
        return EarliestChange(0, False, tokenizer_ref,
                              "unverified-cache-conservative")
    return EarliestChange(0, False, tokenizer_ref,
                          "conservative-unverified")
