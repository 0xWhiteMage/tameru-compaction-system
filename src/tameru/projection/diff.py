"""Earliest-changed-token diff (C11, WP-P1-04).

``diff`` answers one question for the planner: the earliest rendered-token
position at which ``new`` diverges from ``prev``. Declared prefix inputs
(system prompt, tool-schema order, chat-template id, tokenizer id) are
checked first — any change there is a full invalidation at index 0.

Conservative degradation is the contract: without an exact tokenizer, a
verified provider cache-block layout and a token counter, the only honest
answer is index 0. With all three, the index is floored to the target's
cache-block boundary so reusable-prefix accounting never overstates.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ..transcript import envelope as _envelope
from .render import Projection

_MESSAGE = _envelope.Message
_PART = _envelope.Part


@dataclass(frozen=True)
class EarliestChange:
    """The earliest divergence: token index, exactness, tokenizer, reason."""

    index: int
    exact: bool
    tokenizer_ref: str
    reason: str


def _part_key(part: _PART) -> tuple[object, ...]:
    """The byte-exact comparison fields — kind/text/authority/media_type/
    call_id plus the opaque digest handle."""
    return (
        part.kind, part.text, part.authority, part.media_type, part.call_id,
        part.opaque.digest if part.opaque is not None else None,
    )


def _message_equal(a: _MESSAGE, b: _MESSAGE) -> bool:
    return (a.role == b.role and len(a.parts) == len(b.parts)
            and all(_part_key(x) == _part_key(y)
                    for x, y in zip(a.parts, b.parts)))


def _first_message_diff(
    prev: tuple[_MESSAGE, ...], new: tuple[_MESSAGE, ...]
) -> int:
    """Index of the first differing message; a pure append reports the
    appended position (``min`` length)."""
    for i, (a, b) in enumerate(zip(prev, new)):
        if not _message_equal(a, b):
            return i
    return min(len(prev), len(new))


def _common_prefix_tokens(
    a: _MESSAGE, b: _MESSAGE, count_tokens: Callable[[str], int]
) -> int:
    """Tokens over the identical leading part-run of one message pair —
    zero when roles differ or the first part already diverges."""
    if a.role != b.role:
        return 0
    total = 0
    for pa, pb in zip(a.parts, b.parts):
        if _part_key(pa) != _part_key(pb):
            break
        total += count_tokens(pa.text or "")
    return total


def diff(
    prev: Projection,
    new: Projection,
    *,
    tokenizer_exact: bool = False,
    tokenizer_ref: str = "estimate:v1",
    verified_cache_blocks: bool = False,
    count_tokens: Callable[[str], int] | None = None,
) -> EarliestChange:
    """Earliest changed rendered token between two projections.

    ``count_tokens`` must be the exact provider tokenizer to claim
    ``exact=True``; ``verified_cache_blocks`` asserts the provider's
    cache-block layout is known. Either missing degrades to index 0.
    """
    pi = prev.prefix_inputs
    ni = new.prefix_inputs
    for field_name, reason in (
        ("chat_template_id", "chat-template-changed"),
        ("tokenizer_id", "tokenizer-changed"),
        ("system_prompt", "system-prompt-changed"),
    ):
        if getattr(pi, field_name) != getattr(ni, field_name):
            return EarliestChange(0, tokenizer_exact, tokenizer_ref, reason)
    if pi.tool_schemas != ni.tool_schemas:
        return EarliestChange(0, tokenizer_exact, tokenizer_ref,
                              "tool-schema-changed")

    if prev.digest == new.digest:
        if (tokenizer_exact and verified_cache_blocks
                and count_tokens is not None):
            total = sum(count_tokens(m.text) for m in new.messages)
            block = max(1, new.target.cache_block_size)
            index = (total // block) * block if block > 1 else total
            return EarliestChange(index, True, tokenizer_ref, "identical")
        return EarliestChange(0, False, tokenizer_ref,
                              "unverified-cache-conservative")

    m_idx = _first_message_diff(prev.messages, new.messages)

    # Conservative degradation: without exact tokenization AND verified
    # provider cache blocks AND a token counter, index 0 is the only
    # honest answer — never an optimistic guess.
    if not (tokenizer_exact and verified_cache_blocks
            and count_tokens is not None):
        return EarliestChange(0, False, tokenizer_ref,
                              "conservative-unverified")

    raw = 0
    for i in range(m_idx):
        raw += count_tokens(prev.messages[i].text)
    if m_idx < len(prev.messages) and m_idx < len(new.messages):
        raw += _common_prefix_tokens(
            prev.messages[m_idx], new.messages[m_idx], count_tokens)
    block = max(1, new.target.cache_block_size)
    aligned = (raw // block) * block
    return EarliestChange(aligned, True, tokenizer_ref,
                          "block-aligned-change")
