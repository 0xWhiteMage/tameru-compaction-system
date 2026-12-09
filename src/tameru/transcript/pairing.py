"""Tool-call/result pairing (C05, WP-P1-00).

Every tool call carries a provider-assigned id; its result echoes that id.
Pairing is the structural invariant the envelope preserves through every
transform: a result without its call (or a call forever without its result)
is how dangling half-operations confuse a model into re-issuing or assuming
completion.

Parallel calls are first-class: one assistant turn may issue several calls,
and their results may arrive in any order across subsequent tool turns —
pairing is by id, never by position.

Malformed structure fails open: ``pair`` never raises on transcript shape,
it reports. Mappers consult the report and return the input unchanged when
the structure is not viable, because a guess-repaired transcript teaches the
model a history that never happened.
"""
from __future__ import annotations

from dataclasses import dataclass

from .envelope import Envelope, Message


@dataclass(frozen=True)
class ToolCallRef:
    """One tool call or result occurrence located in the transcript."""

    call_id: str
    message_index: int
    part_index: int


@dataclass(frozen=True)
class PairingReport:
    """The structural verdict over one envelope."""

    pairs: tuple[tuple[ToolCallRef, ToolCallRef], ...]
    calls_without_result: tuple[ToolCallRef, ...]
    results_without_call: tuple[ToolCallRef, ...]
    duplicate_call_ids: tuple[str, ...]

    @property
    def well_formed(self) -> bool:
        """Structural viability: no orphans except trailing open calls.

        A call whose result has not arrived yet is legitimate mid-turn (the
        transcript is a prefix of a live session); a result with no call, or
        a duplicated call id, is corruption and never legitimate.
        """
        return not self.results_without_call and not self.duplicate_call_ids


def _collect(envelope: Envelope, kind: str) -> list[ToolCallRef]:
    refs: list[ToolCallRef] = []
    for mi, message in enumerate(envelope.messages):
        for pi, part in enumerate(message.parts):
            if part.kind != kind:
                continue
            if part.call_id:
                refs.append(
                    ToolCallRef(call_id=part.call_id, message_index=mi, part_index=pi)
                )
    return refs


def pair(envelope: Envelope) -> PairingReport:
    """Pair every tool call with its result by id — order-independent."""
    calls = _collect(envelope, "tool_call")
    results = _collect(envelope, "tool_result")

    seen: set[str] = set()
    duplicates: list[str] = []
    unique_calls: list[ToolCallRef] = []
    for ref in calls:
        if ref.call_id in seen:
            duplicates.append(ref.call_id)
        else:
            seen.add(ref.call_id)
            unique_calls.append(ref)

    result_by_id: dict[str, ToolCallRef] = {}
    orphan_results: list[ToolCallRef] = []
    call_ids = {ref.call_id for ref in unique_calls}
    for ref in results:
        if ref.call_id not in call_ids or ref.call_id in result_by_id:
            orphan_results.append(ref)
        else:
            result_by_id[ref.call_id] = ref

    pairs: list[tuple[ToolCallRef, ToolCallRef]] = []
    open_calls: list[ToolCallRef] = []
    for ref in unique_calls:
        match = result_by_id.get(ref.call_id)
        if match is None:
            open_calls.append(ref)
        else:
            pairs.append((ref, match))

    return PairingReport(
        pairs=tuple(pairs),
        calls_without_result=tuple(open_calls),
        results_without_call=tuple(orphan_results),
        duplicate_call_ids=tuple(duplicates),
    )
