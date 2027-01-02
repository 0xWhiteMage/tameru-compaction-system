"""Tool-call/result pairing (C05, WP-P1-00).

Every tool call carries a provider-assigned id; its result echoes that id.
Pairing is the structural invariant the envelope preserves through every
transform: a result without its call (or a call forever without its result)
is how dangling half-operations confuse a model into re-issuing or assuming
completion.

Parallel calls are first-class: one assistant turn may issue several calls,
and their results may arrive in any order across subsequent tool turns —
pairing matches by id, never by result order. Legitimacy is still
position-bound: a result only counts inside the tool-turn run that follows
its call.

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
    abandoned_calls: tuple[ToolCallRef, ...]
    results_without_call: tuple[ToolCallRef, ...]
    duplicate_call_ids: tuple[str, ...]
    malformed_parts: tuple[ToolCallRef, ...] = ()

    @property
    def well_formed(self) -> bool:
        """Structural viability: no orphans except trailing open calls.

        A call whose result has not arrived yet is legitimate only while it
        sits at the transcript's trailing edge — every later message must
        still be delivering tool results. Once a user, assistant, system or
        developer message continues the conversation, an unanswered call is
        abandoned, not pending, and the structure is corruption. A result
        is legitimate only inside the tool-turn run after its call: one
        that arrives later, or before the call, is an orphan. A result
        with no call, a duplicated call id, or a tool part carrying no
        call id at all is never legitimate.
        """
        return (
            not self.results_without_call
            and not self.duplicate_call_ids
            and not self.abandoned_calls
            and not self.malformed_parts
        )


def _collect(envelope: Envelope, kind: str) -> list[ToolCallRef]:
    refs: list[ToolCallRef] = []
    for mi, message in enumerate(envelope.messages):
        for pi, part in enumerate(message.parts):
            if part.kind != kind:
                continue
            # ``Part`` validation already requires a call id on tool parts;
            # collecting with ``or ""`` keeps ``pair`` total even if a
            # malformed part ever reaches it — the empty id is routed to
            # ``malformed_parts`` below instead of being silently dropped.
            refs.append(
                ToolCallRef(call_id=part.call_id or "", message_index=mi, part_index=pi)
            )
    return refs


def _is_tool_result_turn(message: Message) -> bool:
    """Whether ``message`` delivers tool results without advancing the turn.

    OpenAI Chat and Responses use ``role="tool"``; Anthropic Messages has no
    ``tool`` role and delivers ``tool_result`` blocks inside ``role="user"``.
    A ``role="user"`` message stays inside the tool-result window only when all
    of its parts are ``tool_result`` — any user text or media means the
    conversation moved on.
    """
    if message.role == "tool":
        return True
    return (
        message.role == "user"
        and bool(message.parts)
        and all(part.kind == "tool_result" for part in message.parts)
    )


def _result_within_tool_turn(
    envelope: Envelope, call: ToolCallRef, result: ToolCallRef
) -> bool:
    """A result answers its call only inside the tool-turn run that follows.

    Every message between the call and its result must still be a tool-result
    turn; the first non-tool-result user, assistant, system or developer
    message closes the window, so a later result is an orphan and an earlier
    one precedes its call — neither can answer it.
    """
    if result.message_index <= call.message_index:
        return False
    return all(
        _is_tool_result_turn(message)
        for message in envelope.messages[call.message_index + 1 : result.message_index]
    )


def pair(envelope: Envelope) -> PairingReport:
    """Pair every tool call with its result by id — order-independent."""
    calls = _collect(envelope, "tool_call")
    results = _collect(envelope, "tool_result")

    # A tool part with no call id cannot pair by definition; report it as
    # malformed rather than dropping it silently.
    malformed = tuple(ref for ref in (*calls, *results) if not ref.call_id)
    calls = [ref for ref in calls if ref.call_id]
    results = [ref for ref in results if ref.call_id]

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
        elif _result_within_tool_turn(envelope, ref, match):
            pairs.append((ref, match))
        else:
            # The result sits outside the tool-turn window: it cannot
            # answer this call. The call stays open — the abandonment scan
            # below decides pending vs abandoned — and the result is an
            # orphan: positionally it has no call.
            open_calls.append(ref)
            orphan_results.append(match)

    # Trailing-prefix rule: an open call stays legitimate only while every
    # later message is still a tool-result turn delivering results. The first
    # non-tool-result message after it means the conversation moved on without
    # the result — the call is abandoned, not pending.
    abandoned: list[ToolCallRef] = []
    for ref in open_calls:
        for message in envelope.messages[ref.message_index + 1 :]:
            if not _is_tool_result_turn(message):
                abandoned.append(ref)
                break

    return PairingReport(
        pairs=tuple(pairs),
        calls_without_result=tuple(open_calls),
        abandoned_calls=tuple(abandoned),
        results_without_call=tuple(orphan_results),
        duplicate_call_ids=tuple(duplicates),
        malformed_parts=malformed,
    )
