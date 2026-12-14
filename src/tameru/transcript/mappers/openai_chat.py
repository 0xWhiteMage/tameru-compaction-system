"""OpenAI Chat Completions wire-shape mapper (C05, WP-P1-00).

Direction matters both ways: ``from_wire`` parses the provider message list
into the canonical envelope; ``to_wire`` projects it back. Round-trip byte
identity is the conformance contract — any information the envelope cannot
represent (unknown part types, provider-specific fields outside the mapped
vocabulary) declines the mapping rather than dropping it silently, and the
caller fails open with the original wire shape.

Authority assignment is structural here: roles map to lattice levels, but
per-part authority is a host decision — the mapper assigns the role-derived
ceiling and hosts refine downward, never upward.
"""
from __future__ import annotations

from typing import Any

from ..envelope import Envelope, Message, Part
from ..pairing import pair

PROVIDER = "openai-chat"

# role → (authority ceiling, provenance) — the structural maximum; content
# analysis (C04) may only ever downgrade from here.
_ROLE_AUTHORITY = {
    "system": ("system", "system_generated"),
    "developer": ("developer", "host_injected"),
    "user": ("user", "user_authored"),
    "assistant": ("assistant", "model_generated"),
    "tool": ("tool", "tool_output"),
}

# The exact wire vocabulary this mapper can reproduce byte-for-byte. Any
# other key — ``name``, ``refusal``, ``annotations``, provider extensions —
# declines the whole message rather than being silently dropped.
_MESSAGE_KEYS = {
    "system": frozenset({"role", "content"}),
    "developer": frozenset({"role", "content"}),
    "user": frozenset({"role", "content"}),
    "assistant": frozenset({"role", "content", "tool_calls"}),
    "tool": frozenset({"role", "content", "tool_call_id"}),
}

_TOOL_CALL_KEYS = frozenset({"id", "type", "function"})
_FUNCTION_KEYS = frozenset({"name", "arguments"})
_TEXT_PART_KEYS = frozenset({"type", "text"})


def _mapped_fields(raw: dict[str, Any], allowed: frozenset[str], what: str) -> None:
    extra = sorted(set(raw) - allowed)
    if extra:
        raise ValueError(f"unmapped {what} fields: {extra}")


def _text_parts(content: list[Any], *, provenance: str, authority: str) -> list[Part]:
    # A one-item list is indistinguishable from a plain string on the way
    # back out, so it declines rather than reshape. Every item must be
    # exactly {"type": "text", "text": <str>} — nothing more, nothing less.
    if len(content) < 2:
        raise ValueError(
            "one-item multipart content cannot round-trip — decline"
        )
    parts: list[Part] = []
    for item in content:
        if not isinstance(item, dict):
            raise ValueError("multipart items are objects")
        _mapped_fields(item, _TEXT_PART_KEYS, "multipart item")
        if item.get("type") != "text" or not isinstance(item.get("text"), str):
            raise ValueError(
                "multipart items must be exactly text parts — decline"
            )
        parts.append(Part.text_part(
            item["text"], provenance=provenance, authority=authority,
        ))
    return parts


def _tool_call_parts(calls: Any) -> list[Part]:
    if not isinstance(calls, list) or not calls:
        raise ValueError("tool_calls is a non-empty array")
    parts: list[Part] = []
    for call in calls:
        if not isinstance(call, dict):
            raise ValueError("tool_calls entries are objects")
        _mapped_fields(call, _TOOL_CALL_KEYS, "tool_call")
        if call.get("type") != "function":
            raise ValueError("only function tool calls are mapped")
        if not isinstance(call.get("id"), str) or not call["id"]:
            raise ValueError("tool_calls entries carry a provider id")
        function = call.get("function")
        if not isinstance(function, dict):
            raise ValueError("tool_call function is an object")
        _mapped_fields(function, _FUNCTION_KEYS, "tool_call function")
        name, arguments = function.get("name"), function.get("arguments")
        if not isinstance(name, str) or not isinstance(arguments, str):
            raise ValueError("function name and arguments are strings")
        if "\n" in name:
            raise ValueError("function names cannot contain newlines")
        parts.append(Part(
            kind="tool_call", text=f"{name}\n{arguments}",
            provenance="model_generated", authority="assistant",
            call_id=call["id"],
        ))
    return parts


def from_wire(messages: list[dict[str, Any]], *, model: str | None = None) -> Envelope:
    """Parse an OpenAI Chat Completions message list into the envelope.

    Raises ``ValueError`` on shapes outside the mapped vocabulary — mappers
    decline rather than reinterpret; the caller fails open on the original.
    A transcript whose tool calls do not pair under the trailing-prefix
    rule is declined for the same reason: an orphan or abandoned half-call
    must never enter the canonical envelope.
    """
    out: list[Message] = []
    for raw in messages:
        if not isinstance(raw, dict):
            raise ValueError("wire messages are objects")
        role = raw.get("role")
        if role not in _ROLE_AUTHORITY:
            raise ValueError(f"unmapped role: {role!r}")
        _mapped_fields(raw, _MESSAGE_KEYS[role], "message")
        authority, provenance = _ROLE_AUTHORITY[role]
        parts: list[Part] = []

        # ``content``/``tool_calls`` may be absent or null on the wire (an
        # assistant turn that only calls tools, or a plain reply); null
        # carries no data and is treated as absent. A tool result without
        # string content, or any turn with neither content nor calls,
        # still declines below.
        content = raw.get("content")
        calls = raw.get("tool_calls")

        if role == "tool":
            # Tool results are plain strings; multipart tool content has no
            # exact envelope shape and declines.
            if not isinstance(content, str):
                raise ValueError("tool results are plain strings")
            call_id = raw.get("tool_call_id")
            if not isinstance(call_id, str) or not call_id:
                raise ValueError("tool messages carry tool_call_id")
            parts.append(Part(
                kind="tool_result", text=content,
                provenance="tool_output", authority="tool",
                call_id=call_id,
            ))
        else:
            if isinstance(content, str):
                if content or calls is None:
                    parts.append(Part.text_part(
                        content, provenance=provenance, authority=authority,
                    ))
            elif isinstance(content, list):
                parts.extend(_text_parts(
                    content, provenance=provenance, authority=authority,
                ))
            elif content is not None:
                raise ValueError(f"unmapped content shape: {type(content).__name__}")
            if calls is not None:
                parts.extend(_tool_call_parts(calls))

        if not parts:
            raise ValueError(f"message carries no mappable parts: {raw!r}")
        out.append(Message(role=role, parts=tuple(parts)))

    envelope = Envelope(messages=tuple(out), provider=PROVIDER, model=model)
    report = pair(envelope)
    if not report.well_formed:
        raise ValueError(
            "wire transcript fails tool pairing: "
            f"{len(report.results_without_call)} orphan results, "
            f"{len(report.duplicate_call_ids)} duplicate call ids, "
            f"{len(report.abandoned_calls)} abandoned calls"
        )
    return envelope


def to_wire(envelope: Envelope) -> list[dict[str, Any]]:
    """Project the envelope back to OpenAI wire shape.

    Only envelopes of this provider round-trip; reasoning_opaque parts of
    another provider must already have been declined upstream.
    """
    if envelope.provider != PROVIDER:
        raise ValueError(f"envelope of {envelope.provider!r} is not {PROVIDER}")
    report = pair(envelope)
    if not report.well_formed:
        raise ValueError(
            "envelope fails tool pairing — decline, never emit wire "
            "that from_wire would refuse"
        )
    out: list[dict[str, Any]] = []
    for message in envelope.messages:
        role = message.role
        if role not in _MESSAGE_KEYS:
            raise ValueError(f"unmapped role: {role!r}")
        wire: dict[str, Any] = {"role": role}
        texts = [p.text or "" for p in message.parts if p.kind == "text"]
        calls = [p for p in message.parts if p.kind == "tool_call"]
        results = [p for p in message.parts if p.kind == "tool_result"]
        opaque = message.parts_of("reasoning_opaque")
        if opaque:
            raise ValueError("reasoning_opaque parts cross by handle, never wire blob")
        unmapped = [
            p for p in message.parts
            if p.kind not in ("text", "tool_call", "tool_result")
        ]
        if unmapped:
            raise ValueError(
                f"part kinds {sorted({p.kind for p in unmapped})} have no "
                "wire shape — decline, never drop"
            )
        # Parts must also sit under the role the wire vocabulary allows:
        # results only in tool turns, calls only in assistant turns.
        if role == "tool":
            if len(message.parts) != 1 or len(results) != 1:
                raise ValueError("tool messages carry exactly one result part")
            wire["content"] = results[0].text or ""
            wire["tool_call_id"] = results[0].call_id
        else:
            if results:
                raise ValueError("tool_result parts belong to tool messages")
            if calls and role != "assistant":
                raise ValueError("tool_call parts belong to assistant messages")
            # multipart structure is preserved: several text parts emit the
            # content-list shape they arrived in, a lone part emits a string.
            if len(texts) > 1:
                wire["content"] = [
                    {"type": "text", "text": text} for text in texts
                ]
            else:
                wire["content"] = "".join(texts)
            if calls:
                wire["tool_calls"] = [
                    {
                        "id": part.call_id,
                        "type": "function",
                        "function": {
                            "name": (part.text or "").split("\n", 1)[0],
                            "arguments": (part.text or "").split("\n", 1)[1]
                            if "\n" in (part.text or "") else "",
                        },
                    }
                    for part in calls
                ]
        out.append(wire)
    return out
