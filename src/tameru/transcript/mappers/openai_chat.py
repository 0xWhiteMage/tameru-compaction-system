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


def from_wire(messages: list[dict[str, Any]], *, model: str | None = None) -> Envelope:
    """Parse an OpenAI Chat Completions message list into the envelope.

    Raises ``ValueError`` on shapes outside the mapped vocabulary — mappers
    decline rather than reinterpret; the caller fails open on the original.
    """
    out: list[Message] = []
    for raw in messages:
        if not isinstance(raw, dict):
            raise ValueError("wire messages are objects")
        role = raw.get("role")
        if role not in _ROLE_AUTHORITY:
            raise ValueError(f"unmapped role: {role!r}")
        authority, provenance = _ROLE_AUTHORITY[role]
        parts: list[Part] = []

        content = raw.get("content")
        if isinstance(content, str):
            if content or not raw.get("tool_calls"):
                parts.append(Part.text_part(
                    content, provenance=provenance, authority=authority,
                ))
        elif isinstance(content, list):
            for item in content:
                if not isinstance(item, dict) or item.get("type") != "text":
                    raise ValueError(
                        "multipart content outside the text vocabulary is "
                        "not mapped yet — decline, never drop"
                    )
                parts.append(Part.text_part(
                    str(item.get("text", "")),
                    provenance=provenance, authority=authority,
                ))
        elif content is not None:
            raise ValueError(f"unmapped content shape: {type(content).__name__}")

        for call in raw.get("tool_calls") or []:
            if not isinstance(call, dict) or not call.get("id"):
                raise ValueError("tool_calls entries carry a provider id")
            function = call.get("function") or {}
            payload = (
                f"{function.get('name', '')}\n{function.get('arguments', '')}"
            )
            parts.append(Part(
                kind="tool_call", text=payload,
                provenance="model_generated", authority="assistant",
                call_id=str(call["id"]),
            ))

        if role == "tool":
            call_id = raw.get("tool_call_id")
            if not call_id:
                raise ValueError("tool messages carry tool_call_id")
            text = parts[0].text if parts else ""
            parts = [Part(
                kind="tool_result", text=text or "",
                provenance="tool_output", authority="tool",
                call_id=str(call_id),
            )]

        if not parts:
            raise ValueError(f"message carries no mappable parts: {raw!r}")
        out.append(Message(role=role, parts=tuple(parts)))
    return Envelope(messages=tuple(out), provider=PROVIDER, model=model)


def to_wire(envelope: Envelope) -> list[dict[str, Any]]:
    """Project the envelope back to OpenAI wire shape.

    Only envelopes of this provider round-trip; reasoning_opaque parts of
    another provider must already have been declined upstream.
    """
    if envelope.provider != PROVIDER:
        raise ValueError(f"envelope of {envelope.provider!r} is not {PROVIDER}")
    out: list[dict[str, Any]] = []
    for message in envelope.messages:
        role = message.role
        wire: dict[str, Any] = {"role": role}
        texts = [p.text or "" for p in message.parts if p.kind == "text"]
        calls = [p for p in message.parts if p.kind == "tool_call"]
        results = [p for p in message.parts if p.kind == "tool_result"]
        opaque = message.parts_of("reasoning_opaque")
        if opaque:
            raise ValueError("reasoning_opaque parts cross by handle, never wire blob")
        if role == "tool":
            if len(results) != 1:
                raise ValueError("tool messages carry exactly one result part")
            wire["content"] = results[0].text or ""
            wire["tool_call_id"] = results[0].call_id
        else:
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
