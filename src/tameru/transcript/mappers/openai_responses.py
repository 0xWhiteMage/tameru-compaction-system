"""OpenAI Responses API ``input[]`` wire-shape mapper (C05, WP-P3-04).

``from_wire`` parses the flat Responses item list into the canonical
envelope; ``to_wire`` projects it back to the same flat list. The contract
mirrors ``openai_chat`` and ``anthropic_messages``: round-trip fidelity is
the conformance contract, and anything outside the mapped vocabulary —
unknown item types, roles, or content part types — declines with
``ValueError`` rather than dropping silently.

Item fidelity lives in ``Part.wire_meta``: the source item rides under
``raw_item`` and each content part under ``raw_part``, so provider extras
(``id``, ``status``, ``annotations``…) echo verbatim while canonical fields
(``role``, text, ``call_id``, ``arguments``) stay authoritative — a host
edit to ``part.text`` still reaches the wire. ``reasoning`` and
``compaction`` items are opaque signed payloads: they cross as
digest-addressed ``OpaquePart`` blobs, echoed byte-exact for this provider
and declined across providers or when ``echo_opaque=False``.
"""
from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

from ...foundation.canonical_json import canonical_bytes, canonical_dumps
from ...foundation.digest import sha256_bytes
from ..envelope import Envelope, Message, OpaquePart, Part

PROVIDER = "openai-responses"

# role → (authority ceiling, provenance) — the structural maximum; content
# analysis (C04) may only ever downgrade from here.
_ROLE_AUTHORITY = {
    "system": ("system", "system_generated"),
    "developer": ("developer", "host_injected"),
    "user": ("user", "user_authored"),
    "assistant": ("assistant", "model_generated"),
}

_TEXT_PART_TYPES = ("input_text", "output_text", "text")
_OPAQUE_ITEM_TYPES = ("reasoning", "compaction")
_CONTENT_KINDS = frozenset({"text", "image", "audio"})


def _item_metas(item: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    metas: list[tuple[str, str]] = []
    if "type" in item:
        metas.append(("item_type_explicit", "1"))
    for key in ("id", "status"):
        if key not in item:
            continue
        value = item[key]
        if not isinstance(value, str):
            raise ValueError(f"item {key} values are strings")
        metas.append((f"item_{key}", value))
    return tuple(metas)


def _with_item_fidelity(
    part: Part, item: dict[str, Any], item_metas: tuple[tuple[str, str], ...],
) -> Part:
    return replace(
        part,
        wire_meta=part.wire_meta + item_metas + (("raw_item", canonical_dumps(item)),),
    )


def _content_part_metas(part: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    return (
        ("content_shape", "blocks"),
        ("part_type", str(part["type"])),
        ("raw_part", canonical_dumps(part)),
    )


def _media_part(
    part: dict[str, Any],
    kind: str,
    *,
    provenance: str,
    authority: str,
) -> Part:
    return Part(
        kind=kind,
        text=None,
        provenance=provenance,
        authority=authority,
        digest=sha256_bytes(canonical_bytes(part)),
        wire_meta=_content_part_metas(part),
    )


def _content_parts(
    content: Any,
    *,
    provenance: str,
    authority: str,
) -> list[Part]:
    if isinstance(content, str):
        return [Part.text_part(
            content, provenance=provenance, authority=authority,
            wire_meta=(("content_shape", "str"),),
        )]
    if not isinstance(content, list):
        raise ValueError(f"unmapped message content: {type(content).__name__}")
    parts: list[Part] = []
    for sub in content:
        if not isinstance(sub, dict):
            raise ValueError("content parts are objects")
        sub_type = sub.get("type")
        if sub_type in _TEXT_PART_TYPES:
            text = sub.get("text")
            if not isinstance(text, str):
                raise ValueError("text content parts carry string text")
            parts.append(Part.text_part(
                text,
                provenance=provenance,
                authority=authority,
                wire_meta=_content_part_metas(sub),
            ))
        elif sub_type == "input_image":
            parts.append(_media_part(
                sub, "image", provenance=provenance, authority=authority,
            ))
        elif sub_type == "input_audio":
            parts.append(_media_part(
                sub, "audio", provenance=provenance, authority=authority,
            ))
        else:
            raise ValueError(f"unmapped content part type: {sub_type!r}")
    if not parts:
        raise ValueError("message content is an empty part list")
    return parts


def _message_item(item: dict[str, Any]) -> Message:
    role = item.get("role")
    if not isinstance(role, str) or role not in _ROLE_AUTHORITY:
        raise ValueError(f"unmapped role: {role!r}")
    authority, provenance = _ROLE_AUTHORITY[role]
    item_metas = _item_metas(item)
    parts = _content_parts(
        item.get("content"), provenance=provenance, authority=authority,
    )
    parts[0] = _with_item_fidelity(parts[0], item, item_metas)
    return Message(role=role, parts=tuple(parts))


def _function_call_item(item: dict[str, Any]) -> Message:
    call_id = item.get("call_id")
    name = item.get("name")
    if not isinstance(call_id, str) or not call_id:
        raise ValueError("function_call items carry a non-empty call_id")
    if not isinstance(name, str) or not name or "\n" in name:
        raise ValueError("function_call items carry a single-line name")
    arguments = item.get("arguments")
    if not isinstance(arguments, str):
        raise ValueError("function_call items carry string arguments")
    return Message(role="assistant", parts=(Part(
        kind="tool_call",
        text=f"{name}\n{arguments}",
        provenance="model_generated",
        authority="assistant",
        call_id=call_id,
        wire_meta=_item_metas(item) + (("raw_item", canonical_dumps(item)),),
    ),))


def _function_call_output_item(item: dict[str, Any]) -> Message:
    call_id = item.get("call_id")
    if not isinstance(call_id, str) or not call_id:
        raise ValueError("function_call_output items carry a non-empty call_id")
    output = item.get("output")
    if not isinstance(output, str):
        raise ValueError("function_call_output items carry string output")
    return Message(role="tool", parts=(Part(
        kind="tool_result",
        text=output,
        provenance="tool_output",
        authority="tool",
        call_id=call_id,
        wire_meta=_item_metas(item) + (("raw_item", canonical_dumps(item)),),
    ),))


def _opaque_item(item: dict[str, Any]) -> Message:
    return Message(role="assistant", parts=(Part(
        kind="reasoning_opaque",
        text=None,
        provenance="model_generated",
        authority="assistant",
        opaque=OpaquePart.capture(canonical_bytes(item), provider=PROVIDER),
        wire_meta=_item_metas(item),
    ),))


def from_wire(
    items: list[dict[str, Any]], *, model: str | None = None,
) -> Envelope:
    """Parse an OpenAI Responses ``input[]`` item list into the envelope.

    ``message`` items may omit ``type`` when ``role`` is present; every
    other mapped item requires its explicit ``type``. Raises ``ValueError``
    on shapes outside the mapped vocabulary — mappers decline rather than
    reinterpret; the caller fails open on the original.
    """
    out: list[Message] = []
    pending_calls: list[Part] = []

    def flush_calls() -> None:
        if pending_calls:
            out.append(Message(role="assistant", parts=tuple(pending_calls)))
            pending_calls.clear()

    for item in items:
        if not isinstance(item, dict):
            raise ValueError("wire items are objects")
        item_type = item.get("type")
        if item_type == "function_call":
            # consecutive call items are ONE assistant turn issuing parallel
            # calls — grouping keeps every result inside the tool-turn run
            # that follows the call message (position-bound pairing).
            pending_calls.append(_function_call_item(item).parts[0])
        elif item_type == "message" or (item_type is None and "role" in item):
            flush_calls()
            out.append(_message_item(item))
        elif item_type == "function_call_output":
            flush_calls()
            out.append(_function_call_output_item(item))
        elif item_type in _OPAQUE_ITEM_TYPES:
            flush_calls()
            out.append(_opaque_item(item))
        else:
            raise ValueError(f"unmapped item type: {item_type!r}")
    flush_calls()
    return Envelope(messages=tuple(out), provider=PROVIDER, model=model)


def _json_obj(raw: str) -> dict[str, Any]:
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("stored wire item is not an object")
    return value


def _raw_item(part: Part) -> dict[str, Any] | None:
    raw = part.meta("raw_item")
    if raw is None:
        return None
    return _json_obj(raw)


def _sync_item_scalars(base: dict[str, Any], part: Part) -> None:
    item_id = part.meta("item_id")
    if item_id is not None:
        base["id"] = item_id
    item_status = part.meta("item_status")
    if item_status is not None:
        base["status"] = item_status


def _opaque_wire(part: Part, echo_opaque: bool) -> dict[str, Any]:
    if part.opaque is None:
        raise ValueError("reasoning_opaque parts carry an OpaquePart")
    part.opaque.for_provider(PROVIDER)
    if not echo_opaque:
        raise ValueError("reasoning_opaque echo declined by caller")
    value = json.loads(part.opaque.blob)
    if not isinstance(value, dict):
        raise ValueError("opaque blob is not an item object")
    return value


def _content_part_wire(part: Part, role: str) -> dict[str, Any]:
    if part.kind == "text":
        raw = part.meta("raw_part")
        if raw is not None:
            base = _json_obj(raw)
            base["text"] = part.text or ""
            return base
        part_type = part.meta("part_type") or (
            "output_text" if role == "assistant" else "input_text"
        )
        return {"type": part_type, "text": part.text or ""}
    if part.kind in ("image", "audio"):
        raw = part.meta("raw_part")
        if raw is None:
            raise ValueError("media parts carry their source part")
        return _json_obj(raw)
    raise ValueError(f"part kind {part.kind!r} is not message content")


def _message_wire(message: Message) -> dict[str, Any]:
    role = message.role
    if role not in _ROLE_AUTHORITY:
        raise ValueError(f"unmapped role: {role!r}")
    first = message.parts[0]
    base = _raw_item(first)
    if base is None:
        base = {"role": role}
    base["role"] = role
    if first.meta("item_type_explicit") == "1":
        base["type"] = "message"
    else:
        base.pop("type", None)
    _sync_item_scalars(base, first)
    lone_text = (
        len(message.parts) == 1
        and message.parts[0].kind == "text"
        and message.parts[0].meta("content_shape") != "blocks"
    )
    if lone_text:
        base["content"] = message.parts[0].text or ""
    else:
        base["content"] = [
            _content_part_wire(part, role) for part in message.parts
        ]
    return base


def _call_wire(part: Part, item_type: str) -> dict[str, Any]:
    base = _raw_item(part)
    if base is None:
        base = {"type": item_type}
    base["type"] = item_type
    base["call_id"] = part.call_id
    _sync_item_scalars(base, part)
    return base


def _function_call_wire(part: Part) -> dict[str, Any]:
    base = _call_wire(part, "function_call")
    name, _sep, arguments = (part.text or "").partition("\n")
    base["name"] = name
    base["arguments"] = arguments
    return base


def _function_call_output_wire(part: Part) -> dict[str, Any]:
    base = _call_wire(part, "function_call_output")
    base["output"] = part.text or ""
    return base


def to_wire(envelope: Envelope, *, echo_opaque: bool = True) -> list[dict[str, Any]]:
    """Project the envelope back to Responses ``input[]`` item shape.

    Each envelope message maps to one ``message`` item, or — when it holds
    only call/result/opaque parts — to one item per part. Families never
    mix inside a message; anything unrepresentable declines.
    """
    if envelope.provider != PROVIDER:
        raise ValueError(f"envelope of {envelope.provider!r} is not {PROVIDER}")
    out: list[dict[str, Any]] = []
    for message in envelope.messages:
        kinds = {part.kind for part in message.parts}
        if kinds <= _CONTENT_KINDS:
            out.append(_message_wire(message))
        elif kinds == {"tool_call"}:
            out.extend(_function_call_wire(part) for part in message.parts)
        elif kinds == {"tool_result"}:
            out.extend(_function_call_output_wire(part) for part in message.parts)
        elif kinds == {"reasoning_opaque"}:
            out.extend(_opaque_wire(part, echo_opaque) for part in message.parts)
        else:
            raise ValueError(
                f"message mixes item families {sorted(kinds)!r} — decline"
            )
    return out
