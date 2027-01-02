"""Anthropic Messages API wire-shape mapper (C05, WP-P3-04).

``from_wire`` parses the ``messages`` array (plus the top-level ``system``
parameter) into the canonical envelope; ``to_wire`` projects it back. The
contract mirrors ``openai_chat``: round-trip fidelity is the conformance
contract, and anything outside the mapped vocabulary — unknown roles, block
types, or content shapes — declines with ``ValueError`` rather than dropping
silently.

Block fidelity lives in ``Part.wire_meta``: every mapped block carries its
canonical JSON under ``raw_block`` so provider extras (``cache_control``,
``citations``, ``caller``…) echo verbatim, while the canonical fields
(``text``, ``call_id``, tool payloads) stay authoritative — a host edit to
``part.text`` still reaches the wire. Images inside a ``tool_result`` stay
in its stored content and are bound by the part's ``digest``; ``part.text``
covers only the text blocks. ``thinking`` and ``redacted_thinking``
blocks are reasoning: they cross as digest-addressed ``OpaquePart`` blobs,
echoed byte-exact for the same provider and declined across providers or
when ``echo_opaque=False``.
"""
from __future__ import annotations

import json
from typing import Any

from ...foundation.canonical_json import canonical_bytes, canonical_dumps
from ...foundation.digest import sha256_bytes
from ..envelope import Envelope, Message, OpaquePart, Part

PROVIDER = "anthropic-messages"

# role → (authority ceiling, provenance) — the structural maximum; content
# analysis (C04) may only ever downgrade from here.
_ROLE_AUTHORITY = {
    "user": ("user", "user_authored"),
    "assistant": ("assistant", "model_generated"),
}

_OPAQUE_BLOCK_TYPES = ("thinking", "redacted_thinking")


def _canonical(value: Any) -> str:
    return canonical_dumps(value)


def _block_metas(block: dict[str, Any], *extra: tuple[str, str]) -> tuple[tuple[str, str], ...]:
    return (("raw_block", canonical_bytes(block).decode("utf-8")),) + extra


def _cache_meta(block: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    if "cache_control" not in block:
        return ()
    return (("cache_control", canonical_dumps(block["cache_control"])),)


def _system_parts(system: str | list[dict[str, Any]] | None) -> list[Part]:
    if system is None:
        return []
    if isinstance(system, str):
        return [Part.text_part(
            system,
            provenance="system_generated",
            authority="system",
            wire_meta=(("system_shape", "str"),),
        )]
    if isinstance(system, list):
        parts: list[Part] = []
        for block in system:
            if not isinstance(block, dict) or block.get("type") != "text":
                raise ValueError("system blocks are text objects")
            text = block.get("text")
            if not isinstance(text, str):
                raise ValueError("system text blocks carry string text")
            parts.append(Part.text_part(
                text,
                provenance="system_generated",
                authority="system",
                wire_meta=_block_metas(
                    block, ("system_shape", "list"), *_cache_meta(block),
                ),
            ))
        return parts
    raise ValueError("system is a string or a list of text blocks")


def _text_block_part(
    block: dict[str, Any], *, provenance: str, authority: str,
) -> Part:
    text = block.get("text")
    if not isinstance(text, str):
        raise ValueError("text blocks carry string text")
    return Part.text_part(
        text,
        provenance=provenance,
        authority=authority,
        wire_meta=_block_metas(block, ("content_shape", "blocks"), *_cache_meta(block)),
    )


def _opaque_block_part(block: dict[str, Any]) -> Part:
    return Part(
        kind="reasoning_opaque",
        text=None,
        provenance="model_generated",
        authority="assistant",
        opaque=OpaquePart.capture(canonical_bytes(block), provider=PROVIDER),
    )


def _tool_use_part(block: dict[str, Any]) -> Part:
    call_id = block.get("id")
    name = block.get("name")
    if not isinstance(call_id, str) or not call_id:
        raise ValueError("tool_use blocks carry a non-empty string id")
    if not isinstance(name, str) or not name or "\n" in name:
        raise ValueError("tool_use blocks carry a single-line string name")
    input_missing = "input" not in block
    payload = canonical_dumps(block.get("input"))
    extra: list[tuple[str, str]] = [("content_shape", "blocks")]
    if input_missing:
        extra.append(("input_missing", "1"))
    extra.extend(_cache_meta(block))
    return Part(
        kind="tool_call",
        text=f"{name}\n{payload}",
        provenance="model_generated",
        authority="assistant",
        call_id=call_id,
        wire_meta=_block_metas(block, *extra),
    )


def _result_text(content: list[Any]) -> str:
    """The text a block-list ``tool_result`` exposes as ``part.text``."""
    return "".join(sub["text"] for sub in content if sub["type"] == "text")


def _tool_result_part(block: dict[str, Any]) -> Part:
    call_id = block.get("tool_use_id")
    if not isinstance(call_id, str) or not call_id:
        raise ValueError("tool_result blocks carry a non-empty tool_use_id")
    content = block.get("content")
    result_shape = "absent"
    result_json: str | None = None
    digest: str | None = None
    if "content" not in block:
        text = ""
    elif content is None:
        result_shape = "null"
        text = ""
    elif isinstance(content, str):
        result_shape = "str"
        text = content
    elif isinstance(content, list):
        images: list[dict[str, Any]] = []
        for sub in content:
            sub_type = sub.get("type") if isinstance(sub, dict) else None
            if sub_type == "text":
                if not isinstance(sub.get("text"), str):
                    raise ValueError("tool_result text blocks carry string text")
            elif sub_type == "image":
                if not isinstance(sub.get("source"), dict):
                    raise ValueError("image blocks carry a source object")
                images.append(sub)
            else:
                raise ValueError(
                    f"unmapped tool_result content block type: {sub_type!r}"
                )
        result_shape = "blocks"
        result_json = canonical_dumps(content)
        text = _result_text(content)
        if images:
            digest = sha256_bytes(canonical_bytes(images))
    else:
        raise ValueError(
            f"unmapped tool_result content: {type(content).__name__}"
        )
    extra: list[tuple[str, str]] = [("result_content_shape", result_shape)]
    if result_json is not None:
        extra.append(("result_content_json", result_json))
    if "is_error" in block:
        extra.append(("is_error", canonical_dumps(block["is_error"])))
    extra.extend(_cache_meta(block))
    return Part(
        kind="tool_result",
        text=text,
        provenance="tool_output",
        authority="tool",
        digest=digest,
        call_id=call_id,
        wire_meta=_block_metas(block, *extra),
    )


def _image_part(
    block: dict[str, Any], *, provenance: str, authority: str,
) -> Part:
    source = block.get("source")
    if not isinstance(source, dict):
        raise ValueError("image blocks carry a source object")
    raw = canonical_bytes(block)
    media_type = source.get("media_type")
    return Part(
        kind="image",
        text=None,
        provenance=provenance,
        authority=authority,
        media_type=media_type if isinstance(media_type, str) else None,
        digest=sha256_bytes(raw),
        wire_meta=_block_metas(block, ("content_shape", "blocks"), *_cache_meta(block)),
    )


def _block_part(
    block: Any, *, provenance: str, authority: str,
) -> Part:
    if not isinstance(block, dict):
        raise ValueError("content blocks are objects")
    block_type = block.get("type")
    if block_type == "text":
        return _text_block_part(block, provenance=provenance, authority=authority)
    if block_type in _OPAQUE_BLOCK_TYPES:
        return _opaque_block_part(block)
    if block_type == "tool_use":
        return _tool_use_part(block)
    if block_type == "tool_result":
        return _tool_result_part(block)
    if block_type == "image":
        return _image_part(block, provenance=provenance, authority=authority)
    raise ValueError(f"unmapped block type: {block_type!r}")


def _content_parts(content: Any, *, provenance: str, authority: str) -> list[Part]:
    if isinstance(content, str):
        return [Part.text_part(
            content,
            provenance=provenance,
            authority=authority,
            wire_meta=(("content_shape", "str"),),
        )]
    if not isinstance(content, list):
        raise ValueError(f"unmapped content shape: {type(content).__name__}")
    parts = [
        _block_part(block, provenance=provenance, authority=authority)
        for block in content
    ]
    if not parts:
        raise ValueError("message content is an empty block list")
    return parts


def from_wire(
    messages: list[dict[str, Any]],
    *,
    system: str | list[dict[str, Any]] | None = None,
    model: str | None = None,
) -> Envelope:
    """Parse an Anthropic Messages request into the envelope.

    ``system`` accepts the API's string or text-block-list forms; the
    resulting system message always leads the transcript. Raises
    ``ValueError`` on shapes outside the mapped vocabulary — mappers decline
    rather than reinterpret; the caller fails open on the original.
    """
    out: list[Message] = []
    system_message = _system_parts(system)
    if system_message:
        out.append(Message(role="system", parts=tuple(system_message)))
    for raw in messages:
        if not isinstance(raw, dict):
            raise ValueError("wire messages are objects")
        role = raw.get("role")
        if not isinstance(role, str) or role not in _ROLE_AUTHORITY:
            raise ValueError(f"unmapped role: {role!r}")
        authority, provenance = _ROLE_AUTHORITY[role]
        parts = _content_parts(
            raw.get("content"), provenance=provenance, authority=authority,
        )
        out.append(Message(role=role, parts=tuple(parts)))
    return Envelope(messages=tuple(out), provider=PROVIDER, model=model)


def _json_obj(raw: str) -> dict[str, Any]:
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("stored wire block is not an object")
    return value


def _base_block(part: Part, block_type: str) -> dict[str, Any]:
    raw = part.meta("raw_block")
    if raw is None:
        return {"type": block_type}
    base = _json_obj(raw)
    base.setdefault("type", block_type)
    return base


def _apply_meta_fields(base: dict[str, Any], part: Part) -> None:
    for key in ("cache_control", "is_error"):
        stored = part.meta(key)
        if stored is not None and key not in base:
            base[key] = json.loads(stored)


def _opaque_wire(part: Part, echo_opaque: bool) -> dict[str, Any]:
    if part.opaque is None:
        raise ValueError("reasoning_opaque parts carry an OpaquePart")
    part.opaque.for_provider(PROVIDER)
    if not echo_opaque:
        raise ValueError("reasoning_opaque echo declined by caller")
    value = json.loads(part.opaque.blob)
    if not isinstance(value, dict):
        raise ValueError("opaque blob is not a block object")
    return value


def _result_blocks_wire(part: Part) -> list[dict[str, Any]]:
    """Stored ``tool_result`` blocks with the current ``part.text`` applied.

    Unedited text echoes the stored blocks. An edit cannot be attributed to
    individual blocks, so it lands in the first text block and the others are
    dropped; images keep their order. The last text ``cache_control`` is kept
    so the edit does not lose a cache breakpoint. Empty text emits no text
    block because the API rejects one.
    """
    stored = part.meta("result_content_json")
    if stored is None:
        raise ValueError("block-list tool_result lost its content")
    content = json.loads(stored)
    if not isinstance(content, list):
        raise ValueError("tool_result content is not a block list")
    if part.text == _result_text(content):
        return content
    text_blocks = [sub for sub in content if sub["type"] == "text"]
    merged: dict[str, Any] = {"type": "text"}
    if text_blocks:
        merged.update(text_blocks[0])
    merged["text"] = part.text
    for sub in text_blocks:
        if "cache_control" in sub:
            merged["cache_control"] = sub["cache_control"]
    position = content.index(text_blocks[0]) if text_blocks else 0
    out = [sub for sub in content if sub["type"] != "text"]
    if part.text:
        # Only images precede the first text block, so its index still holds.
        out.insert(position, merged)
    return out


def _block_wire(part: Part, echo_opaque: bool) -> dict[str, Any]:
    kind = part.kind
    if kind == "text":
        base = _base_block(part, "text")
        base["text"] = part.text or ""
        _apply_meta_fields(base, part)
        return base
    if kind == "reasoning_opaque":
        return _opaque_wire(part, echo_opaque)
    if kind == "tool_call":
        base = _base_block(part, "tool_use")
        base["id"] = part.call_id
        name, _sep, payload = (part.text or "").partition("\n")
        base["name"] = name
        if part.meta("input_missing") == "1":
            base.pop("input", None)
        else:
            base["input"] = json.loads(payload)
        _apply_meta_fields(base, part)
        return base
    if kind == "tool_result":
        base = _base_block(part, "tool_result")
        base["tool_use_id"] = part.call_id
        shape = part.meta("result_content_shape")
        if shape == "str":
            base["content"] = part.text or ""
        elif shape == "blocks":
            base["content"] = _result_blocks_wire(part)
        elif shape == "absent":
            base.pop("content", None)
        elif shape == "null":
            base["content"] = None
        else:
            base["content"] = part.text or ""
        _apply_meta_fields(base, part)
        return base
    if kind == "image":
        raw = part.meta("raw_block")
        if raw is None:
            raise ValueError("image parts carry their source block")
        return _json_obj(raw)
    raise ValueError(f"part kind {kind!r} has no anthropic-messages block")


def _system_wire(message: Message, echo_opaque: bool) -> Any:
    for part in message.parts:
        if part.kind != "text":
            raise ValueError("system messages carry text parts only")
    if all(part.meta("system_shape") == "str" for part in message.parts):
        return "".join(part.text or "" for part in message.parts)
    return [_block_wire(part, echo_opaque) for part in message.parts]


def _content_wire(parts: tuple[Part, ...], echo_opaque: bool) -> Any:
    # multipart structure is preserved: several parts — or one part that
    # arrived inside a block list — emit the list shape; a lone string
    # content part emits a bare string.
    if (
        len(parts) == 1
        and parts[0].kind == "text"
        and parts[0].meta("content_shape") != "blocks"
    ):
        return parts[0].text or ""
    return [_block_wire(part, echo_opaque) for part in parts]


def to_wire(envelope: Envelope, *, echo_opaque: bool = True) -> dict[str, Any]:
    """Project the envelope back to Anthropic Messages request shape.

    ``reasoning_opaque`` parts echo their captured block only for this
    provider and only when ``echo_opaque`` is set; anything else declines.
    """
    if envelope.provider != PROVIDER:
        raise ValueError(f"envelope of {envelope.provider!r} is not {PROVIDER}")
    pending = list(envelope.messages)
    system_value: Any = None
    if pending and pending[0].role == "system":
        system_value = _system_wire(pending[0], echo_opaque)
        pending = pending[1:]
    wire_messages: list[dict[str, Any]] = []
    for message in pending:
        if message.role == "system":
            raise ValueError("system messages lead the transcript only")
        if message.role not in _ROLE_AUTHORITY:
            raise ValueError(f"unmapped role: {message.role!r}")
        wire_messages.append({
            "role": message.role,
            "content": _content_wire(message.parts, echo_opaque),
        })
    out: dict[str, Any] = {"messages": wire_messages}
    if system_value is not None:
        out["system"] = system_value
    return out
