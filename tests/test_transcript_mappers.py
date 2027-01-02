"""WP-P3-04 C05 mapper tests: Anthropic Messages + OpenAI Responses.

Pins the versioned conformance vectors as executable contracts plus the
structural invariants vectors cannot express alone: cache_control never
stripped, interleaved reasoning/call ordering, pairing well-formedness and
orphan detection on both providers, opaque echo/decline arms, cross-provider
transfer refusal, and corrupted-blob rejection.
"""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tameru.transcript.envelope import Envelope, Message, OpaquePart, Part
from tameru.transcript.mappers import anthropic_messages, openai_chat, openai_responses
from tameru.transcript.pairing import pair

CONF = Path(__file__).parent.parent / "src/tameru/transcript/conformance"
ANTHROPIC_VECTORS = json.loads(
    (CONF / "anthropic-messages-1.json").read_text(encoding="utf-8")
)
RESPONSES_VECTORS = json.loads(
    (CONF / "openai-responses-1.json").read_text(encoding="utf-8")
)

THINKING_WIRE: dict[str, Any] = {
    "messages": [
        {
            "role": "assistant",
            "content": [
                {"type": "thinking", "thinking": "hmm", "signature": "s1"},
                {"type": "redacted_thinking", "data": "UkVE"},
                {"type": "text", "text": "answer"},
            ],
        },
    ],
}

REASONING_WIRE: list[dict[str, Any]] = [
    {"type": "reasoning", "id": "rs_1", "encrypted_content": "ENC"},
    {"type": "compaction", "encrypted_content": "COMP"},
    {"type": "message", "role": "assistant", "content": "ok"},
]


@pytest.mark.parametrize(
    "vector",
    [v for v in ANTHROPIC_VECTORS["vectors"] if v["kind"] == "roundtrip"],
    ids=lambda v: v["id"],
)
def test_anthropic_conformance_roundtrip(vector: dict) -> None:
    wire = vector["wire"]
    assert anthropic_messages.to_wire(anthropic_messages.from_wire(**wire)) == wire


@pytest.mark.parametrize(
    "vector",
    [v for v in ANTHROPIC_VECTORS["vectors"] if v["kind"] == "decline"],
    ids=lambda v: v["id"],
)
def test_anthropic_conformance_decline(vector: dict) -> None:
    with pytest.raises(ValueError):
        anthropic_messages.from_wire(**vector["wire"])


@pytest.mark.parametrize(
    "vector",
    [v for v in RESPONSES_VECTORS["vectors"] if v["kind"] == "roundtrip"],
    ids=lambda v: v["id"],
)
def test_responses_conformance_roundtrip(vector: dict) -> None:
    wire = vector["wire"]
    assert openai_responses.to_wire(openai_responses.from_wire(wire)) == wire


@pytest.mark.parametrize(
    "vector",
    [v for v in RESPONSES_VECTORS["vectors"] if v["kind"] == "decline"],
    ids=lambda v: v["id"],
)
def test_responses_conformance_decline(vector: dict) -> None:
    with pytest.raises(ValueError):
        openai_responses.from_wire(vector["wire"])


def test_cache_control_never_stripped() -> None:
    ephemeral = {"type": "ephemeral"}
    wire = {
        "system": [
            {"type": "text", "text": "s", "cache_control": ephemeral},
        ],
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": "f",
                        "input": {},
                        "cache_control": ephemeral,
                    },
                ],
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "t1",
                        "content": "r",
                        "cache_control": ephemeral,
                    },
                    {
                        "type": "text",
                        "text": "note",
                        "cache_control": ephemeral,
                    },
                ],
            },
        ],
    }
    out = anthropic_messages.to_wire(anthropic_messages.from_wire(**wire))
    assert out == wire
    assert out["system"][0]["cache_control"] == ephemeral
    assert out["messages"][0]["content"][0]["cache_control"] == ephemeral
    assert out["messages"][1]["content"][0]["cache_control"] == ephemeral
    assert out["messages"][1]["content"][1]["cache_control"] == ephemeral


def test_interleaved_reasoning_and_call_order_preserved() -> None:
    env = anthropic_messages.from_wire(**THINKING_WIRE)
    parts = env.messages[0].parts
    assert [p.kind for p in parts] == [
        "reasoning_opaque", "reasoning_opaque", "text",
    ]
    out = anthropic_messages.to_wire(env)
    assert [b["type"] for b in out["messages"][0]["content"]] == [
        "thinking", "redacted_thinking", "text",
    ]
    assert out["messages"][0]["content"][2]["text"] == "answer"


TOOL_IMAGE: dict[str, Any] = {
    "type": "image",
    "source": {"type": "base64", "media_type": "image/png", "data": "eA=="},
}
EPHEMERAL = {"type": "ephemeral"}


def _tool_result_env(content: list[dict[str, Any]]) -> Envelope:
    return anthropic_messages.from_wire([
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "toolu_1", "name": "shot", "input": {}},
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": content},
        ]},
    ])


def _edited_result_content(content: list[dict[str, Any]], text: str) -> Any:
    env = _tool_result_env(content)
    call, result = env.messages
    edited = replace(result, parts=(replace(result.parts[0], text=text),))
    wire = anthropic_messages.to_wire(replace(env, messages=(call, edited)))
    return wire["messages"][1]["content"][0]["content"]


@pytest.mark.parametrize(("content", "text", "expected"), [
    pytest.param(
        [{"type": "text", "text": "long log"}], "short",
        [{"type": "text", "text": "short"}],
        id="single-block",
    ),
    pytest.param(
        [{"type": "text", "text": "a"},
         {"type": "text", "text": "b", "cache_control": EPHEMERAL}], "short",
        [{"type": "text", "text": "short", "cache_control": EPHEMERAL}],
        id="later-cache-breakpoint-survives",
    ),
    pytest.param(
        [{"type": "text", "text": "a"}, TOOL_IMAGE, {"type": "text", "text": "b"}],
        "short",
        [{"type": "text", "text": "short"}, TOOL_IMAGE],
        id="image-between-text",
    ),
    pytest.param(
        [TOOL_IMAGE, {"type": "text", "text": "caption"}], "short",
        [TOOL_IMAGE, {"type": "text", "text": "short"}],
        id="image-before-text",
    ),
    pytest.param(
        [TOOL_IMAGE], "note", [{"type": "text", "text": "note"}, TOOL_IMAGE],
        id="text-added-to-image-only",
    ),
    pytest.param(
        [{"type": "text", "text": "a"}, TOOL_IMAGE], "", [TOOL_IMAGE],
        id="emptied-text-block-is-dropped",
    ),
])
def test_anthropic_block_tool_result_edit_reaches_wire(
    content: list[dict[str, Any]], text: str, expected: list[dict[str, Any]],
) -> None:
    assert _edited_result_content(content, text) == expected


def test_anthropic_tool_result_image_binds_envelope_digest() -> None:
    other = {**TOOL_IMAGE, "source": {**TOOL_IMAGE["source"], "data": "eQ=="}}
    env = _tool_result_env([TOOL_IMAGE])
    part = env.messages[1].parts[0]
    assert (part.kind, part.text) == ("tool_result", "")
    assert pair(env).well_formed
    assert env.digest() != _tool_result_env([other]).digest()
    assert _tool_result_env([{"type": "text", "text": "x"}]).messages[1].parts[0].digest is None


def test_anthropic_parallel_pairing_well_formed_and_orphan() -> None:
    wire = {
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "c1", "name": "a", "input": {}},
                    {"type": "tool_use", "id": "c2", "name": "b", "input": {}},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "c2", "content": "rb"},
                    {"type": "tool_result", "tool_use_id": "c1", "content": "ra"},
                ],
            },
        ],
    }
    report = pair(anthropic_messages.from_wire(**wire))
    assert len(report.pairs) == 2
    assert report.well_formed

    orphan = {
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "nope", "content": "x"},
                ],
            },
        ],
    }
    report = pair(anthropic_messages.from_wire(**orphan))
    assert len(report.results_without_call) == 1
    assert not report.well_formed


def test_responses_parallel_pairing_well_formed_and_orphan() -> None:
    wire = [
        {"type": "function_call", "call_id": "c1", "name": "a", "arguments": "{}"},
        {"type": "function_call", "call_id": "c2", "name": "b", "arguments": "{}"},
        {"type": "function_call_output", "call_id": "c2", "output": "rb"},
        {"type": "function_call_output", "call_id": "c1", "output": "ra"},
    ]
    report = pair(openai_responses.from_wire(wire))
    assert len(report.pairs) == 2
    assert report.well_formed

    orphan = [{"type": "function_call_output", "call_id": "nope", "output": "x"}]
    report = pair(openai_responses.from_wire(orphan))
    assert len(report.results_without_call) == 1
    assert not report.well_formed


def test_anthropic_opaque_echo_and_decline_arms() -> None:
    env = anthropic_messages.from_wire(**THINKING_WIRE)
    echoed = anthropic_messages.to_wire(env)
    assert echoed["messages"][0]["content"][0]["type"] == "thinking"
    assert echoed["messages"][0]["content"][0]["signature"] == "s1"
    assert echoed["messages"][0]["content"][1]["type"] == "redacted_thinking"
    with pytest.raises(ValueError):
        anthropic_messages.to_wire(env, echo_opaque=False)


def test_responses_opaque_echo_and_decline_arms() -> None:
    env = openai_responses.from_wire(REASONING_WIRE)
    echoed = openai_responses.to_wire(env)
    assert echoed[0]["type"] == "reasoning"
    assert echoed[0]["encrypted_content"] == "ENC"
    assert echoed[1]["type"] == "compaction"
    assert echoed[1]["encrypted_content"] == "COMP"
    with pytest.raises(ValueError):
        openai_responses.to_wire(env, echo_opaque=False)


def test_opaque_never_crosses_providers() -> None:
    anthropic_env = anthropic_messages.from_wire(**THINKING_WIRE)
    responses_env = openai_responses.from_wire(REASONING_WIRE)

    # Same-provider envelope claims another provider: the opaque checkpoint
    # must refuse, not reinterpret.
    as_responses = Envelope(
        messages=anthropic_env.messages, provider=openai_responses.PROVIDER,
    )
    with pytest.raises(ValueError):
        openai_responses.to_wire(as_responses)
    as_chat = Envelope(
        messages=anthropic_env.messages, provider=openai_chat.PROVIDER,
    )
    with pytest.raises(ValueError):
        openai_chat.to_wire(as_chat)

    as_anthropic = Envelope(
        messages=responses_env.messages, provider=anthropic_messages.PROVIDER,
    )
    with pytest.raises(ValueError):
        anthropic_messages.to_wire(as_anthropic)
    as_chat2 = Envelope(
        messages=responses_env.messages, provider=openai_chat.PROVIDER,
    )
    with pytest.raises(ValueError):
        openai_chat.to_wire(as_chat2)

    # And the plain provider-mismatch arm on the untouched envelopes.
    with pytest.raises(ValueError):
        openai_responses.to_wire(anthropic_env)
    with pytest.raises(ValueError):
        anthropic_messages.to_wire(responses_env)


def test_corrupted_opaque_digest_rejected() -> None:
    env = anthropic_messages.from_wire(**THINKING_WIRE)
    message = env.messages[0]
    first = message.parts[0]
    assert first.opaque is not None
    forged = OpaquePart(
        digest="0" * 64, provider=anthropic_messages.PROVIDER,
        blob=first.opaque.blob,
    )
    bad_part = replace(first, opaque=forged)
    bad_message = replace(message, parts=(bad_part,) + message.parts[1:])
    bad_env = replace(env, messages=(bad_message,) + env.messages[1:])
    with pytest.raises(ValueError):
        anthropic_messages.to_wire(bad_env)


def test_wire_meta_roundtrip_and_validation() -> None:
    part = Part.text_part(
        "hi", provenance="user_authored", authority="user",
        wire_meta=(("k1", "v1"), ("k1", "v2")),
    )
    assert part.meta("k1") == "v1"
    assert part.meta("absent") is None
    with pytest.raises(ValueError):
        Part.text_part(
            "hi", provenance="user_authored", authority="user",
            wire_meta=(("only-key",),),  # type: ignore[arg-type]
        )


def test_wire_meta_never_enters_envelope_digest() -> None:
    base = Message(
        role="user",
        parts=(Part.text_part("same", provenance="user_authored", authority="user"),),
    )
    tagged = Message(
        role="user",
        parts=(Part.text_part(
            "same", provenance="user_authored", authority="user",
            wire_meta=(("cache_control", "{}"),),
        ),),
    )
    assert Envelope((base,), "p").digest() == Envelope((tagged,), "p").digest()
