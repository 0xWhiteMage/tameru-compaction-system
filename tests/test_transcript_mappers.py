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


def test_anthropic_parallel_partial_results_stay_pending() -> None:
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
                    {"type": "tool_result", "tool_use_id": "c1", "content": "ra"},
                ],
            },
        ],
    }
    report = pair(anthropic_messages.from_wire(**wire))
    assert [c.call_id for c, _ in report.pairs] == ["c1"]
    assert [ref.call_id for ref in report.calls_without_result] == ["c2"]
    assert report.abandoned_calls == ()
    assert report.well_formed


def test_anthropic_parallel_results_across_user_tool_result_turns() -> None:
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
                    {"type": "tool_result", "tool_use_id": "c1", "content": "ra"},
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "c2", "content": "rb"},
                ],
            },
        ],
    }
    report = pair(anthropic_messages.from_wire(**wire))
    assert sorted(c.call_id for c, _ in report.pairs) == ["c1", "c2"]
    assert report.calls_without_result == ()
    assert report.abandoned_calls == ()
    assert report.results_without_call == ()
    assert report.well_formed


def test_anthropic_user_text_closes_tool_window_and_abandons_open_calls() -> None:
    # Mixed user turn (tool_result + text) closes the tool window: c1 pairs,
    # c2 is abandoned because the user continued the conversation.
    mixed = {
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
                    {"type": "tool_result", "tool_use_id": "c1", "content": "ra"},
                    {"type": "text", "text": "stop here"},
                ],
            },
        ],
    }
    report = pair(anthropic_messages.from_wire(**mixed))
    assert [c.call_id for c, _ in report.pairs] == ["c1"]
    assert [ref.call_id for ref in report.abandoned_calls] == ["c2"]
    assert not report.well_formed

    # A late tool_result after that mixed turn cannot answer c2.
    late = {
        "messages": mixed["messages"] + [
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "c2", "content": "rb"},
                ],
            },
        ],
    }
    report = pair(anthropic_messages.from_wire(**late))
    assert [c.call_id for c, _ in report.pairs] == ["c1"]
    assert [ref.call_id for ref in report.abandoned_calls] == ["c2"]
    assert [ref.call_id for ref in report.results_without_call] == ["c2"]
    assert not report.well_formed

    # A pure tool_result turn followed by a user text turn also abandons c2.
    subsequent_text = {
        "messages": [
            mixed["messages"][0],
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "c1", "content": "ra"},
                ],
            },
            {"role": "user", "content": "never mind"},
        ],
    }
    report = pair(anthropic_messages.from_wire(**subsequent_text))
    assert [c.call_id for c, _ in report.pairs] == ["c1"]
    assert [ref.call_id for ref in report.abandoned_calls] == ["c2"]
    assert not report.well_formed

    # When every parallel call is answered in the same user turn, trailing user
    # text in that turn is legitimate.
    all_answered = {
        "messages": [
            mixed["messages"][0],
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "c1", "content": "ra"},
                    {"type": "tool_result", "tool_use_id": "c2", "content": "rb"},
                    {"type": "text", "text": "thanks"},
                ],
            },
        ],
    }
    report = pair(anthropic_messages.from_wire(**all_answered))
    assert sorted(c.call_id for c, _ in report.pairs) == ["c1", "c2"]
    assert report.abandoned_calls == ()
    assert report.well_formed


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
