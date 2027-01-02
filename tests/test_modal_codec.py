"""C18a modal codec tests: born-strict ``modal_telegraphic_en`` + bridge.

Pins the atomic-line wire format (one item per line, canonical string
forms, ASCII canonical digits, counted verbatim blocks), the splitlines
structural invariant, hostile-Unicode roundtrips, tamper rejection for
every documented attack class, registry integration, and the
``IntentState`` → ``StructuredPayload`` bridge's operator mapping,
provenance verification and permission exclusion.

All hostile characters appear as ASCII escape sequences in this source;
several are invisible or line-breaking by design.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

import pytest

from tameru.foundation.digest import sha256_text
from tameru.intent.state import Conflict, IntentRecord, IntentState
from tameru.projection.codecs import (
    CODECS,
    CodecQualification,
    CodecRegistry,
    StructuredPayload,
    VerbatimSpan,
    decode_modal_telegraphic_en as dec,
    encode_modal_telegraphic_en as enc,
)
from tameru.projection.codecs.intent_bridge import intent_state_to_payload

TRIPLE = ("engine-1.0", "3.12.9", "15.1.0")
LS = chr(0x2028)  # line separator
PS = chr(0x2029)  # paragraph separator
NEL = "\x85"  # next line
RLO = chr(0x202E)  # right-to-left override
PDF = chr(0x202C)  # pop directional formatting
ZWSP = chr(0x200B)  # zero width space
ZWJ = chr(0x200D)  # zero width joiner


def _payload(**overrides: object) -> StructuredPayload:
    base: dict[str, object] = {
        "checkpoint_id": "cp-b01",
        "branch": "release",
        "revision": 12,
        "goal": "Ship hotfix for auth.py",
        "constraints": (
            "MUST keep token TTL=3600s",
            "NOT deploy unless tests_pass AND explicit_approval",
        ),
        "decisions": (
            "INVALID T1: 12 passed, 1 failed",
            "DONE T2: 13 passed, 0 failed (ev:T2)",
        ),
        "open_tasks": ("ask user for explicit_approval before deploy",),
        "evidence_refs": ("ev:T1", "ev:T2"),
        "verbatim_spans": (VerbatimSpan("exact_pin", "TTL=3600s"),),
        "extra_fields": (("explicit_approval", "false"), ("tests_pass", "true")),
    }
    base.update(overrides)
    return StructuredPayload(**base)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# roundtrips
# ---------------------------------------------------------------------------

def test_roundtrip_operator_payload() -> None:
    payload = _payload()
    assert dec(enc(payload)) == payload


def test_roundtrip_empty_payload() -> None:
    payload = StructuredPayload(checkpoint_id="", branch="", revision=0, goal="")
    assert dec(enc(payload)) == payload


def test_roundtrip_empty_string_items() -> None:
    payload = _payload(constraints=("", "x"), goal="")
    assert dec(enc(payload)) == payload


def test_roundtrip_multilingual_and_confusable() -> None:
    payload = _payload(
        goal="修正 naïve café 오류 corregir 한국어",
        constraints=("never patch cyrillic аuth.py (U+0430)",),
    )
    assert dec(enc(payload)) == payload


def test_roundtrip_line_breaks_and_controls() -> None:
    nasty = (
        "a" + LS + "b" + PS + "c" + NEL + "d\ne\rf\x00g\x1bh\x7fi"
    )
    payload = _payload(goal=nasty, constraints=(nasty,))
    rendered = enc(payload)
    assert dec(rendered) == payload
    assert LS not in rendered and PS not in rendered and NEL not in rendered
    assert RLO not in rendered and ZWSP not in rendered


def test_roundtrip_bidi_and_format_chars() -> None:
    zwj_emoji = "emoji👨" + ZWJ + "👩" + ZWJ + "👧 zwj stays"
    payload = _payload(
        goal="bidi " + RLO + "override" + PDF + " zero" + ZWSP + "width",
        constraints=(zwj_emoji,),
    )
    rendered = enc(payload)
    assert dec(rendered) == payload
    assert RLO not in rendered
    # ZWJ/ZWNJ are legitimate content and ride bare (byte-exact either way)
    assert zwj_emoji in rendered


def test_roundtrip_span_multiline_and_crlf() -> None:
    span = VerbatimSpan("raw_log", "line one\r\nline two\nline three")
    payload = _payload(verbatim_spans=(span,))
    assert dec(enc(payload)) == payload
    assert span.value in enc(payload)


def test_roundtrip_item_starting_with_operator_word() -> None:
    # operator-looking content round-trips byte-exact; the codec never parses it
    payload = _payload(constraints=("MUSTard is yellow", "MUST", "MUST  double"))
    assert dec(enc(payload)) == payload


def test_roundtrip_item_with_colon_after_operator() -> None:
    payload = _payload(constraints=("MUST: keep this exact",))
    assert dec(enc(payload)) == payload


def test_roundtrip_equals_and_space_in_extra_values() -> None:
    payload = _payload(extra_fields=(("k", "a=b c"), ("empty", "")))
    assert dec(enc(payload)) == payload


def test_deterministic_bytes() -> None:
    payload = _payload()
    assert enc(payload) == enc(payload)


def test_splitlines_invariant_on_hostile_payload() -> None:
    payload = _payload(
        goal="g" + LS + "h" + PS + "i" + NEL,
        constraints=("a\nb", "c\rd"),
        verbatim_spans=(VerbatimSpan("raw_log", "span\nwith\nlines"),),
    )
    rendered = enc(payload)
    # outside counted span blocks the only line separator is \n — and the
    # span block is counted, so no consumer can be line-confused either way
    head = rendered.split("V:", 1)[0]
    assert not any(c in head for c in (LS, PS, NEL, "\r"))
    assert head.rstrip("\n").splitlines() == head.rstrip("\n").split("\n")


# ---------------------------------------------------------------------------
# strict decode: tamper rejection
# ---------------------------------------------------------------------------

def test_reject_wrong_header() -> None:
    with pytest.raises(ValueError):
        dec("t1 cp-b01 release 12\nG:x")


def test_reject_noncanonical_json_escape() -> None:
    # "A" is bare-able; both the quoted form and the escaped form are non-canonical
    with pytest.raises(ValueError):
        dec('m1 cp b 0\nG:x\nC:"A"')
    with pytest.raises(ValueError):
        dec('m1 cp b 0\nG:x\nC:"\\u0041"')


def test_reject_raw_line_separator_in_bare() -> None:
    for sep in (LS, PS, NEL):
        with pytest.raises(ValueError):
            dec("m1 cp b 0\nG:a" + sep + "b")


def test_reject_raw_controls_and_bidi_in_bare() -> None:
    for ch in ("\x00", "\x1b", "\x7f", RLO, ZWSP, "\r"):
        with pytest.raises(ValueError):
            dec("m1 cp b 0\nG:ok" + ch + "x")


def test_reject_non_ascii_digits() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b ٣\nG:x")  # Arabic-Indic digit three
    with pytest.raises(ValueError):
        dec("m1 cp b ²\nG:x")  # superscript passes str.isdigit but not [0-9]


def test_reject_leading_zero_revision() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 007\nG:x")


def test_zero_revision_accepted() -> None:
    payload = StructuredPayload(checkpoint_id="cp", branch="b", revision=0, goal="x")
    assert dec(enc(payload)) == payload


def test_reject_trailing_newline() -> None:
    rendered = enc(_payload())
    with pytest.raises(ValueError):
        dec(rendered + "\n")


def test_reject_trailing_content_after_json_string() -> None:
    with pytest.raises(ValueError):
        dec('m1 cp b 0\nG:"has space" trailing')


def test_reject_out_of_order_sections() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nD:d1\nC:c1")


def test_same_tag_repeats_accepted() -> None:
    payload = _payload()
    rendered = enc(payload)
    assert rendered.count("\nC:") == 2  # two constraints -> two C lines
    assert dec(rendered) == payload


def test_reject_unknown_tag() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nZ:nope")


def test_reject_goal_tag_repeated() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nG:again")


def test_reject_empty_item_line() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nC:")


def test_reject_duplicate_extra_key() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nX:k=1 k=2")


def test_reject_empty_verbatim_span() -> None:
    payload = _payload(verbatim_spans=(VerbatimSpan("exact_pin", ""),))
    with pytest.raises(ValueError):
        enc(payload)
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nV:exact_pin 0")


def test_reject_truncated_span() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nV:exact_pin 9\nshort")


def test_huge_span_count_fails_closed() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nV:exact_pin 999999999999999\nx")


def test_reject_leading_zero_span_chars() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nV:exact_pin 009\n123456789")


def test_reject_noncanonical_header_scalar() -> None:
    with pytest.raises(ValueError):
        dec('m1 "cp" b 0\nG:x')  # cp is bare-able, quoting is non-canonical


def test_reject_bare_item_with_edge_whitespace() -> None:
    with pytest.raises(ValueError):
        dec("m1 cp b 0\nG:x\nC:trailing space ")


def test_decode_encode_canonical_roundtrip_wire_exact() -> None:
    # decode(encode(p)) == p implies wire-canonical forms only, and
    # re-encoding a decoded rendering reproduces the identical bytes
    payload = _payload(goal="multibyte 修正 goal")
    rendered = enc(payload)
    assert enc(dec(rendered)) == rendered


# ---------------------------------------------------------------------------
# registry integration
# ---------------------------------------------------------------------------

def test_modal_registered_in_codecs() -> None:
    assert "modal_telegraphic_en" in CODECS
    encode, decode = CODECS["modal_telegraphic_en"]
    assert encode is enc and decode is dec


def _registry_with_modal() -> CodecRegistry:
    registry = CodecRegistry()
    registry.register(CodecQualification(
        codec_id="modal_telegraphic_en",
        codec_version="1",
        model_id="model-x",
        tokenizer_id="tok-1",
        chat_template_id="tmpl-1",
        triple=TRIPLE,
        qualified_at_revision=1,
    ))
    return registry


def test_registry_qualified_modal_roundtrip() -> None:
    registry = _registry_with_modal()
    payload = _payload()
    decision = registry.select_and_render(
        payload,
        requested_codec="modal_telegraphic_en",
        model_id="model-x", tokenizer_id="tok-1",
        chat_template_id="tmpl-1", triple=TRIPLE,
        opt_in=True, positive_ev=True,
    )
    assert decision.applied and decision.codec_id == "modal_telegraphic_en"
    assert decision.rendered_text.startswith("m1 cp-b01 release 12\n")
    assert "TTL=3600s" in decision.rendered_text


def test_registry_unqualified_modal_fails_open() -> None:
    registry = CodecRegistry()
    decision = registry.select_and_render(
        _payload(),
        requested_codec="modal_telegraphic_en",
        model_id="model-x", tokenizer_id="tok-1",
        chat_template_id="tmpl-1", triple=TRIPLE,
        opt_in=True, positive_ev=True,
    )
    assert not decision.applied and decision.fallback_used
    assert decision.reason == "unqualified_profile"
    assert decision.rendered_text.startswith("codec=tameru.codec.en/1")


def test_registry_empty_span_payload_falls_back() -> None:
    registry = _registry_with_modal()
    payload = _payload(verbatim_spans=(VerbatimSpan("exact_pin", ""),))
    decision = registry.select_and_render(
        payload,
        requested_codec="modal_telegraphic_en",
        model_id="model-x", tokenizer_id="tok-1",
        chat_template_id="tmpl-1", triple=TRIPLE,
        opt_in=True, positive_ev=True,
    )
    assert not decision.applied and decision.reason == "roundtrip_failed"


# ---------------------------------------------------------------------------
# bridge: IntentState -> StructuredPayload
# ---------------------------------------------------------------------------

def _record(
    record_id: str,
    kind: str,
    status: str,
    *,
    text: str | None = None,
    evidence: tuple[str, ...] = (),
    valid_to: int | None = None,
    authority: str = "user_pin",
) -> IntentRecord:
    return IntentRecord(
        record_id=record_id,
        kind=kind,
        status=status,
        authority=authority,
        payload_digest=sha256_text(text) if text is not None else "",
        valid_from_revision=0,
        branch="main",
        valid_to_revision=valid_to,
        evidence=evidence,
    )


def _state(records: tuple[IntentRecord, ...], **kw: object) -> IntentState:
    base: dict[str, object] = {"branch": "main", "revision": 7, "records": records}
    base.update(kw)
    return IntentState(**base)  # type: ignore[arg-type]


def test_bridge_operator_mapping() -> None:
    records = (
        _record("g1", "goal", "active", text="ship the fix"),
        _record("c1", "constraint", "active", text="keep TTL=3600s"),
        _record("c2", "constraint", "active", text="deploy without approval"),
        _record("pd1", "plan_dependency", "active", text="verify then restart"),
        _record("h1", "hypothesis", "active", text="redis pool causes 502"),
        _record("t1", "task", "complete", text="ran tests", evidence=("ev:T1",)),
        _record("t2", "task", "complete", text="claimed no evidence"),
        _record("t3", "task", "active", text="ask user"),
        _record("d1", "decision", "superseded", text="port 8080", valid_to=3),
    )
    payload = intent_state_to_payload(
        _state(records),
        checkpoint_id="cp",
        summaries={
            "g1": "ship the fix",
            "c1": "keep TTL=3600s",
            "c2": "deploy without approval",
            "pd1": "verify then restart",
            "h1": "redis pool causes 502",
            "t1": "ran tests",
            "t2": "claimed no evidence",
            "t3": "ask user",
            "d1": "port 8080",
        },
        prohibition_ids=frozenset({"c2"}),
    )
    assert payload.goal == "ship the fix"
    assert "MUST keep TTL=3600s" in payload.constraints
    assert "NOT deploy without approval" in payload.constraints
    assert "AFTER verify then restart" in payload.constraints
    assert "HYP redis pool causes 502" in payload.decisions
    assert "DONE ran tests (ev:T1)" in payload.decisions
    # completion without evidence degrades to an unconfirmed claim
    assert "HYP claimed no evidence" in payload.decisions
    assert "DONE claimed" not in " ".join(payload.decisions)
    assert payload.open_tasks == ("ask user",)
    assert "INVALID port 8080" in payload.decisions
    assert payload.evidence_refs == ("ev:T1",)


def test_bridge_excludes_permission_ref_entirely() -> None:
    records = (
        _record("p1", "permission_ref", "active", text="grant sudo"),
        _record("g1", "goal", "active", text="g"),
    )
    payload = intent_state_to_payload(
        _state(records), checkpoint_id="cp",
        summaries={"p1": "grant sudo", "g1": "g"},
    )
    flat = enc(payload)
    assert "permission" not in flat
    assert "sudo" not in flat
    assert "p1" not in flat


def test_bridge_unverified_summary_becomes_opaque_marker() -> None:
    # the operator prefix survives degradation: kind/status are structural
    # reducer metadata and stay honest even when the text cannot verify
    records = (_record("c1", "constraint", "active", text="real text"),)
    payload = intent_state_to_payload(
        _state(records), checkpoint_id="cp",
        summaries={"c1": "tampered text"},
    )
    assert payload.constraints == ("MUST [unverified record c1]",)


def test_bridge_missing_summary_becomes_opaque_marker() -> None:
    records = (_record("c1", "constraint", "active", text="real text"),)
    payload = intent_state_to_payload(
        _state(records), checkpoint_id="cp", summaries={},
    )
    assert payload.constraints == ("MUST [unverified record c1]",)


def test_bridge_unverified_terminal_keeps_invalid_lineage() -> None:
    """Review follow-up: superseded + active versions of one record_id
    must not collapse — the terminal version degrades to an INVALID
    marker, visibly distinct from the active line."""
    old = _record(
        "c1", "constraint", "superseded", text="old rule", valid_to=1,
    )
    new = _record("c1", "constraint", "active", text="new rule")
    payload = intent_state_to_payload(
        _state((old, new)), checkpoint_id="cp",
        summaries={"c1": "new rule"},
    )
    assert "INVALID [unverified record c1]" in payload.constraints
    assert "MUST new rule" in payload.constraints
    assert len(payload.constraints) == 2


def test_bridge_goal_evidence_binds_into_refs() -> None:
    """Review follow-up: active goal records collect their evidence into
    the payload reference list instead of dropping it."""
    records = (
        _record("g1", "goal", "active", text="finish v2", evidence=("ev:g",)),
    )
    payload = intent_state_to_payload(
        _state(records), checkpoint_id="cp", summaries={"g1": "finish v2"},
    )
    assert payload.goal == "finish v2"
    assert "ev:g" in payload.evidence_refs


def test_modal_supplementary_plane_cf_roundtrips() -> None:
    """Review follow-up: supplementary-plane Cf chars (Unicode Tag block)
    escape as surrogate pairs — never invalid 5-digit \\u forms that
    silently corrupt."""
    tag = chr(0xE0001)
    payload = _payload(goal="ok" + tag + "end", constraints=("c" + tag,))
    rendered = enc(payload)
    assert tag not in rendered
    assert dec(rendered) == payload


def test_reject_trailing_newline_non_span_endings() -> None:
    """Review follow-up: trailing newline is non-canonical on every
    non-V-terminated wire, not just after verbatim spans."""
    for wire in (
        "m1 a b 0\nG:hi\n",
        "m1 a b 0\nG:hi\nC:MUST x\n",
        "m1 a b 0\nG:hi\nX:k=v\n",
        "m1 a b 0\nG:hi\nT:task one\n",
        "m1 a b 0\nG:hi\nE:ev:x\n",
    ):
        with pytest.raises(ValueError):
            dec(wire)
        # and the canonical form still parses
        assert dec(wire.rstrip("\n")).goal == "hi"


def test_span_value_ending_in_newline_roundtrips() -> None:
    payload = _payload(verbatim_spans=(VerbatimSpan("raw_log", "log end\n"),))
    rendered = enc(payload)
    assert rendered.endswith("\n")
    assert dec(rendered) == payload
    with pytest.raises(ValueError):
        dec(rendered + "\n")


def test_bridge_empty_digest_uses_host_summary() -> None:
    rec = IntentRecord(
        record_id="c1", kind="constraint", status="active",
        authority="user_pin", payload_digest="",
        valid_from_revision=0, branch="main",
    )
    payload = intent_state_to_payload(
        _state((rec,)), checkpoint_id="cp", summaries={"c1": "host text"},
    )
    assert payload.constraints == ("MUST host text",)


def test_bridge_conflicts_and_clarification_in_extra_fields() -> None:
    state = _state(
        (),
        conflicts=(Conflict(
            conflict_id="cf1", record_id="r1", reason="merge", lineages=("a",),
        ),),
        needs_clarification=True,
    )
    payload = intent_state_to_payload(state, checkpoint_id="cp", summaries={})
    assert ("conflicts", "cf1") in payload.extra_fields
    assert ("needs_clarification", "true") in payload.extra_fields


def test_bridge_reserved_extra_key_rejected() -> None:
    with pytest.raises(ValueError):
        intent_state_to_payload(
            _state(()), checkpoint_id="cp", summaries={},
            extra_fields=(("conflicts", "spoofed"),),
        )


def test_bridge_evidence_records_emit_ref_lines() -> None:
    records = (
        _record("ev:log1", "evidence", "active", text="build log tail"),
        _record("g1", "goal", "active", text="g"),
    )
    payload = intent_state_to_payload(
        _state(records), checkpoint_id="cp",
        summaries={"ev:log1": "build log tail", "g1": "g"},
    )
    assert any(line.startswith("REF build log tail") for line in payload.decisions)
    assert "ev:log1" in payload.evidence_refs


def test_bridge_include_closed_false_drops_history() -> None:
    records = (
        _record("d1", "decision", "superseded", text="old", valid_to=3),
        _record("d2", "decision", "active", text="new"),
    )
    payload = intent_state_to_payload(
        _state(records), checkpoint_id="cp",
        summaries={"d1": "old", "d2": "new"}, include_closed=False,
    )
    assert not any("old" in line for line in payload.decisions)


def test_bridge_end_to_end_modal_roundtrip() -> None:
    records = (
        _record("g1", "goal", "active", text="configure TLS"),
        _record("c1", "constraint", "active", text="bind port 9443"),
        _record("t1", "task", "complete", text="enabled TLS", evidence=("ev:cfg-r9",)),
    )
    payload = intent_state_to_payload(
        _state(records), checkpoint_id="cp-b03",
        summaries={"g1": "configure TLS", "c1": "bind port 9443", "t1": "enabled TLS"},
    )
    rendered = enc(payload)
    assert dec(rendered) == payload
    assert "D:DONE enabled TLS (ev:cfg-r9)" in rendered


def test_bridge_multi_goal_concatenates() -> None:
    records = (
        _record("g1", "goal", "active", text="first"),
        _record("g2", "goal", "active", text="second"),
    )
    payload = intent_state_to_payload(
        _state(records), checkpoint_id="cp",
        summaries={"g1": "first", "g2": "second"},
    )
    assert payload.goal == "first\nsecond"


def test_bridge_unverified_goal_is_opaque_not_dropped() -> None:
    records = (_record("g1", "goal", "active", text="real"),)
    payload = intent_state_to_payload(
        _state(records), checkpoint_id="cp", summaries={"g1": "forged"},
    )
    assert payload.goal == "[unverified record g1]"


def test_modal_lone_surrogates_escape_for_valid_utf8_roundtrip() -> None:
    high = "\ud800"
    low = "\udfff"
    payload = _payload(
        checkpoint_id="cp" + high,
        branch="br" + low,
        goal="goal" + high,
        constraints=("item" + low,),
        decisions=("decision" + high,),
        open_tasks=("task" + low,),
        evidence_refs=("ev:e" + high,),
        verbatim_spans=(VerbatimSpan("exact_pin", "TTL=1"),),
        extra_fields=(("key" + high, "value" + low), ("plain", high)),
    )
    rendered = enc(payload)
    assert high not in rendered and low not in rendered
    assert rendered.encode("utf-8").decode("utf-8") == rendered
    decoded = dec(rendered)
    assert decoded == payload
    assert decoded.goal == payload.goal
    assert decoded.extra_fields == payload.extra_fields


def test_bridge_conditional_constraint_operator_and_precedence() -> None:
    records = (
        _record("c_if", "constraint", "active", text="tests pass then deploy"),
        _record("c_not", "constraint", "active", text="force push"),
        _record("c_both", "constraint", "active", text="deploy during freeze"),
        _record("c_must", "constraint", "active", text="keep TTL=3600s"),
    )
    summaries = {
        "c_if": "tests pass then deploy",
        "c_not": "force push",
        "c_both": "deploy during freeze",
        "c_must": "keep TTL=3600s",
    }
    payload = intent_state_to_payload(
        _state(records),
        checkpoint_id="cp",
        summaries=summaries,
        prohibition_ids=frozenset({"c_not", "c_both"}),
        conditional_ids=frozenset({"c_if", "c_both"}),
    )
    assert "IF tests pass then deploy" in payload.constraints
    assert "NOT force push" in payload.constraints
    assert "IF NOT deploy during freeze" in payload.constraints
    assert "MUST keep TTL=3600s" in payload.constraints


def test_bridge_proposed_goal_emits_hyp_not_raw_goal() -> None:
    records = (
        _record("g_active", "goal", "active", text="ship fix"),
        _record("g_prop", "goal", "proposed", text="maybe rewrite cache"),
    )
    payload = intent_state_to_payload(
        _state(records),
        checkpoint_id="cp",
        summaries={
            "g_active": "ship fix",
            "g_prop": "maybe rewrite cache",
        },
    )
    assert payload.goal == "ship fix"
    assert "HYP maybe rewrite cache" in payload.decisions
    assert all("maybe rewrite cache" not in item for item in payload.constraints)


def test_bridge_digest_qualified_summaries_verify_both_versions() -> None:
    old = _record(
        "c1", "constraint", "superseded", text="old rule", valid_to=1,
    )
    new = _record("c1", "constraint", "active", text="new rule")
    payload = intent_state_to_payload(
        _state((old, new)),
        checkpoint_id="cp",
        summaries={
            f"c1#{old.payload_digest}": "old rule",
            f"c1#{new.payload_digest}": "new rule",
        },
    )
    assert "INVALID old rule" in payload.constraints
    assert "MUST new rule" in payload.constraints

    # A present digest-qualified key is authoritative for that version: a
    # mismatch must not silently fall back to the ambiguous record_id key.
    mismatched = intent_state_to_payload(
        _state((old, new)),
        checkpoint_id="cp",
        summaries={
            f"c1#{old.payload_digest}": "tampered old rule",
            "c1": "new rule",
        },
    )
    assert "INVALID [unverified record c1]" in mismatched.constraints
    assert "MUST new rule" in mismatched.constraints


def test_codec_bench_uses_bridge_and_registry_for_suite_b() -> None:
    bench_dir = pathlib.Path(__file__).resolve().parents[1] / "benchmarks" / "semantic_codecs"
    if str(bench_dir) not in sys.path:
        sys.path.insert(0, str(bench_dir))
    import codec_bench

    assert not hasattr(codec_bench, "INLINE_DECISIONS")
    registry = codec_bench._codec_eval_registry()
    for item in codec_bench.SUITE_B:
        payload = codec_bench._build_suite_b_payload(item["bridge"])
        assert payload == item["payload"]
        rendered = enc(payload)
        assert dec(rendered) == payload
        assert rendered.encode("utf-8").decode("utf-8") == rendered
        for fmt in codec_bench.CODEC_EVAL_FORMATS:
            decision = registry.select_and_render(
                payload,
                requested_codec=fmt,
                model_id=str(codec_bench.CODEC_EVAL_PROFILE["model_id"]),
                tokenizer_id=str(codec_bench.CODEC_EVAL_PROFILE["tokenizer_id"]),
                chat_template_id=str(codec_bench.CODEC_EVAL_PROFILE["chat_template_id"]),
                triple=codec_bench.CODEC_EVAL_TRIPLE,
                opt_in=True,
                positive_ev=True,
            )
            assert decision.applied
            assert decision.codec_id == fmt
            assert not decision.fallback_used

    by_id = {item["id"]: item["payload"] for item in codec_bench.SUITE_B}
    assert any(
        line.startswith("IF request_is_report")
        for line in by_id["B01-cond-deploy"].constraints
    )
    assert all(
        not line.startswith("MUST MUST")
        for line in by_id["B04-units-precision"].constraints
    )
    assert all(
        not line.startswith(("NOT NOT", "IF IF"))
        for line in by_id["B06-double-negation"].constraints
    )


def test_semantic_codec_artifacts_match_pinned_script_revisions() -> None:
    bench_dir = pathlib.Path(__file__).resolve().parents[1] / "benchmarks" / "semantic_codecs"

    def lf_sha(path: pathlib.Path) -> str:
        return hashlib.sha256(
            path.read_bytes().replace(b"\r\n", b"\n")
        ).hexdigest()

    codec_sha = lf_sha(bench_dir / "codec_bench.py")
    for name in ("token-audit.json", "qwen3-4b-probe.json", "codec-validate.json"):
        artifact = json.loads((bench_dir / name).read_text(encoding="utf-8"))
        assert artifact["script_sha256"] == codec_sha, name
    drift_sha = lf_sha(bench_dir / "encoder_drift_bench.py")
    drift = json.loads((bench_dir / "encoder-drift.json").read_text(encoding="utf-8"))
    assert drift["script_sha256"] == drift_sha
    assert len(drift["rows"]) == 120
