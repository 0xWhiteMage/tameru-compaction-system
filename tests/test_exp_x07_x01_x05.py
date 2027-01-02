"""Validation tests for X01 (runtime-authored manifest), X05 (source-backed
state deltas per SJC arXiv:2610.20927), and X07 (evidence visibility).

These tests pin the exact observed behavior on `origin/v2` without mutating
any `src/` contract. Gaps found in X05 are documented as explicit
characterization tests so regressions or future spec decisions are visible.
"""
from __future__ import annotations

import pathlib
import sys

import pytest

from tameru.evidence.references import EvidenceRef, digest_payload, make_ref
from tameru.foundation.digest import sha256_text
from tameru.intent.reducer import (
    EVIDENCE_GUARD_KINDS,
    Rejection,
    TrustedContext,
    apply,
)
from tameru.intent.state import IntentState
from tameru.model.authority import Authority
from tameru.model.records import Checkpoint, DeltaOperation, StateDelta
from tameru.projection import (
    EvidenceSnippet,
    EvidenceView,
    RenderTarget,
    render,
)
from tameru.transcript.envelope import Envelope, Message, Part

BENCH_DIR = pathlib.Path(__file__).resolve().parent.parent / "benchmarks" / "evidence_visibility"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import run_x07  # noqa: E402


# ------------------------------------------------------------------ helpers


def _state() -> IntentState:
    return IntentState(branch="main", revision=0)


def _delta(
    state: IntentState,
    delta_id: str,
    authority: Authority,
    *ops: DeltaOperation,
) -> StateDelta:
    return StateDelta(
        delta_id=delta_id,
        branch="main",
        base_seq=state.revision,
        authority=authority,
        operations=tuple(ops),
    )


def _applied(
    state: IntentState,
    delta: StateDelta,
    ctx: TrustedContext | None = None,
) -> IntentState:
    out = apply(state, delta, ctx)
    assert not isinstance(out, Rejection), f"unexpected rejection: {out}"
    return out


def _target() -> RenderTarget:
    return RenderTarget(
        provider="prov-a",
        model="m1",
        chat_template_id="tpl-1",
        tokenizer_id="tok-1",
        cache_block_size=16,
        consolidated_revision=0,
    )


# ---------------------------------------------------------------------- X01
# Minimal runtime-authored event manifest without an extra LLM call:
# Projection.omitted + EvidenceRef + EvidenceSnippet.minimal_value.


def test_x01_projection_omitted_records_dropped_tool_message_digest() -> None:
    """Standalone tool-role turn without a tool_result part is omitted from
    the wire projection, and its sha256_text digest is recorded in
    Projection.omitted with zero LLM calls."""
    dropped = Message(
        "tool",
        (Part.text_part("raw tool text", provenance="tool_output", authority="tool"),),
    )
    user = Message(
        "user",
        (Part.text_part("hi", provenance="user_authored", authority="user"),),
    )
    env = Envelope(messages=(user, dropped), provider="prov-a")
    proj = render(Checkpoint("cp1", "main", "ab" * 32, 1, 1), EvidenceView(), env, _target())
    assert proj.omitted == (sha256_text(dropped.text),)
    assert len(proj.messages) == 1


def test_x01_evidence_ref_and_snippet_bind_minimal_value_without_llm() -> None:
    """EvidenceRef + EvidenceSnippet carry digest, byte span, class,
    authority, and minimal_value in the rendered projection deterministically."""
    payload = b"prefix noise\nERROR exit_code=137 bytes=4192\nsuffix noise"
    needle = b"ERROR exit_code=137 bytes=4192"
    start = payload.index(needle)
    ref = make_ref("ev-1", payload, "error", start, start + len(needle), "user")
    assert ref.evidence_digest == digest_payload(payload)
    assert ref.span_len == len(needle)

    snip = EvidenceSnippet(
        ref=ref,
        text="omitted=25 bytes",
        minimal_value="exit_code=137 bytes=4192",
    )
    env = Envelope(messages=(), provider="prov-a")
    proj = render(
        Checkpoint("cp1", "main", "cd" * 32, 1, 1),
        EvidenceView(snippets=(snip,)),
        env,
        _target(),
    )
    rendered = proj.messages[0].text
    assert f"evidence:{ref.ref_id}|error|user|{ref.evidence_digest}|{start}-{start + len(needle)}" in rendered
    assert "minimal:exit_code=137 bytes=4192" in rendered


def test_x01_untrusted_standalone_snippet_declines_authority_laundering() -> None:
    """Rendering a standalone EvidenceSnippet at tool/observation/
    observation_untrusted authority raises ValueError rather than promoting
    it to user role."""
    ref = EvidenceRef(
        ref_id="ev-u",
        evidence_digest="00" * 32,
        cls="fact",
        span_start=0,
        span_end=4,
        authority="observation_untrusted",
    )
    env = Envelope(messages=(), provider="prov-a")
    with pytest.raises(ValueError, match="no honest provider role"):
        render(
            Checkpoint("cp1", "main", "ef" * 32, 1, 1),
            EvidenceView(snippets=(EvidenceSnippet(ref=ref, text="untrusted"),)),
            env,
            _target(),
        )


# ---------------------------------------------------------------------- X05
# Source-backed state deltas (SJC arXiv:2610.20927) checks in reducer.py.


def test_x05_model_proposal_cannot_complete_task_without_evidence() -> None:
    """A model_proposal (Authority.ASSISTANT) cannot mark a task complete
    without evidence refs."""
    s = _applied(
        _state(),
        _delta(_state(), "d1", Authority.ASSISTANT, DeltaOperation(op="add", target="t1", kind="task")),
    )
    out = apply(
        s,
        _delta(s, "d2", Authority.ASSISTANT, DeltaOperation(op="complete", target="t1")),
    )
    assert isinstance(out, Rejection)
    assert out.reason == "complete-requires-evidence"


def test_x05_model_proposal_cannot_complete_hypothesis_without_evidence() -> None:
    """Completing a hypothesis with no evidence refs is rejected."""
    s = _applied(
        _state(),
        _delta(
            _state(),
            "d1",
            Authority.ASSISTANT,
            DeltaOperation(op="add", target="h1", kind="hypothesis"),
        ),
    )
    out = apply(
        s,
        _delta(s, "d2", Authority.ASSISTANT, DeltaOperation(op="complete", target="h1")),
    )
    assert isinstance(out, Rejection)
    assert out.reason == "complete-requires-evidence"


def test_x05_gap_model_proposal_can_add_fact_active_without_evidence() -> None:
    """SPEC-DECISION FINDING: add(kind='fact', evidence=()) by ASSISTANT
    creates an active fact with no evidence binding."""
    s = _applied(
        _state(),
        _delta(
            _state(),
            "d1",
            Authority.ASSISTANT,
            DeltaOperation(op="add", target="f1", kind="fact", evidence=()),
        ),
    )
    rec = s.record("f1")
    assert rec is not None
    assert rec.kind == "fact"
    assert rec.status == "active"
    assert rec.provenance == "model_proposal"
    assert rec.evidence == ()


def test_x05_gap_hypothesis_and_fact_excluded_from_evidence_guard_kinds() -> None:
    """SPEC-DECISION FINDING (pinned by test_intent_reducer.py:504):
    EVIDENCE_GUARD_KINDS excludes 'hypothesis' and 'fact', so unpinned
    hypotheses/facts may complete with untrusted_only_evidence_ids."""
    assert "hypothesis" not in EVIDENCE_GUARD_KINDS
    assert "fact" not in EVIDENCE_GUARD_KINDS
    assert {"constraint", "goal", "task"} <= EVIDENCE_GUARD_KINDS


def test_x05_untrusted_cannot_mutate_higher_authority_constraint() -> None:
    """observation_untrusted cannot mutate a user-authored constraint."""
    s = _applied(
        _state(),
        _delta(
            _state(),
            "d1",
            Authority.USER,
            DeltaOperation(op="add", target="c1", kind="constraint"),
        ),
    )
    out = apply(
        s,
        _delta(
            s,
            "d2",
            Authority.OBSERVATION_UNTRUSTED,
            DeltaOperation(op="update", target="c1", payload_digest="tampered"),
        ),
    )
    assert isinstance(out, Rejection)
    assert out.reason == "authority-insufficient"


def test_x05_gap_untrusted_can_add_and_mutate_own_constraint() -> None:
    """SPEC-DECISION FINDING: observation_untrusted is permitted to add a
    kind='constraint' record (at observation_untrusted authority) and then
    update its own constraint record."""
    s = _applied(
        _state(),
        _delta(
            _state(),
            "d1",
            Authority.OBSERVATION_UNTRUSTED,
            DeltaOperation(op="add", target="c_untrusted", kind="constraint"),
        ),
    )
    rec = s.record("c_untrusted")
    assert rec is not None
    assert rec.kind == "constraint"
    assert rec.authority == "observation_untrusted"
    assert rec.status == "active"

    s2 = _applied(
        s,
        _delta(
            s,
            "d2",
            Authority.OBSERVATION_UNTRUSTED,
            DeltaOperation(op="update", target="c_untrusted", payload_digest="v2"),
        ),
    )
    updated = s2.record("c_untrusted")
    assert updated is not None and updated.payload_digest == "v2"


# ---------------------------------------------------------------------- X07


def test_x07_benchmark_covers_8_cases_and_4_arms() -> None:
    summary = run_x07.run_benchmark()
    assert summary["total_cases"] == 8
    case_ids = [c["case_id"] for c in summary["cases"]]
    assert "X07-06-version-substitution" in case_ids
    assert "X07-07-unit-mismatch" in case_ids
    assert "X07-08-revoked-source" in case_ids

    totals = summary["totals"]
    assert set(totals.keys()) == {
        "arm_a_tameru",
        "arm_b_source_bound_minimal",
        "arm_c_arc_handle_only",
        "arm_d_full_raw",
    }
    # Oracle minimal value + raw full inline both see every required fact.
    n = summary["total_required_facts"]
    assert totals["arm_b_source_bound_minimal"]["facts_visible"] == n
    assert totals["arm_d_full_raw"]["facts_visible"] == n
    assert totals["arm_b_source_bound_minimal"]["o200k_base_tokens"] < (
        totals["arm_d_full_raw"]["o200k_base_tokens"]
    )
    # Explicit omission receipts present on every case for Arms B, C, D.
    assert totals["arm_b_source_bound_minimal"]["omission_coverage"] == "8/8"
    assert totals["arm_c_arc_handle_only"]["omission_coverage"] == "8/8"
    assert totals["arm_d_full_raw"]["omission_coverage"] == "8/8"
