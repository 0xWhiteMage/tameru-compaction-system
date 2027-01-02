"""Validation tests for X01 (runtime-authored manifest), X05 (source-backed
state deltas per SJC arXiv:2610.20927), and X07 (evidence visibility).

These tests pin the exact observed behavior on `origin/v2` without mutating
any `src/` contract. Gaps found in X05 are documented as explicit
characterization tests so regressions or future spec decisions are visible.
"""
from __future__ import annotations

import json
import pathlib
import sqlite3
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


@pytest.mark.xfail(strict=True, reason="documented X05 gap: ASSISTANT may add active fact without evidence")
def test_x05_gap_model_proposal_can_add_fact_active_without_evidence() -> None:
    """Gap characterization: an assistant fact must not become active without evidence."""
    out = apply(
        _state(),
        _delta(
            _state(),
            "d1",
            Authority.ASSISTANT,
            DeltaOperation(op="add", target="f1", kind="fact", evidence=()),
        ),
    )
    if isinstance(out, Rejection):
        return
    rec = out.record("f1")
    assert rec is None or rec.status != "active" or bool(rec.evidence)


@pytest.mark.xfail(strict=True, reason="documented X05 gap: evidence guard excludes hypothesis and fact")
def test_x05_gap_hypothesis_and_fact_excluded_from_evidence_guard_kinds() -> None:
    """Gap characterization: hypothesis/fact should require evidence to complete."""
    assert {"hypothesis", "fact"} <= EVIDENCE_GUARD_KINDS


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


@pytest.mark.xfail(strict=True, reason="documented X05 gap: untrusted may add/mutate its own constraint")
def test_x05_gap_untrusted_can_add_and_mutate_own_constraint() -> None:
    """Gap characterization: observation_untrusted must not author constraints."""
    s = _state()
    added = apply(
        s,
        _delta(
            s,
            "d1",
            Authority.OBSERVATION_UNTRUSTED,
            DeltaOperation(op="add", target="c_untrusted", kind="constraint"),
        ),
    )
    if isinstance(added, Rejection):
        return
    updated = apply(
        added,
        _delta(
            added,
            "d2",
            Authority.OBSERVATION_UNTRUSTED,
            DeltaOperation(op="update", target="c_untrusted", payload_digest="v2"),
        ),
    )
    assert isinstance(updated, Rejection)


# ---------------------------------------------------------------------- X07

_ARM_KEYS = (
    "arm_a_tameru",
    "arm_b_source_bound_minimal",
    "arm_c_arc_handle_only",
    "arm_d_full_raw",
)


def _run_x07_summary():
    try:
        return run_x07.run_benchmark()
    except sqlite3.OperationalError as exc:
        msg = str(exc).lower()
        if "fts5" in msg or "trigram" in msg or "no such module" in msg:
            pytest.skip(f"SQLite FTS5 trigram unavailable: {exc}")
        raise


def _strip_token_dependent_fields(summary):
    data = json.loads(json.dumps(summary))
    data.pop("tokenizer_mode", None)
    data.pop("token_counts_note", None)
    for totals in data["totals"].values():
        totals.pop("cl100k_base_tokens", None)
        totals.pop("o200k_base_tokens", None)
    for case in data["cases"]:
        for arm in _ARM_KEYS:
            case[arm].pop("tokens", None)
    return data


def test_x07_benchmark_covers_8_cases_and_4_arms() -> None:
    summary = _run_x07_summary()
    assert summary["total_cases"] == 8
    case_ids = [c["case_id"] for c in summary["cases"]]
    assert "X07-06-version-substitution" in case_ids
    assert "X07-07-unit-mismatch" in case_ids
    assert "X07-08-revoked-source" in case_ids

    totals = summary["totals"]
    assert set(totals.keys()) == set(_ARM_KEYS)
    n = summary["total_required_facts"]
    assert n == 31
    arm_a = totals["arm_a_tameru"]
    arm_b = totals["arm_b_source_bound_minimal"]
    arm_c = totals["arm_c_arc_handle_only"]
    arm_d = totals["arm_d_full_raw"]

    # Arm A headline claims.
    assert arm_a["facts_visible"] == n
    assert arm_a["zero_roundtrip_facts"] == f"{n}/{n}"
    assert arm_a["fidelity_cases_passed"] == "8/8"
    assert arm_a["omission_coverage"] == "0/8"
    if summary["tokenizer_mode"] == "tiktoken":
        reduction = 100.0 * (
            1 - arm_a["o200k_base_tokens"] / arm_d["o200k_base_tokens"]
        )
        assert round(reduction, 1) == 99.3

    # Oracle minimal value + raw full inline both see every required fact.
    assert arm_b["facts_visible"] == n
    assert arm_d["facts_visible"] == n
    assert arm_b["o200k_base_tokens"] < arm_d["o200k_base_tokens"]

    # Arm C visibility is preview-only; metadata must not surface facts.
    assert arm_c["facts_visible"] == 0
    assert arm_c["zero_roundtrip_facts"] == f"0/{n}"
    assert arm_c["fidelity_cases_passed"] == "0/8"
    assert arm_c["omission_coverage"] == "8/8"
    assert all(c["arm_c_arc_handle_only"]["facts_visible"] == 0 for c in summary["cases"])

    # Explicit omission receipts present on every case for Arms B, C, D.
    assert arm_b["omission_coverage"] == "8/8"
    assert arm_d["omission_coverage"] == "8/8"

    # Committed evidence matches the current script and deterministic output.
    committed = json.loads(
        (BENCH_DIR / "result.json").read_text(encoding="utf-8")
    )
    script_sha = run_x07.script_sha256()
    assert summary["script_sha256"] == script_sha
    assert committed["script_sha256"] == script_sha
    assert committed["tokenizer_mode"] == "tiktoken"
    if summary["tokenizer_mode"] == committed["tokenizer_mode"]:
        assert summary == committed
    else:
        assert _strip_token_dependent_fields(summary) == _strip_token_dependent_fields(
            committed
        )

    # No wall-clock values in committed deterministic evidence.
    assert all("total_latency_ms" not in t for t in totals.values())
    assert all(
        "latency_ms" not in case[arm]
        for case in summary["cases"]
        for arm in _ARM_KEYS
    )


def test_x07_arm_c_visibility_excludes_citation_command_metadata(tmp_path) -> None:
    try:
        arc = run_x07.MiniARCArchive(tmp_path / "arc.sqlite")
    except sqlite3.OperationalError as exc:
        pytest.skip(f"SQLite FTS5 trigram unavailable: {exc}")
    try:
        text = "noise " * 200
        command = "ninja firmware_rev_2026_12_b"
        obs_id, _digest = arc.record(command, text, source_key="meta")
        cited = arc.cite(obs_id, command, text)
        preview = arc.preview(text)
        assert "firmware_rev_2026_12_b" in cited
        assert "firmware_rev_2026_12_b" not in preview
        visibility = run_x07._eval_visibility(
            preview, ["firmware_rev_2026_12_b"], []
        )
        assert visibility["facts_visible"] == 0
    finally:
        arc.close()
