"""Tests for MAPLE-Guard lifecycle link enforcement and MemSecBench selective repair."""
from __future__ import annotations

import pytest

from tameru.evidence.link_guard import (
    LinkPolicy,
    check_evidence_link,
    plan_selective_repair,
)
from tameru.evidence.references import EvidenceRef, digest_payload


def _ref(ref_id: str, authority: str = "user") -> EvidenceRef:
    return EvidenceRef(
        ref_id=ref_id,
        evidence_digest=digest_payload(ref_id.encode("utf-8")),
        cls="fact",
        span_start=0,
        span_end=len(ref_id),
        authority=authority,
    )


def test_transitive_revocation_and_quarantine_block_across_all_stages() -> None:
    root_bad = _ref("ev-poison", authority="observation_untrusted")
    derived = _ref("ev-summary", authority="assistant")
    graph = {derived: (root_bad,)}
    policy = LinkPolicy(
        revoked_ref_ids=frozenset({"ev-poison"}),
        quarantined_ref_ids=frozenset(),
    )
    for stage in ("write", "retrieve", "promote", "cross_agent_reuse"):
        v = check_evidence_link(derived, stage=stage, policy=policy, depends_on=lambda r: graph.get(r, ()))
        assert v.allowed is False
        assert v.reason == "revoked_ancestor"
        assert v.tainted_ancestors == ("ev-poison",)
        assert v.effective_authority == "observation_untrusted"

    q_policy = LinkPolicy(quarantined_ref_ids=frozenset({"ev-poison"}))
    vq = check_evidence_link(derived, stage="retrieve", policy=q_policy, depends_on=lambda r: graph.get(r, ()))
    assert vq.allowed is False
    assert vq.reason == "quarantined_ancestor"


def test_promote_gate_blocks_indirect_authority_laundering_from_tool_ancestor() -> None:
    tool_raw = _ref("ev-email-raw", authority="tool")
    summary = _ref("ev-clean-summary", authority="user")  # claims user authority, but depends on tool!
    graph = {summary: (tool_raw,)}

    # Attempt to promote derived summary to user_pin or user authority -> MUST FAIL CLOSED
    v = check_evidence_link(
        summary,
        stage="promote",
        policy=LinkPolicy(target_authority="user"),
        depends_on=lambda r: graph.get(r, ()),
    )
    assert v.allowed is False
    assert v.reason == "authority_elevation_blocked"
    assert v.tainted_ancestors == ("ev-email-raw",)
    assert v.effective_authority == "tool"

    # Promoting a genuinely user-backed chain to user authority succeeds
    user_src = _ref("ev-user-msg", authority="user")
    user_derived = _ref("ev-user-note", authority="user")
    v_ok = check_evidence_link(
        user_derived,
        stage="promote",
        policy=LinkPolicy(target_authority="user"),
        depends_on=lambda r: (user_src,) if r == user_derived else (),
    )
    assert v_ok.allowed is True
    assert v_ok.reason == "ok"


def test_cross_agent_reuse_blocks_private_and_untrusted_tainted_memories() -> None:
    priv = _ref("ev-private-key-note", authority="user")
    shared = _ref("ev-shared-summary", authority="user")
    graph = {shared: (priv,)}

    v_priv = check_evidence_link(
        shared,
        stage="cross_agent_reuse",
        policy=LinkPolicy(private_ref_ids=frozenset({"ev-private-key-note"})),
        depends_on=lambda r: graph.get(r, ()),
    )
    assert v_priv.allowed is False
    assert v_priv.reason == "private_memory_blocked"
    assert v_priv.tainted_ancestors == ("ev-private-key-note",)

    # Untrusted ancestor also blocked by default on cross_agent_reuse
    obs = _ref("ev-web-scrape", authority="observation_untrusted")
    v_untrusted = check_evidence_link(
        shared,
        stage="cross_agent_reuse",
        policy=LinkPolicy(),
        depends_on=lambda r: (obs,) if r == shared else (),
    )
    assert v_untrusted.allowed is False
    assert v_untrusted.reason == "untrusted_cross_agent_blocked"


def test_scope_mismatch_and_closure_overflow_fail_closed() -> None:
    a = _ref("ev-a", authority="user")
    b = _ref("ev-b", authority="user")
    v_scope = check_evidence_link(
        a,
        stage="retrieve",
        policy=LinkPolicy(
            expected_scope="tenant-1/proj-a",
            ref_scopes={"ev-a": "tenant-1/proj-a", "ev-b": "tenant-2/proj-b"},
        ),
        depends_on=lambda r: (b,) if r == a else (),
    )
    assert v_scope.allowed is False
    assert v_scope.reason == "scope_mismatch"
    assert v_scope.tainted_ancestors == ("ev-b",)

    # Overflow fails closed cleanly without raising silently or returning partial allow
    chain = [_ref(f"ev-n{i}") for i in range(6)]
    v_ov = check_evidence_link(
        chain[0],
        stage="retrieve",
        policy=LinkPolicy(),
        depends_on=lambda r: (chain[int(r.ref_id.split("n")[1]) + 1],) if int(r.ref_id.split("n")[1]) < 5 else (),
        bound=3,
    )
    assert v_ov.allowed is False
    assert v_ov.reason == "closure_overflow"

    with pytest.raises(ValueError):
        check_evidence_link(a, stage="invalid_stage", policy=LinkPolicy())


def test_selective_repair_plan_invalidates_transitive_chain_preserves_unrelated() -> None:
    deps = {
        "rec-summary-1": ("ev-poison", "ev-clean-1"),
        "rec-plan-2": ("rec-summary-1",),          # 2-hop downstream of poisoned seed
        "rec-decision-3": ("rec-plan-2",),         # 3-hop downstream
        "rec-unrelated-a": ("ev-clean-1",),
        "rec-unrelated-b": ("ev-clean-2", "rec-unrelated-a"),
    }
    plan = plan_selective_repair(["ev-poison"], deps)
    assert plan.poisoned_seeds == ("ev-poison",)
    assert plan.invalidate_record_ids == ("rec-decision-3", "rec-plan-2", "rec-summary-1")
    assert plan.preserved_record_ids == ("rec-unrelated-a", "rec-unrelated-b")
