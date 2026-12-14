"""WP-P0-06 part 2: adoption reconciliation — proposal is never applied."""
from __future__ import annotations

import pytest

from tameru.context_planner.v2.adoption import (
    CandidateOutcome, ProposalCandidate, proposal_digest_for, reconcile,
)

KW = dict(session_scope="s", branch="b", parent_revision=1,
          proposal_digest="0" * 64, cache_state_at_apply="warm",
          config_digest="ab" * 8)


def test_ad10_prepared_never_counts_as_applied():
    for stage in ("attempted", "prepared", "verified", "committed"):
        r = reconcile([CandidateOutcome("c1", stage, "ok")], **KW)
        assert r.realised_count() == 0, stage
        assert r.reconciliation in ("none", "partial")


def test_host_applied_requires_confirmation():
    with pytest.raises(ValueError):
        reconcile([CandidateOutcome("c1", "host_applied", "ok", host_confirmed=False)], **KW)


def test_full_funnel_counts_monotone():
    r = reconcile([
        CandidateOutcome("a", "host_applied", "ok", host_confirmed=True),
        CandidateOutcome("b", "verified", "ok"),
        CandidateOutcome("c", "rejected", "negative_ev"),
        CandidateOutcome("d", "fallback", "fail_open"),
    ], **KW)
    c = r.counts
    assert c["considered"] == 4
    assert c["host_applied"] == 1 and c["rejected"] == 1 and c["fallback"] == 1
    for earlier, later in zip(("considered", "eligible", "attempted", "prepared", "verified", "committed"),
                              ("eligible", "attempted", "prepared", "verified", "committed", "host_applied")):
        assert c[later] <= c[earlier]


def test_funnel_violation_impossible_by_construction():
    # monotone counting is structural: stages derive from furthest position
    r = reconcile([CandidateOutcome("a", "prepared", "ok")], **KW)
    assert r.counts["prepared"] == 1 and r.counts["verified"] == 0
    assert r.counts["considered"] == r.counts["eligible"] == r.counts["attempted"] == 1


def test_reconciliation_labels():
    full = reconcile([CandidateOutcome("a", "host_applied", "ok", host_confirmed=True)], **KW)
    assert full.reconciliation == "applied"
    empty = reconcile([], **KW)
    assert empty.reconciliation == "unknown"
    partial = reconcile([
        CandidateOutcome("a", "host_applied", "ok", host_confirmed=True),
        CandidateOutcome("b", "committed", "ok"),
    ], **KW)
    assert partial.reconciliation == "partial"


def _cand(cid: str, **over) -> ProposalCandidate:
    base = dict(candidate_id=cid, action="extract", position=1024,
                content_digest="ab" * 32, provenance="planner-v2")
    base.update(over)
    return ProposalCandidate(**base)


def test_proposal_digest_binds_content_and_provenance():
    ab = [_cand("a"), _cand("b")]
    d1 = proposal_digest_for(ab, policy_id="p", parent_revision=1)
    d2 = proposal_digest_for(list(reversed(ab)), policy_id="p", parent_revision=1)
    assert d1 == d2  # order-independent — same set, same proposal
    d3 = proposal_digest_for(ab, policy_id="p", parent_revision=2)
    assert d1 != d3  # revision-bound: replays are distinguishable
    d4 = proposal_digest_for([_cand("a")], policy_id="p", parent_revision=1)
    assert d1 != d4
    d5 = proposal_digest_for(ab, policy_id="q", parent_revision=1)
    assert d1 != d5  # policy-bound


def test_proposal_digest_mutation_regression():
    # Same candidate ids, materially different proposals: every bound field
    # must change the digest, or a host confirmation could reconcile
    # against a different proposal than the one prepared.
    base = [_cand("a"), _cand("b")]
    d1 = proposal_digest_for(base, policy_id="p", parent_revision=1)
    mutations = [
        [_cand("a", action="keep"), _cand("b")],
        [_cand("a", position=2048), _cand("b")],
        [_cand("a", content_digest="cd" * 32), _cand("b")],
        [_cand("a", provenance="host-supplied"), _cand("b")],
        [_cand("a"), _cand("b", action="restore")],
    ]
    for mutated in mutations:
        assert proposal_digest_for(mutated, policy_id="p", parent_revision=1) != d1
