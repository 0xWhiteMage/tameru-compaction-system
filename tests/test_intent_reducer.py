"""WP-P1-01a/P1-01b reducer kernel contract tests (C08).

Pins the transition table, the authority lattice enforcement, pin
immutability, idempotent delta dedup, evidence-required completion, and
the append-only interval semantics — plus the P1-01b surface: the
exhaustive Authority × op adversarial matrix, ``permission_ref`` host
grants and revocation, completion-evidence guards, explicit
``fork``/``merge`` branching, conflict-cap escalation, hand-off
materialisation, and seeded property tests.
"""
from __future__ import annotations

import random
from dataclasses import replace

import pytest

from tameru.intent.reducer import (
    MAX_CONFLICTS,
    MAX_OPS_PER_DELTA,
    TRANSITIONS,
    Rejection,
    TrustedContext,
    apply,
    fork,
    materialise_handoff,
    merge,
    record_conflict,
)
from tameru.intent.state import IntentRecord, IntentState
from tameru.model.authority import Authority
from tameru.model.records import DeltaOperation, StateDelta


def _state() -> IntentState:
    return IntentState(branch="main", revision=0)


def _delta(state: IntentState, delta_id: str, authority: Authority,
           *ops: DeltaOperation) -> StateDelta:
    return StateDelta(
        delta_id=delta_id, branch="main", base_seq=state.revision,
        authority=authority, operations=tuple(ops),
    )


def _add(target: str, kind: str = "task", digest: str = "x") -> DeltaOperation:
    return DeltaOperation(op="add", target=target, kind=kind, payload_digest=digest)


def _applied(state: IntentState, delta: StateDelta,
             trusted_ctx: TrustedContext | None = None) -> IntentState:
    out = apply(state, delta, trusted_ctx)
    assert not isinstance(out, Rejection), f"unexpected rejection: {out}"
    return out


def test_add_then_update_versions_intervals() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1")))
    s2 = _applied(s, _delta(s, "d2", Authority.USER,
                            DeltaOperation(op="update", target="t1", payload_digest="y")))
    old = [r for r in s2.records if r.record_id == "t1" and not r.current]
    new = s2.record("t1")
    assert len(old) == 1 and old[0].valid_to_revision == s2.revision
    assert new is not None and new.payload_digest == "y" and new.current


def test_duplicate_delta_id_is_noop() -> None:
    d = _delta(_state(), "d1", Authority.USER, _add("t1"))
    s = _applied(_state(), d)
    assert apply(s, d) is s


def test_unknown_target_rejected() -> None:
    out = apply(_state(), _delta(_state(), "d1", Authority.SYSTEM,
                                 DeltaOperation(op="update", target="ghost")))
    assert isinstance(out, Rejection) and out.reason == "unknown-target"


def test_add_existing_rejected() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1")))
    out = apply(s, _delta(s, "d2", Authority.USER, _add("t1")))
    assert isinstance(out, Rejection) and out.reason == "add-existing"


def test_terminal_record_accepts_no_update() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1")))
    s2 = _applied(s, _delta(s, "d2", Authority.USER,
                            DeltaOperation(op="complete", target="t1", evidence=("e",))),
                  TrustedContext(allowed_evidence_ids=frozenset({"e"})))
    out = apply(s2, _delta(s2, "d3", Authority.USER,
                           DeltaOperation(op="update", target="t1", payload_digest="z")))
    assert isinstance(out, Rejection) and out.reason == "illegal-transition"


@pytest.mark.parametrize("authority", [Authority.TOOL, Authority.OBSERVATION,
                                       Authority.OBSERVATION_UNTRUSTED])
def test_low_authority_cannot_mutate_user_record(authority: Authority) -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1")))
    out = apply(s, _delta(s, "d2", authority, DeltaOperation(op="retract", target="t1")))
    assert isinstance(out, Rejection) and out.reason == "authority-insufficient"


def test_system_can_mutate_user_record() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1")))
    s2 = _applied(s, _delta(s, "d2", Authority.SYSTEM,
                            DeltaOperation(op="update", target="t1", payload_digest="z")))
    assert s2.record("t1") is not None


def test_complete_requires_evidence() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1")))
    out = apply(s, _delta(s, "d2", Authority.USER, DeltaOperation(op="complete", target="t1")))
    assert isinstance(out, Rejection) and out.reason == "complete-requires-evidence"


def test_pin_blocks_non_supersede() -> None:
    s = IntentState(branch="main", revision=0)
    s = _applied(s, _delta(s, "d1", Authority.USER, _add("p1", kind="constraint")))
    # pin the record by rebuilding state with a pinned version
    rec = s.record("p1")
    assert rec is not None
    pinned = type(rec)(**{**rec.__dict__, "pinned": True})
    s = IntentState(branch="main", revision=s.revision,
                    records=tuple(pinned if r.record_id == "p1" and r.current else r
                                  for r in s.records),
                    applied_delta_ids=s.applied_delta_ids)
    out = apply(s, _delta(s, "d2", Authority.USER, DeltaOperation(op="retract", target="p1")))
    assert isinstance(out, Rejection) and out.reason == "pinned-immutable"


def test_pin_supersede_requires_user_or_higher() -> None:
    s = IntentState(branch="main", revision=0)
    s = _applied(s, _delta(s, "d1", Authority.USER, _add("p1", kind="constraint")))
    rec = s.record("p1")
    assert rec is not None
    pinned = type(rec)(**{**rec.__dict__, "pinned": True})
    s = IntentState(branch="main", revision=s.revision,
                    records=tuple(pinned if r.record_id == "p1" and r.current else r
                                  for r in s.records),
                    applied_delta_ids=s.applied_delta_ids)
    # assistant (model_proposal plane) cannot supersede a pin
    out = apply(s, _delta(s, "d2", Authority.ASSISTANT,
                          DeltaOperation(op="supersede", target="p1", payload_digest="z")))
    assert isinstance(out, Rejection) and out.reason in (
        "pin-requires-user-authority", "authority-insufficient",
    )
    # user can
    ok = apply(s, _delta(s, "d3", Authority.USER,
                         DeltaOperation(op="supersede", target="p1", payload_digest="z")))
    assert not isinstance(ok, Rejection)


def test_branch_mismatch_rejected() -> None:
    d = StateDelta(delta_id="d1", branch="other", base_seq=0,
                   authority=Authority.USER, operations=(_add("t1"),))
    out = apply(_state(), d)
    assert isinstance(out, Rejection) and out.reason == "branch-mismatch"


def test_ops_cap_enforced() -> None:
    ops = tuple(_add(f"t{i}") for i in range(MAX_OPS_PER_DELTA + 1))
    out = apply(_state(), _delta(_state(), "d1", Authority.USER, *ops))
    assert isinstance(out, Rejection) and out.reason == "delta-too-large"


def test_unknown_op_rejected() -> None:
    out = apply(_state(), _delta(_state(), "d1", Authority.USER,
                                 DeltaOperation(op="nuke", target="t1")))
    assert isinstance(out, Rejection) and out.reason == "unknown-op"


def test_invalidate_never_touches_unrelated() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("h1", kind="hypothesis")))
    s = _applied(s, _delta(s, "d2", Authority.USER, _add("c1", kind="constraint")))
    s2 = _applied(s, _delta(s, "d3", Authority.USER,
                            DeltaOperation(op="invalidate", target="h1")))
    constraint = s2.record("c1")
    assert constraint is not None and constraint.status == "active"


# ---------------------------------------------------------------- WP-P1-01b

def _delta_on(state: IntentState, branch: str, delta_id: str,
              authority: Authority, *ops: DeltaOperation) -> StateDelta:
    return StateDelta(delta_id=delta_id, branch=branch,
                      base_seq=state.revision,
                      authority=authority, operations=tuple(ops))


def _with_records(state: IntentState, records: tuple[IntentRecord, ...]) -> IntentState:
    return IntentState(
        branch=state.branch, revision=state.revision, records=records,
        conflicts=state.conflicts, applied_delta_ids=state.applied_delta_ids,
        lineage=state.lineage, needs_clarification=state.needs_clarification,
        revoked_permissions=state.revoked_permissions, gc_roots=state.gc_roots,
        parents=state.parents,
    )


def _mutate_current(state: IntentState, record_id: str, **changes: object) -> IntentState:
    out = tuple(
        replace(r, **changes) if r.record_id == record_id and r.current else r
        for r in state.records
    )
    return _with_records(state, out)


def _perm_state() -> IntentState:
    return _applied(_state(), _delta(_state(), 
        "d1", Authority.SYSTEM,
        DeltaOperation(op="add", target="perm.shell", kind="permission",
                       payload_digest="p")))


# ------------------------------------------------- Authority x op matrix

MATRIX_OPS = ("add", "update", "complete", "supersede", "retract",
              "invalidate", "reopen", "block")


@pytest.mark.parametrize("pinned", [False, True])
@pytest.mark.parametrize("authority", list(Authority))
@pytest.mark.parametrize("op", MATRIX_OPS)
def test_authority_op_matrix(authority: Authority, op: str, pinned: bool) -> None:
    """Every (Authority, op) pair against a user-authored record: low
    authority can never demote, retract, invalidate, block, reopen or
    supersede it; pins tighten further; the outcome vocabulary is closed."""
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1", kind="task")))
    if pinned:
        s = _mutate_current(s, "t1", pinned=True)
    record = s.record("t1")
    assert record is not None
    evidence = ("ev1",) if op == "complete" else ()
    delta = _delta(s, "d2", authority,
                   DeltaOperation(op=op, target="t1", payload_digest="z",
                                  evidence=evidence))
    out = apply(s, delta,
                TrustedContext(allowed_evidence_ids=frozenset({"ev1"})))

    if op == "add":
        expected = "add-existing"
    elif TRANSITIONS.get((op, record.status)) is None:
        expected = "illegal-transition"
    elif int(authority) > int(Authority.parse(record.authority)):
        expected = "authority-insufficient"
    elif pinned and op != "supersede":
        expected = "pinned-immutable"
    elif pinned and (authority == Authority.OBSERVATION_UNTRUSTED
                     or int(authority) > int(Authority.USER)):
        expected = "pin-requires-user-authority"
    else:
        expected = None

    tag = f"{authority.name}/{op}/pinned={pinned}"
    if expected is None:
        assert not isinstance(out, Rejection), f"{tag}: {out}"
        new = out.record("t1")
        assert new is not None
        assert new.authority == record.authority  # authority never elevates
        assert new.pinned == pinned
        assert TRANSITIONS[(op, record.status)] == new.status
    else:
        assert isinstance(out, Rejection) and out.reason == expected, f"{tag}: {out}"


def test_model_proposal_cannot_supersede_user_instruction() -> None:
    """Named adversarial case: a C17 model_proposal delta can never
    supersede a user_instruction record."""
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("goal1", kind="goal")))
    out = apply(s, _delta(s, "d2", Authority.ASSISTANT,
                          DeltaOperation(op="supersede", target="goal1",
                                         payload_digest="z")))
    assert isinstance(out, Rejection)
    assert out.reason in ("authority-insufficient", "user-record-immutable")


def test_derived_record_superseded_by_user_instruction() -> None:
    """Positive control: a derived (observation-authored) record may be
    superseded by a USER instruction — higher authority always may."""
    s = _applied(_state(), _delta(_state(), 
        "d1", Authority.OBSERVATION, _add("h1", kind="hypothesis")))
    rec = s.record("h1")
    assert rec is not None and rec.provenance == "derived"
    out = apply(s, _delta(s, "d2", Authority.USER,
                          DeltaOperation(op="supersede", target="h1",
                                         payload_digest="z")))
    assert not isinstance(out, Rejection)
    assert out.record("h1") is not None
    assert out.record("h1").status == "superseded"  # type: ignore[union-attr]


def test_assistant_mutation_of_derived_needs_policy_grant() -> None:
    s = _applied(_state(), _delta(_state(), 
        "d1", Authority.OBSERVATION, _add("h1", kind="hypothesis")))
    op = DeltaOperation(op="update", target="h1", payload_digest="z")
    denied = apply(s, _delta(s, "d2", Authority.ASSISTANT, op))
    assert isinstance(denied, Rejection)
    assert denied.reason == "derived-requires-policy-grant"
    granted = apply(s, _delta(s, "d2", Authority.ASSISTANT, op),
                    TrustedContext(allow_derived_proposal=True))
    assert not isinstance(granted, Rejection)


def test_assistant_mutation_of_model_proposal_record_allowed() -> None:
    """Same-plane refinement: an ASSISTANT delta may update a record it
    proposed itself (equal authority, model_proposal provenance)."""
    s = _applied(_state(), _delta(_state(), 
        "d1", Authority.ASSISTANT, _add("p1", kind="task")))
    rec = s.record("p1")
    assert rec is not None and rec.provenance == "model_proposal"
    out = apply(s, _delta(s, "d2", Authority.ASSISTANT,
                          DeltaOperation(op="update", target="p1",
                                         payload_digest="z")))
    assert not isinstance(out, Rejection)


def test_user_provenance_record_immutable_to_proposal() -> None:
    """Defense in depth: even a user-provenance record carrying weak
    authority fields can never be mutated by a model proposal."""
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("u1", kind="task")))
    s = _mutate_current(s, "u1", provenance="user", authority="assistant")
    out = apply(s, _delta(s, "d2", Authority.ASSISTANT,
                          DeltaOperation(op="update", target="u1",
                                         payload_digest="z")))
    assert isinstance(out, Rejection)
    assert out.reason == "user-record-immutable"


# ------------------------------------------------------- permission_ref

def test_permission_ref_host_add_and_provenance() -> None:
    s = _perm_state()
    rec = s.record("perm.shell")
    assert rec is not None
    assert rec.kind == "permission_ref" and rec.provenance == "host"


@pytest.mark.parametrize("authority", [
    Authority.USER_PIN, Authority.USER, Authority.ASSISTANT,
    Authority.TOOL, Authority.OBSERVATION, Authority.OBSERVATION_UNTRUSTED,
])
def test_permission_ref_add_requires_host_authority(authority: Authority) -> None:
    out = apply(_state(), _delta(_state(), 
        "d1", authority,
        DeltaOperation(op="add", target="perm.x", kind="permission")))
    assert isinstance(out, Rejection)
    assert out.reason == "permission-requires-host-authority"


def test_permission_ref_retract_revokes_and_gates_regrant() -> None:
    s = _perm_state()
    s2 = _applied(s, _delta(s, "d2", Authority.SYSTEM,
                            DeltaOperation(op="retract", target="perm.shell")))
    assert "perm.shell" in s2.revoked_permissions
    assert s2.record("perm.shell") is not None
    assert s2.record("perm.shell").status == "retracted"  # type: ignore[union-attr]

    add = DeltaOperation(op="add", target="perm.shell", kind="permission")
    low = apply(s2, _delta(s2, "d3", Authority.USER, add))
    assert isinstance(low, Rejection)
    assert low.reason == "permission-requires-host-authority"
    no_grant = apply(s2, _delta(s2, "d4", Authority.SYSTEM, add))
    assert isinstance(no_grant, Rejection)
    assert no_grant.reason == "permission-requires-host-grant"
    regranted = apply(s2, _delta(s2, "d5", Authority.SYSTEM, add),
                      TrustedContext(host_permission_grant=True))
    assert not isinstance(regranted, Rejection)
    assert "perm.shell" not in regranted.revoked_permissions
    rec = regranted.record("perm.shell")
    assert rec is not None and rec.status == "active"
    currents = [r for r in regranted.records
                if r.record_id == "perm.shell" and r.current]
    assert len(currents) == 1


def test_permission_ref_invalidate_also_revokes() -> None:
    s = _perm_state()
    s2 = _applied(s, _delta(s, "d2", Authority.SYSTEM,
                            DeltaOperation(op="invalidate", target="perm.shell")))
    assert "perm.shell" in s2.revoked_permissions


@pytest.mark.parametrize("revoke_op", ["retract", "invalidate"])
def test_permission_ref_reopen_of_revoked_requires_fresh_grant(revoke_op: str) -> None:
    """Reopening a revoked permission is a re-grant: it needs the same
    fresh host grant as the add-resurrection path, never a silent reopen."""
    s = _perm_state()
    s2 = _applied(s, _delta(s, "d2", Authority.SYSTEM,
                            DeltaOperation(op=revoke_op, target="perm.shell")))
    assert "perm.shell" in s2.revoked_permissions
    out = apply(s2, _delta(s2, "d3", Authority.SYSTEM,
                           DeltaOperation(op="reopen", target="perm.shell")),
                TrustedContext())
    assert isinstance(out, Rejection)
    assert out.reason == "permission-requires-host-grant"
    ok = apply(s2, _delta(s2, "d3", Authority.SYSTEM,
                          DeltaOperation(op="reopen", target="perm.shell")),
               TrustedContext(host_permission_grant=True))
    assert not isinstance(ok, Rejection)
    assert "perm.shell" not in ok.revoked_permissions
    rec = ok.record("perm.shell")
    assert rec is not None and rec.status == "active"


def test_permission_ref_reopen_of_unrevoked_needs_no_grant() -> None:
    """A blocked (never revoked) permission reopens without any grant."""
    s = _perm_state()
    s2 = _applied(s, _delta(s, "d2", Authority.SYSTEM,
                            DeltaOperation(op="block", target="perm.shell")))
    assert "perm.shell" not in s2.revoked_permissions
    out = apply(s2, _delta(s2, "d3", Authority.SYSTEM,
                           DeltaOperation(op="reopen", target="perm.shell")))
    assert not isinstance(out, Rejection)
    assert "perm.shell" not in out.revoked_permissions
    rec = out.record("perm.shell")
    assert rec is not None and rec.status == "active"


def test_permission_ref_update_does_not_revoke() -> None:
    s = _perm_state()
    s2 = _applied(s, _delta(s, "d2", Authority.SYSTEM,
                            DeltaOperation(op="update", target="perm.shell",
                                           payload_digest="p2")))
    assert "perm.shell" not in s2.revoked_permissions


def test_permission_ref_readd_as_other_kind_still_blocked() -> None:
    """A revoked permission id cannot be smuggled back as a task."""
    s = _perm_state()
    s2 = _applied(s, _delta(s, "d2", Authority.SYSTEM,
                            DeltaOperation(op="retract", target="perm.shell")))
    out = apply(s2, _delta(s2, "d3", Authority.SYSTEM,
                           DeltaOperation(op="add", target="perm.shell",
                                          kind="task")))
    assert isinstance(out, Rejection)
    assert out.reason == "add-existing"


# --------------------------------------------------- completion evidence

def _task_state() -> IntentState:
    return _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1", kind="task")))


def test_complete_evidence_unresolved() -> None:
    s = _task_state()
    out = apply(s, _delta(s, "d2", Authority.USER,
                          DeltaOperation(op="complete", target="t1",
                                         evidence=("e1",))),
                TrustedContext(allowed_evidence_ids=frozenset({"e2"})))
    assert isinstance(out, Rejection) and out.reason == "evidence-unresolved"


def test_complete_evidence_allowed_set_accepts() -> None:
    s = _task_state()
    out = apply(s, _delta(s, "d2", Authority.USER,
                          DeltaOperation(op="complete", target="t1",
                                         evidence=("e1", "e2"))),
                TrustedContext(allowed_evidence_ids=frozenset({"e1", "e2"})))
    assert not isinstance(out, Rejection)


def test_complete_evidence_blocked() -> None:
    s = _task_state()
    out = apply(s, _delta(s, "d2", Authority.USER,
                          DeltaOperation(op="complete", target="t1",
                                         evidence=("e1",))),
                TrustedContext(allowed_evidence_ids=frozenset({"e1"}),
                               blocked_evidence_ids=frozenset({"e1"})))
    assert isinstance(out, Rejection) and out.reason == "evidence-blocked"


def test_complete_untrusted_only_rejected_on_task() -> None:
    s = _task_state()
    out = apply(s, _delta(s, "d2", Authority.USER,
                          DeltaOperation(op="complete", target="t1",
                                         evidence=("e1",))),
                TrustedContext(allowed_evidence_ids=frozenset({"e1"}),
                               untrusted_only_evidence_ids=frozenset({"e1"})))
    assert isinstance(out, Rejection) and out.reason == "evidence-untrusted-only"


def test_complete_untrusted_only_rejected_on_constraint() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("c1", kind="constraint")))
    out = apply(s, _delta(s, "d2", Authority.USER,
                          DeltaOperation(op="complete", target="c1",
                                         evidence=("e1",))),
                TrustedContext(allowed_evidence_ids=frozenset({"e1"}),
                               untrusted_only_evidence_ids=frozenset({"e1"})))
    assert isinstance(out, Rejection) and out.reason == "evidence-untrusted-only"


def test_complete_untrusted_only_rejected_on_goal() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("g1", kind="goal")))
    out = apply(s, _delta(s, "d2", Authority.USER,
                          DeltaOperation(op="complete", target="g1",
                                         evidence=("e1",))),
                TrustedContext(allowed_evidence_ids=frozenset({"e1"}),
                               untrusted_only_evidence_ids=frozenset({"e1"})))
    assert isinstance(out, Rejection) and out.reason == "evidence-untrusted-only"


def test_complete_untrusted_only_allowed_on_unpinned_hypothesis() -> None:
    """The guard is precise: unpinned non-constraint kinds may complete on
    untrusted-only evidence."""
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("h1", kind="hypothesis")))
    out = apply(s, _delta(s, "d2", Authority.USER,
                          DeltaOperation(op="complete", target="h1",
                                         evidence=("e1",))),
                TrustedContext(allowed_evidence_ids=frozenset({"e1"}),
                               untrusted_only_evidence_ids=frozenset({"e1"})))
    assert not isinstance(out, Rejection)


def test_complete_mixed_evidence_not_untrusted_only() -> None:
    s = _task_state()
    out = apply(s, _delta(s, "d2", Authority.USER,
                          DeltaOperation(op="complete", target="t1",
                                         evidence=("e1", "e2"))),
                TrustedContext(allowed_evidence_ids=frozenset({"e1", "e2"}),
                               untrusted_only_evidence_ids=frozenset({"e1"})))
    assert not isinstance(out, Rejection)


# ---------------------------------------------------------- stale parent

def test_stale_parent_rejected_and_dedup_wins() -> None:
    s = _task_state()
    d = _delta(s, "d2", Authority.USER,
               DeltaOperation(op="update", target="t1", payload_digest="z"))
    out = apply(s, d, expected_parent_revision=99)
    assert isinstance(out, Rejection) and out.reason == "stale-parent"
    ok = apply(s, d, expected_parent_revision=s.revision)
    assert not isinstance(ok, Rejection)
    # a replayed delta is an idempotent no-op even with a stale claim
    again = apply(ok, d, expected_parent_revision=99)
    assert again is ok


# ------------------------------------------------------------- conflicts

def test_record_conflict_escalates_at_cap() -> None:
    s = _task_state()
    for i in range(MAX_CONFLICTS + 3):
        s = record_conflict(s, "t1", f"reason-{i}")
    # the cap escalates, it never truncates: every unresolved entry stays
    assert len(s.conflicts) == MAX_CONFLICTS + 3
    assert s.needs_clarification is True


def test_record_conflict_below_cap_no_flag() -> None:
    s = record_conflict(_task_state(), "t1", "ambiguous-goal")
    assert len(s.conflicts) == 1
    assert s.conflicts[0].reason == "ambiguous-goal"
    assert s.needs_clarification is False
    assert s.parents == (("main", 1),)


def test_record_conflict_replay_dedups_identical_entry() -> None:
    s = _task_state()
    once = record_conflict(s, "t1", "ambiguous-goal", ("main",))
    assert once.revision == s.revision + 1
    # identical unresolved content is the same open issue — replay is a
    # no-op, not a second entry and not a revision bump
    assert record_conflict(once, "t1", "ambiguous-goal", ("main",)) is once
    # a different reason, record or lineage set is a distinct conflict
    assert record_conflict(once, "t1", "other", ("main",)) is not once
    assert record_conflict(once, "t2", "ambiguous-goal", ("main",)) is not once
    assert record_conflict(once, "t1", "ambiguous-goal", ("dev",)) is not once


# ----------------------------------------------------------------- fork

def test_fork_creates_lineage_and_isolates_branch() -> None:
    base = _task_state()
    dev = fork(base, "dev")
    assert not isinstance(dev, Rejection)
    assert dev.branch == "dev" and dev.revision == 0
    assert dev.lineage == ("main", "dev")
    assert dev.parents == (("main", base.revision),)
    # inherited currents re-anchor to the child's revision-0 baseline and
    # take the child's branch coordinate; closed versions keep their
    # parent-lineage coordinates verbatim
    assert dev.records == tuple(
        replace(r, valid_from_revision=0, branch="dev") if r.current else r
        for r in base.records
    )
    # a main-branch delta does not apply on the fork
    out = apply(dev, _delta(dev, "d2", Authority.USER,
                            DeltaOperation(op="update", target="t1",
                                           payload_digest="z")))
    assert isinstance(out, Rejection) and out.reason == "branch-mismatch"
    # a dev-branch delta applies and leaves main untouched
    s2 = _applied(dev, _delta_on(dev, "dev", "d2", Authority.USER,
                                 DeltaOperation(op="update", target="t1",
                                                payload_digest="z")))
    assert s2.record("t1") is not None
    assert base.record("t1") is not None
    assert base.record("t1").payload_digest != "z"  # type: ignore[union-attr]


@pytest.mark.parametrize("name", ["", "main", "dev"])
def test_fork_rejects_invalid_branch(name: str) -> None:
    s = _task_state()
    dev = fork(s, "dev")
    assert not isinstance(dev, Rejection)
    out = fork(dev if name == "dev" else s, name)
    assert isinstance(out, Rejection) and out.reason == "invalid-branch"


def test_fork_first_update_never_closes_backward_interval() -> None:
    # a record created after parent revision 1 must not get an end before
    # its start when the child's first delta mutates it
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1")))
    s = _applied(s, _delta(s, "d2", Authority.USER, _add("t2")))
    dev = fork(s, "dev")
    assert not isinstance(dev, Rejection)
    dev2 = _applied(dev, _delta_on(dev, "dev", "d3", Authority.USER,
                                   DeltaOperation(op="update", target="t2",
                                                  payload_digest="z")))
    versions = [r for r in dev2.records if r.record_id == "t2"]
    assert all(r.valid_to_revision is None
               or r.valid_from_revision < r.valid_to_revision
               for r in versions)
    closed = [r for r in versions if not r.current]
    assert len(closed) == 1
    assert closed[0].valid_from_revision == 0 and closed[0].valid_to_revision == 1


def test_fork_rejects_name_retained_by_merged_history() -> None:
    # dev's closed intervals keep their branch coordinate after the merge
    # drops 'dev' from lineage; reusing the name would give dev@1 two
    # different versions of the same record
    target = _applied(_state(), _delta(_state(), "m1", Authority.USER,
                                       _add("g1", kind="goal", digest="g")))
    source = fork(target, "dev")
    assert not isinstance(source, Rejection)
    source = _applied(source, _delta_on(source, "dev", "d1", Authority.USER,
                                        _add("t1", digest="A")))
    source = _applied(source, _delta_on(source, "dev", "d2", Authority.USER,
                                        DeltaOperation(op="update", target="t1",
                                                       payload_digest="B")))
    merged = merge(target, source)
    assert not isinstance(merged, Rejection)
    assert "dev" not in merged.lineage
    assert any(r.branch == "dev" for r in merged.records)
    out = fork(merged, "dev")
    assert isinstance(out, Rejection) and out.reason == "invalid-branch"
    # an unused name still forks normally
    ok = fork(merged, "dev2")
    assert not isinstance(ok, Rejection)


def test_fork_allows_name_when_merge_retained_no_intervals() -> None:
    # a fork that never wrote anything merges back leaving no dev-tagged
    # intervals behind, so the name is free for a genuinely new branch
    base = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1")))
    source = fork(base, "dev")
    assert not isinstance(source, Rejection)
    merged = merge(base, source)
    assert not isinstance(merged, Rejection)
    assert not any(r.branch == "dev" for r in merged.records)
    out = fork(merged, "dev")
    assert not isinstance(out, Rejection)


# ----------------------------------------------------------------- merge

def _fork_pair() -> tuple[IntentState, IntentState]:
    base = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1", kind="task")))
    target = base
    source = fork(base, "dev")
    assert not isinstance(source, Rejection)
    return target, source


def test_merge_same_branch_rejected() -> None:
    s = _task_state()
    out = merge(s, s)
    assert isinstance(out, Rejection) and out.reason == "same-branch"


def test_merge_non_conflicting_union() -> None:
    target, source = _fork_pair()
    source = _applied(source, _delta_on(source, "dev", "d2", Authority.USER,
                                        _add("t2", kind="task")))
    target = _applied(target, _delta(target, "d3", Authority.USER,
                                     _add("t3", kind="task")))
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    assert out.branch == "main" and out.revision == target.revision + 1
    assert out.parents == (("main", target.revision), ("dev", source.revision))
    assert out.record("t1") is not None and out.record("t1").payload_digest == "x"  # type: ignore[union-attr]
    assert out.record("t2") is not None and out.record("t3") is not None
    assert out.conflicts == ()
    assert out.applied_delta_ids == {"d1", "d2", "d3"}


def test_merge_complete_vs_retract_conflicts() -> None:
    target, source = _fork_pair()
    target = _applied(target, _delta(target, "d2", Authority.USER,
                                     DeltaOperation(op="complete", target="t1",
                                                    evidence=("e1",))),
                      TrustedContext(allowed_evidence_ids=frozenset({"e1"})))
    source = _applied(source, _delta_on(source, "dev", "d3", Authority.USER,
                                        DeltaOperation(op="retract", target="t1")))
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    # target's completion wins mechanically; the divergence is a conflict
    rec = out.record("t1")
    assert rec is not None and rec.status == "complete"
    assert len(out.conflicts) == 1
    conflict = out.conflicts[0]
    assert conflict.record_id == "t1"
    assert set(conflict.lineages) == {"main", "dev"}
    # the merged-in lineage stays a GC root while the conflict references it
    assert "dev" in out.gc_roots


def test_merge_complete_different_evidence_conflicts() -> None:
    target, source = _fork_pair()
    target = _applied(target, _delta(target, "d2", Authority.USER,
                                     DeltaOperation(op="complete", target="t1",
                                                    evidence=("e1",))),
                      TrustedContext(allowed_evidence_ids=frozenset({"e1"})))
    source = _applied(source, _delta_on(source, "dev", "d3", Authority.USER,
                                        DeltaOperation(op="complete", target="t1",
                                                       evidence=("e2",))),
                      TrustedContext(allowed_evidence_ids=frozenset({"e2"})))
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    assert len(out.conflicts) == 1
    assert out.record("t1") is not None
    assert out.record("t1").evidence == ("e1",)  # type: ignore[union-attr]


def test_merge_identical_change_is_not_a_conflict() -> None:
    target, source = _fork_pair()
    op = DeltaOperation(op="update", target="t1", payload_digest="same")
    target = _applied(target, _delta(target, "d2", Authority.USER, op))
    source = _applied(source, _delta_on(source, "dev", "d3", Authority.USER, op))
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    assert out.conflicts == ()
    currents = [r for r in out.records if r.record_id == "t1" and r.current]
    assert len(currents) == 1
    assert currents[0].payload_digest == "same"


def test_merge_dedup_lineage_union() -> None:
    """A delta_id applied on either parent stays deduped after the merge."""
    target, source = _fork_pair()
    shared = _delta_on(source, "dev", "shared-d", Authority.USER, _add("t2", kind="task"))
    source = _applied(source, shared)
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    # the source-side id is in the merged dedup set: replaying the dev
    # delta itself rejects branch-mismatch (branch scope precedes dedup),
    # while a main delta reusing the id is an idempotent no-op
    replay = apply(out, shared)
    assert isinstance(replay, Rejection) and replay.reason == "branch-mismatch"
    reused = _delta(out, "shared-d", Authority.USER, _add("t9", kind="task"))
    assert apply(out, reused) is out
    # and a target-side delta id is equally deduped
    t_delta = _delta(target, "td", Authority.USER,
                     DeltaOperation(op="update", target="t1", payload_digest="q"))
    target2 = _applied(target, t_delta)
    out2 = merge(target2, source)
    assert not isinstance(out2, Rejection)
    assert apply(out2, t_delta) is out2


def test_merge_revoked_permissions_union() -> None:
    """Revoked ids union across lineages: target-side revocations carry
    over, and a permission granted-then-revoked entirely on the source
    branch imports already fail-closed."""
    base = _applied(_state(), _delta(_state(),
        "d1", Authority.SYSTEM,
        DeltaOperation(op="add", target="perm.a", kind="permission")))
    target = _applied(base, _delta(base,
        "d2", Authority.SYSTEM,
        DeltaOperation(op="retract", target="perm.a")))
    source = fork(base, "dev")
    assert not isinstance(source, Rejection)
    source = _applied(source, _delta_on(source, "dev", "d3", Authority.SYSTEM,
        DeltaOperation(op="add", target="perm.b", kind="permission")))
    source = _applied(source, _delta_on(source, "dev", "d4", Authority.SYSTEM,
        DeltaOperation(op="retract", target="perm.b")))
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    assert out.revoked_permissions == {"perm.a", "perm.b"}
    # perm.b's merged current is the source's retracted version — nothing grants
    rec = out.record("perm.b")
    assert rec is not None and rec.status == "retracted"


def test_merge_active_target_vs_retracted_source_permission_fails_closed() -> None:
    """Target keeps the grant active while source retracts it: the merged
    revoked-union would leave an active permission marked revoked, so the
    merge rejects and both parents stay available for clarification."""
    base = _perm_state()
    target = base
    source = fork(base, "dev")
    assert not isinstance(source, Rejection)
    source = _applied(source, _delta_on(source, "dev", "d2", Authority.SYSTEM,
                                        DeltaOperation(op="retract",
                                                       target="perm.shell")))
    out = merge(target, source)
    assert isinstance(out, Rejection)
    assert out.reason == "permission-revocation-conflict"


def test_merge_retracted_target_vs_active_source_permission_stays_revoked() -> None:
    """The mirror case merges safely: the target's retracted chain wins the
    conflict, the id stays in the revoked union, and nothing grants."""
    base = _perm_state()
    target = _applied(base, _delta(base, "d2", Authority.SYSTEM,
                                   DeltaOperation(op="retract",
                                                  target="perm.shell")))
    source = fork(base, "dev")
    assert not isinstance(source, Rejection)
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    assert "perm.shell" in out.revoked_permissions
    assert len(out.conflicts) == 1
    rec = out.record("perm.shell")
    assert rec is not None and rec.status == "retracted"


def test_merge_imported_current_opens_at_merge_revision() -> None:
    target, source = _fork_pair()
    for i in range(3):
        source = _applied(source, _delta_on(
            source, "dev", f"d{i + 2}", Authority.USER, _add(f"s{i + 1}")))
    # source head is revision 3; the target stays at revision 1, so the
    # merge lands on target revision 2
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    assert out.revision == 2
    imported = out.record("s3")
    assert imported is not None and imported.valid_from_revision == 2
    # a later target update closes a valid interval, never a backward one
    out2 = _applied(out, _delta(out, "d9", Authority.USER,
                                DeltaOperation(op="update", target="s3",
                                               payload_digest="z")))
    versions = [r for r in out2.records if r.record_id == "s3"]
    assert all(r.valid_to_revision is None
               or r.valid_from_revision < r.valid_to_revision
               for r in versions)


def _versions_at(state: IntentState, record_id: str, branch: str,
                 revision: int) -> list[IntentRecord]:
    """Record versions covering ``revision`` in ``branch``'s coordinates."""
    return [
        r for r in state.records
        if r.record_id == record_id and r.branch == branch
        and r.valid_from_revision <= revision
        and (r.valid_to_revision is None or revision < r.valid_to_revision)
    ]


def test_merge_source_only_closed_history_keeps_branch_coordinates() -> None:
    # a source-only record's closed intervals are expressed in source
    # revisions; importing them verbatim must not let them overlap the
    # re-anchored current when read against target revisions
    target = _applied(_state(), _delta(_state(), "m1", Authority.USER,
                                       _add("g1", kind="goal", digest="g")))
    source = fork(target, "dev")
    assert not isinstance(source, Rejection)
    source = _applied(source, _delta_on(source, "dev", "d1", Authority.USER,
                                        _add("t1", digest="A")))
    source = _applied(source, _delta_on(source, "dev", "d2", Authority.USER,
                                        DeltaOperation(op="update", target="t1",
                                                       payload_digest="B")))
    source = _applied(source, _delta_on(source, "dev", "d3", Authority.USER,
                                        DeltaOperation(op="update", target="t1",
                                                       payload_digest="C")))
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    versions = [r for r in out.records if r.record_id == "t1"]
    # closed history stays in dev coordinates; the imported current is in
    # main coordinates at the merge revision — no shared coordinate space
    assert [r.payload_digest for r in versions if not r.current] == ["A", "B"]
    assert all(r.branch == "dev" for r in versions if not r.current)
    current = out.record("t1")
    assert current is not None and current.payload_digest == "C"
    assert current.branch == "main" and current.valid_from_revision == out.revision
    # per-branch reconstruction is unambiguous: main@merge sees only C,
    # while the dev-tagged closed history still reconstructs dev's own
    # past — A at dev rev 1, B at dev rev 2 — with no overlap against
    # the re-anchored current
    assert [r.payload_digest for r in _versions_at(out, "t1", "main", out.revision)] == ["C"]
    assert [r.payload_digest for r in _versions_at(out, "t1", "dev", 1)] == ["A"]
    assert [r.payload_digest for r in _versions_at(out, "t1", "dev", 2)] == ["B"]


def test_merge_rebased_fork_close_keeps_branch_coordinates() -> None:
    # the child's first update closes the fork-rebased interval in dev
    # coordinates; merging the matching-edit chain back must keep that
    # closed version tagged dev so it cannot read as main history
    target, source = _fork_pair()
    source = _applied(source, _delta_on(source, "dev", "d2", Authority.USER,
                                        DeltaOperation(op="update", target="t1",
                                                       payload_digest="y")))
    source = _applied(source, _delta_on(source, "dev", "d3", Authority.USER,
                                        DeltaOperation(op="update", target="t1",
                                                       payload_digest="x")))
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    assert out.conflicts == ()
    versions = [r for r in out.records if r.record_id == "t1"]
    closed = [r for r in versions if not r.current]
    # dev's two closed versions travel with dev coordinates; every
    # current in the merged state carries the target's coordinate
    assert len(closed) == 2 and all(r.branch == "dev" for r in closed)
    assert all(r.branch == "main" for r in versions if r.current)
    # main@1 sees the inherited 'x' current only — dev's [0,1) close is
    # not main revision 0/1 history
    assert [r.payload_digest for r in _versions_at(out, "t1", "main", 1)] == ["x"]
    assert _versions_at(out, "t1", "main", 0) == []


def test_merge_same_id_different_kind_is_a_conflict() -> None:
    # same record id added as different kinds on each branch: kinds are
    # distinct record kinds, so the divergence must surface as a conflict
    # instead of silently dropping the source record
    target = _applied(_state(), _delta(_state(), "d1", Authority.USER,
                                       _add("release", kind="task")))
    source = fork(_state(), "dev")
    assert not isinstance(source, Rejection)
    source = _applied(source, _delta_on(source, "dev", "d2", Authority.USER,
                                        _add("release", kind="goal")))
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    assert len(out.conflicts) == 1
    assert out.conflicts[0].record_id == "release"
    rec = out.record("release")
    assert rec is not None and rec.kind == "task"
    assert "dev" in out.gc_roots


def test_merge_conflicts_cap_escalates() -> None:
    target, source = _fork_pair()
    for i in range(MAX_CONFLICTS - 1):
        target = record_conflict(target, f"c{i}", "noise")
    for i in range(4):
        source = record_conflict(source, f"s{i}", "noise")
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    # 31 target + 4 source conflicts all survive the merge — the cap
    # raises the host-visible flag instead of dropping entries
    assert len(out.conflicts) == MAX_CONFLICTS + 3
    assert out.needs_clarification is True


def test_merge_preserves_existing_gc_roots() -> None:
    target, source = _fork_pair()
    target = record_conflict(target, "t1", "stale", lineages=("old-line",))
    out = merge(target, source)
    assert not isinstance(out, Rejection)
    assert "old-line" in out.gc_roots


# ------------------------------------------------------- hand-off

def test_materialise_handoff_excludes_permissions() -> None:
    s = _perm_state()
    s = _applied(s, _delta(s, "d2", Authority.USER, _add("t1", kind="task")))
    s = _applied(s, _delta(s, "d3", Authority.USER, _add("c1", kind="constraint")))
    s = record_conflict(s, "c1", "ambiguous")
    s = _mutate_current(s, "c1", pinned=True)
    handoff = materialise_handoff(s)
    assert handoff.branch == "main" and handoff.revision == s.revision
    assert all(r.kind != "permission_ref" for r in handoff.records)
    assert any(r.record_id == "t1" for r in handoff.records)
    assert any(r.record_id == "c1" and r.pinned for r in handoff.records)
    # historical versions travel too — retract the task, it must persist
    s2 = _applied(s, _delta(s, "d4", Authority.USER,
                            DeltaOperation(op="retract", target="t1")))
    handoff2 = materialise_handoff(s2)
    assert any(r.record_id == "t1" and not r.current for r in handoff2.records)
    assert handoff2.conflicts == s2.conflicts
    assert handoff2.lineage == s2.lineage
    assert handoff2.parents == s2.parents


# ------------------------------------------- review follow-ups


@pytest.mark.parametrize("wire_kind,state_kind", [
    ("goal", "goal"),
    ("constraint", "constraint"),
    ("fact", "fact"),
    ("hypothesis", "hypothesis"),
    ("task", "task"),
    ("decision", "decision"),
    ("permission", "permission_ref"),
])
def test_every_schema_kind_maps_to_state_kind(wire_kind: str, state_kind: str) -> None:
    # through the validating record constructor, exactly as a prepared
    # transaction arrives — schema-valid input must produce a state,
    # never an exception. ``permission`` needs host authority.
    authority = "system" if wire_kind == "permission" else "user"
    data = {
        "schema": "tameru.state-delta/1",
        "delta_id": "d1", "branch": "main", "base_seq": 0,
        "authority": authority,
        "operations": [{"op": "add", "target": "r1", "kind": wire_kind}],
    }
    delta = StateDelta.from_dict(data)
    out = apply(_state(), delta)
    assert not isinstance(out, Rejection), f"{wire_kind} rejected: {out}"
    record = out.record("r1")
    assert record is not None and record.kind == state_kind


@pytest.mark.parametrize("kind", ["bogus", "plan_dependency", "evidence", "permission_ref"])
def test_kind_outside_wire_vocabulary_rejected(kind: str) -> None:
    # state-only kinds and unknown spellings are not wire kinds: typed
    # rejection, never a ValueError out of the record constructor.
    d = _delta(_state(), "d1", Authority.USER,
               DeltaOperation(op="add", target="r1", kind=kind))
    out = apply(_state(), d)
    assert isinstance(out, Rejection) and out.reason == "unknown-kind"


def test_add_preserves_evidence_refs() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER,
                                  DeltaOperation(op="add", target="t1", kind="task",
                                                 evidence=("ev1", "ev2"))))
    record = s.record("t1")
    assert record is not None and record.evidence == ("ev1", "ev2")


@pytest.mark.parametrize("authority,expected", [
    (Authority.USER, "user"),
    (Authority.USER_PIN, "user"),
    (Authority.ASSISTANT, "model_proposal"),
    (Authority.SYSTEM, "host"),
    (Authority.DEVELOPER, "host"),
    (Authority.TOOL, "derived"),
    (Authority.OBSERVATION, "derived"),
    (Authority.OBSERVATION_UNTRUSTED, "derived"),
])
def test_add_provenance_follows_delta_authority(authority: Authority, expected: str) -> None:
    s = _applied(_state(), _delta(_state(), "d1", authority, _add("t1")))
    record = s.record("t1")
    assert record is not None and record.provenance == expected


def test_stale_base_seq_rejected() -> None:
    s = _task_state()
    stale = StateDelta(
        delta_id="d2", branch="main", base_seq=0, authority=Authority.USER,
        operations=(DeltaOperation(op="update", target="t1", payload_digest="y"),),
    )
    out = apply(s, stale)
    assert isinstance(out, Rejection) and out.reason == "stale-parent"


def test_future_base_seq_rejected() -> None:
    out = apply(_state(), StateDelta(
        delta_id="d1", branch="main", base_seq=7, authority=Authority.USER,
        operations=(_add("t1"),),
    ))
    assert isinstance(out, Rejection) and out.reason == "stale-parent"


def test_wrong_branch_reused_id_rejected_not_deduped() -> None:
    d = _delta(_state(), "d1", Authority.USER, _add("t1"))
    s = _applied(_state(), d)
    # same delta_id on another branch must reject, not no-op silently —
    # branch scope is checked before replay dedup.
    cross = StateDelta(
        delta_id="d1", branch="other", base_seq=0,
        authority=Authority.USER, operations=d.operations,
    )
    out = apply(s, cross)
    assert isinstance(out, Rejection) and out.reason == "branch-mismatch"


def test_complete_without_context_is_deny_by_default() -> None:
    s = _task_state()
    delta = _delta(s, "d2", Authority.USER,
                   DeltaOperation(op="complete", target="t1", evidence=("e1",)))
    for ctx in (None, TrustedContext(),
                TrustedContext(allowed_evidence_ids=None),
                TrustedContext(allowed_evidence_ids=frozenset())):
        out = apply(s, delta, ctx)
        assert isinstance(out, Rejection) and out.reason == "evidence-unresolved"


# --------------------------------------------------------- properties

def _random_delta(rng: random.Random, delta_id: str, branch: str,
                  authority: Authority, record_ids: list[str],
                  base_seq: int) -> StateDelta:
    ops: list[DeltaOperation] = []
    for _ in range(rng.randint(1, 4)):
        choice = rng.random()
        target = rng.choice(record_ids) if record_ids and choice < 0.8 else f"n{rng.randint(0, 30)}"
        op = rng.choice(["add", "update", "complete", "supersede",
                         "retract", "invalidate", "reopen", "block"])
        if op == "add":
            ops.append(DeltaOperation(op="add", target=target,
                                      kind=rng.choice(["task", "goal", "constraint",
                                                       "hypothesis", "decision"]),
                                      payload_digest=f"p{rng.randint(0, 9)}"))
        elif op == "complete":
            ops.append(DeltaOperation(op=op, target=target,
                                      evidence=(f"e{rng.randint(0, 5)}",)))
        else:
            ops.append(DeltaOperation(op=op, target=target,
                                      payload_digest=f"p{rng.randint(0, 9)}"))
    return StateDelta(delta_id=delta_id, branch=branch, base_seq=base_seq,
                      authority=authority, operations=tuple(ops))


# every evidence id the generator can mint — the allow-list that keeps
# completion coverage under deny-by-default evidence resolution
_PROP_EVIDENCE = frozenset({f"e{i}" for i in range(6)})
_PROP_CTX = TrustedContext(allowed_evidence_ids=_PROP_EVIDENCE)


def _random_sequence(seed: int, ndeltas: int) -> tuple[IntentState, list[StateDelta]]:
    rng = random.Random(seed)
    authorities = [Authority.SYSTEM, Authority.USER, Authority.USER_PIN,
                   Authority.ASSISTANT, Authority.TOOL, Authority.OBSERVATION]
    state = IntentState(branch="main", revision=0)
    deltas: list[StateDelta] = []
    ids: list[str] = []
    for i in range(ndeltas):
        d = _random_delta(rng, f"d{i}", "main",
                          rng.choice(authorities), ids, state.revision)
        for op in d.operations:
            if op.op == "add" and op.target not in ids:
                ids.append(op.target)
        out = apply(state, d, _PROP_CTX)
        if not isinstance(out, Rejection):
            state = out
        deltas.append(d)
    return state, deltas


def test_random_sequences_never_elevate_or_drop_pins() -> None:
    for seed in (1, 7, 42):
        state, _ = _random_sequence(seed, 60)
        by_id: dict[str, set[str]] = {}
        pinned_ids: set[str] = set()
        for r in state.records:
            by_id.setdefault(r.record_id, set()).add(r.authority)
            if r.pinned:
                pinned_ids.add(r.record_id)
        # authority of a record never changes across its versions
        assert all(len(v) == 1 for v in by_id.values())
        # every pinned record still has a live current version
        for rid in pinned_ids:
            cur = state.record(rid)
            assert cur is not None and cur.pinned


def test_reapply_cycles_preserve_authoritative_records() -> None:
    state, deltas = _random_sequence(99, 40)
    applied_ids = state.applied_delta_ids
    authoritative = {
        r.record_id for r in state.records
        if r.current and int(Authority.parse(r.authority)) <= int(Authority.USER)
    }
    applied = [d for d in deltas if d.delta_id in applied_ids]
    for _ in range(20):
        for d in applied:
            out = apply(state, d, _PROP_CTX)
            assert out is state  # every replayed applied delta is a dedup no-op
    for rid in authoritative:
        assert state.record(rid) is not None


def test_duplicate_interleaved_replay_identical_state() -> None:
    """Reapplying the applied subsequence — including immediate duplicates
    — yields the identical IntentState (dedup is idempotent)."""
    _, deltas = _random_sequence(5, 30)
    clean = IntentState(branch="main", revision=0)
    applied: list[StateDelta] = []
    for d in deltas:
        out = apply(clean, d, _PROP_CTX)
        if not isinstance(out, Rejection):
            clean = out
            applied.append(d)
    messy = IntentState(branch="main", revision=0)
    for d in applied:
        for _ in range(2):  # every delta twice, back to back
            out = apply(messy, d, _PROP_CTX)
            if not isinstance(out, Rejection):
                messy = out
    assert messy == clean


# ------------------------------------------- merge dedup & apply intervals


def test_merge_repeated_merges_deduplicate_conflict_ids_and_avoid_false_cap() -> None:
    target, source = _fork_pair()
    target = _applied(target, _delta(target, "d2", Authority.USER,
                                     DeltaOperation(op="update", target="t1",
                                                    payload_digest="main-v")))
    source = _applied(source, _delta_on(source, "dev", "d3", Authority.USER,
                                        DeltaOperation(op="update", target="t1",
                                                       payload_digest="dev-v")))

    merged = target
    for i in range(MAX_CONFLICTS + 5):
        source = _applied(source, _delta_on(
            source, "dev", f"ds-{i}", Authority.USER, _add(f"s{i}", digest=f"v{i}")))
        out = merge(merged, source)
        assert not isinstance(out, Rejection)
        merged = out

    assert len(merged.conflicts) == 1
    assert merged.conflicts[0].conflict_id == "merge:main:dev:t1"
    assert merged.needs_clarification is False
    assert "dev" in merged.gc_roots


def test_merge_max_conflicts_trips_only_on_distinct_conflicts() -> None:
    target, source = _fork_pair()
    target = _applied(target, _delta(target, "d2", Authority.USER,
                                     DeltaOperation(op="update", target="t1",
                                                    payload_digest="main-v")))
    source = _applied(source, _delta_on(source, "dev", "d3", Authority.USER,
                                        DeltaOperation(op="update", target="t1",
                                                       payload_digest="dev-v")))
    merged = merge(target, source)
    assert not isinstance(merged, Rejection)
    for i in range(MAX_CONFLICTS - 2):
        merged = record_conflict(merged, f"other-{i}", "noise")
    assert len(merged.conflicts) == MAX_CONFLICTS - 1
    assert merged.needs_clarification is False

    # re-merging the same unresolved divergence must not duplicate or trip the cap
    again = merge(merged, source)
    assert not isinstance(again, Rejection)
    assert len(again.conflicts) == MAX_CONFLICTS - 1
    assert again.needs_clarification is False

    # a genuinely distinct divergence does push the count to MAX_CONFLICTS
    merged_t2 = _applied(again, _delta(again, "d4", Authority.USER,
                                       _add("t2", digest="main-t2")))
    source_t2 = _applied(source, _delta_on(source, "dev", "d5", Authority.USER,
                                           _add("t2", digest="dev-t2")))
    tripped = merge(merged_t2, source_t2)
    assert not isinstance(tripped, Rejection)
    assert len(tripped.conflicts) == MAX_CONFLICTS
    assert tripped.needs_clarification is True


def test_apply_rejects_duplicate_target_in_single_delta() -> None:
    base = _task_state()
    ctx = TrustedContext(allowed_evidence_ids=frozenset({"e1"}),
                         host_permission_grant=True)

    cases = [
        ("add+update", base, Authority.USER, "t2", (
            _add("t2", digest="a"),
            DeltaOperation(op="update", target="t2", payload_digest="b"),
        )),
        ("update+update", base, Authority.USER, "t1", (
            DeltaOperation(op="update", target="t1", payload_digest="a"),
            DeltaOperation(op="update", target="t1", payload_digest="b"),
        )),
        ("update+complete", base, Authority.USER, "t1", (
            DeltaOperation(op="update", target="t1", payload_digest="a"),
            DeltaOperation(op="complete", target="t1", evidence=("e1",)),
        )),
        ("add+add", base, Authority.USER, "t2", (
            _add("t2", digest="a"),
            _add("t2", digest="b"),
        )),
        ("retract+resurrect-perm", _perm_state(), Authority.SYSTEM, "perm.shell", (
            DeltaOperation(op="retract", target="perm.shell"),
            DeltaOperation(op="add", target="perm.shell", kind="permission"),
        )),
    ]

    for label, state, authority, dup_target, ops in cases:
        out = apply(state, _delta(state, f"d-{label}", authority, *ops), ctx)
        assert isinstance(out, Rejection), f"{label}: expected Rejection, got {out}"
        assert out.reason == "duplicate-target", f"{label}: {out}"
        assert out.detail == dup_target, f"{label}: {out}"

    # distinct targets in one multi-op delta still apply cleanly with valid intervals
    ok = _applied(base, _delta(base, "d-distinct", Authority.USER,
                               DeltaOperation(op="update", target="t1", payload_digest="y"),
                               _add("t2", digest="z")))
    assert ok.record("t1") is not None and ok.record("t1").payload_digest == "y"  # type: ignore[union-attr]
    assert ok.record("t2") is not None and ok.record("t2").payload_digest == "z"  # type: ignore[union-attr]
    assert all(r.valid_to_revision is None or r.valid_from_revision < r.valid_to_revision
               for r in ok.records)


def test_random_sequences_never_emit_zero_width_closed_intervals() -> None:
    for seed in (1, 7, 42):
        state, _ = _random_sequence(seed, 60)
        assert all(
            r.valid_to_revision is None or r.valid_from_revision < r.valid_to_revision
            for r in state.records
        )



