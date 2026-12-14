"""WP-P1-01a reducer kernel contract tests (C08).

Pins the transition table, the authority lattice enforcement, pin
immutability, idempotent delta dedup, evidence-required completion, the
append-only interval semantics, parent-revision binding, the
delta-schema→state-kind map, provenance assignment and the
never-truncate conflicts rule. The exhaustive Authority × op
adversarial matrix and fork/merge land in WP-P1-01b.
"""
from __future__ import annotations

import pytest

from tameru.intent.reducer import MAX_OPS_PER_DELTA, Rejection, apply
from tameru.intent.state import Conflict, IntentState
from tameru.model.authority import Authority
from tameru.model.records import DeltaOperation, StateDelta


def _state() -> IntentState:
    return IntentState(branch="main", revision=0)


def _delta(state: IntentState, delta_id: str, authority: Authority,
           *ops: DeltaOperation) -> StateDelta:
    """A well-formed delta whose ``base_seq`` claims ``state`` as parent."""
    return StateDelta(
        delta_id=delta_id, branch=state.branch, base_seq=state.revision,
        authority=authority, operations=tuple(ops),
    )


def _add(target: str, kind: str = "task", digest: str = "x") -> DeltaOperation:
    return DeltaOperation(op="add", target=target, kind=kind, payload_digest=digest)


def _applied(state: IntentState, delta: StateDelta) -> IntentState:
    out = apply(state, delta)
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
    # replay dedup runs before the stale-parent check: the resent delta's
    # base_seq is now behind the revision, yet it stays an idempotent no-op.
    assert apply(s, d) is s


def test_stale_base_seq_rejected() -> None:
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("t1")))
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


def test_branch_mismatch_checked_before_dedup() -> None:
    d = _delta(_state(), "d1", Authority.USER, _add("t1"))
    s = _applied(_state(), d)
    # same delta_id on another branch must reject, not no-op silently.
    cross = StateDelta(
        delta_id="d1", branch="other", base_seq=0,
        authority=Authority.USER, operations=d.operations,
    )
    out = apply(s, cross)
    assert isinstance(out, Rejection) and out.reason == "branch-mismatch"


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
                            DeltaOperation(op="complete", target="t1", evidence=("e",))))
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
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("p1", kind="constraint")))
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
    s = _applied(_state(), _delta(_state(), "d1", Authority.USER, _add("p1", kind="constraint")))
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


# --- review follow-ups: kind map, evidence/provenance, conflicts ----------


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
    # transaction arrives — schema-valid input must produce a state, never
    # an exception.
    data = {
        "schema": "tameru.state-delta/1",
        "delta_id": "d1", "branch": "main", "base_seq": 0,
        "authority": "user",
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
    d = StateDelta(
        delta_id="d1", branch="main", base_seq=0, authority=Authority.USER,
        operations=(DeltaOperation(op="add", target="r1", kind=kind),),
    )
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


def test_unresolved_conflicts_are_never_truncated() -> None:
    conflicts = tuple(
        Conflict(conflict_id=f"c{i}", record_id="r", reason="merge-conflict")
        for i in range(40)
    )
    s = IntentState(branch="main", revision=0, conflicts=conflicts)
    out = _applied(s, _delta(s, "d1", Authority.USER, _add("t1")))
    assert len(out.conflicts) == 40
