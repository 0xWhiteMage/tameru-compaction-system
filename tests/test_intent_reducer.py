"""WP-P1-01a reducer kernel contract tests (C08).

Pins the transition table, the authority lattice enforcement, pin
immutability, idempotent delta dedup, evidence-required completion, and
the append-only interval semantics. The exhaustive Authority × op
adversarial matrix and fork/merge land in WP-P1-01b.
"""
from __future__ import annotations

import pytest

from tameru.intent.reducer import MAX_OPS_PER_DELTA, Rejection, apply
from tameru.intent.state import IntentState
from tameru.model.authority import Authority
from tameru.model.records import DeltaOperation, StateDelta


def _state() -> IntentState:
    return IntentState(branch="main", revision=0)


def _delta(delta_id: str, authority: Authority, *ops: DeltaOperation) -> StateDelta:
    return StateDelta(
        delta_id=delta_id, branch="main", base_seq=0,
        authority=authority, operations=tuple(ops),
    )


def _add(target: str, kind: str = "task", digest: str = "x") -> DeltaOperation:
    return DeltaOperation(op="add", target=target, kind=kind, payload_digest=digest)


def _applied(state: IntentState, delta: StateDelta) -> IntentState:
    out = apply(state, delta)
    assert not isinstance(out, Rejection), f"unexpected rejection: {out}"
    return out


def test_add_then_update_versions_intervals() -> None:
    s = _applied(_state(), _delta("d1", Authority.USER, _add("t1")))
    s2 = _applied(s, _delta("d2", Authority.USER,
                            DeltaOperation(op="update", target="t1", payload_digest="y")))
    old = [r for r in s2.records if r.record_id == "t1" and not r.current]
    new = s2.record("t1")
    assert len(old) == 1 and old[0].valid_to_revision == s2.revision
    assert new is not None and new.payload_digest == "y" and new.current


def test_duplicate_delta_id_is_noop() -> None:
    d = _delta("d1", Authority.USER, _add("t1"))
    s = _applied(_state(), d)
    assert apply(s, d) is s


def test_unknown_target_rejected() -> None:
    out = apply(_state(), _delta("d1", Authority.SYSTEM,
                                 DeltaOperation(op="update", target="ghost")))
    assert isinstance(out, Rejection) and out.reason == "unknown-target"


def test_add_existing_rejected() -> None:
    s = _applied(_state(), _delta("d1", Authority.USER, _add("t1")))
    out = apply(s, _delta("d2", Authority.USER, _add("t1")))
    assert isinstance(out, Rejection) and out.reason == "add-existing"


def test_terminal_record_accepts_no_update() -> None:
    s = _applied(_state(), _delta("d1", Authority.USER, _add("t1")))
    s2 = _applied(s, _delta("d2", Authority.USER,
                            DeltaOperation(op="complete", target="t1", evidence=("e",))))
    out = apply(s2, _delta("d3", Authority.USER,
                           DeltaOperation(op="update", target="t1", payload_digest="z")))
    assert isinstance(out, Rejection) and out.reason == "illegal-transition"


@pytest.mark.parametrize("authority", [Authority.TOOL, Authority.OBSERVATION,
                                       Authority.OBSERVATION_UNTRUSTED])
def test_low_authority_cannot_mutate_user_record(authority: Authority) -> None:
    s = _applied(_state(), _delta("d1", Authority.USER, _add("t1")))
    out = apply(s, _delta("d2", authority, DeltaOperation(op="retract", target="t1")))
    assert isinstance(out, Rejection) and out.reason == "authority-insufficient"


def test_system_can_mutate_user_record() -> None:
    s = _applied(_state(), _delta("d1", Authority.USER, _add("t1")))
    s2 = _applied(s, _delta("d2", Authority.SYSTEM,
                            DeltaOperation(op="update", target="t1", payload_digest="z")))
    assert s2.record("t1") is not None


def test_complete_requires_evidence() -> None:
    s = _applied(_state(), _delta("d1", Authority.USER, _add("t1")))
    out = apply(s, _delta("d2", Authority.USER, DeltaOperation(op="complete", target="t1")))
    assert isinstance(out, Rejection) and out.reason == "complete-requires-evidence"


def test_pin_blocks_non_supersede() -> None:
    s = IntentState(branch="main", revision=0)
    s = _applied(s, _delta("d1", Authority.USER, _add("p1", kind="constraint")))
    # pin the record by rebuilding state with a pinned version
    rec = s.record("p1")
    assert rec is not None
    pinned = type(rec)(**{**rec.__dict__, "pinned": True})
    s = IntentState(branch="main", revision=s.revision,
                    records=tuple(pinned if r.record_id == "p1" and r.current else r
                                  for r in s.records),
                    applied_delta_ids=s.applied_delta_ids)
    out = apply(s, _delta("d2", Authority.USER, DeltaOperation(op="retract", target="p1")))
    assert isinstance(out, Rejection) and out.reason == "pinned-immutable"


def test_pin_supersede_requires_user_or_higher() -> None:
    s = IntentState(branch="main", revision=0)
    s = _applied(s, _delta("d1", Authority.USER, _add("p1", kind="constraint")))
    rec = s.record("p1")
    assert rec is not None
    pinned = type(rec)(**{**rec.__dict__, "pinned": True})
    s = IntentState(branch="main", revision=s.revision,
                    records=tuple(pinned if r.record_id == "p1" and r.current else r
                                  for r in s.records),
                    applied_delta_ids=s.applied_delta_ids)
    # assistant (model_proposal plane) cannot supersede a pin
    out = apply(s, _delta("d2", Authority.ASSISTANT,
                          DeltaOperation(op="supersede", target="p1", payload_digest="z")))
    assert isinstance(out, Rejection) and out.reason in (
        "pin-requires-user-authority", "authority-insufficient",
    )
    # user can
    ok = apply(s, _delta("d3", Authority.USER,
                         DeltaOperation(op="supersede", target="p1", payload_digest="z")))
    assert not isinstance(ok, Rejection)


def test_branch_mismatch_rejected() -> None:
    d = StateDelta(delta_id="d1", branch="other", base_seq=0,
                   authority=Authority.USER, operations=(_add("t1"),))
    out = apply(_state(), d)
    assert isinstance(out, Rejection) and out.reason == "branch-mismatch"


def test_ops_cap_enforced() -> None:
    ops = tuple(_add(f"t{i}") for i in range(MAX_OPS_PER_DELTA + 1))
    out = apply(_state(), _delta("d1", Authority.USER, *ops))
    assert isinstance(out, Rejection) and out.reason == "delta-too-large"


def test_unknown_op_rejected() -> None:
    out = apply(_state(), _delta("d1", Authority.USER,
                                 DeltaOperation(op="nuke", target="t1")))
    assert isinstance(out, Rejection) and out.reason == "unknown-op"


def test_invalidate_never_touches_unrelated() -> None:
    s = _applied(_state(), _delta("d1", Authority.USER, _add("h1", kind="hypothesis")))
    s = _applied(s, _delta("d2", Authority.USER, _add("c1", kind="constraint")))
    s2 = _applied(s, _delta("d3", Authority.USER,
                            DeltaOperation(op="invalidate", target="h1")))
    constraint = s2.record("c1")
    assert constraint is not None and constraint.status == "active"
