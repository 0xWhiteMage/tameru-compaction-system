"""WP-P1-03 tests: evidence.reactivation evaluate() — selective repair.

Covers the pure evaluator (bounded traversal, per-kind repair rules,
blocklist/revocation enforcement, flip-loop and work-cap guards,
fail-closed auth) plus end-to-end wiring: RepairPlan deltas through the
C08 reducer (idempotent ``delta_id`` replay) and ``blocklist_additions``
persisted as GC-proof pinned blobs in ``MemoryStore``.
"""
from __future__ import annotations

import random

from support.auth import mint_auth
from tameru.evidence.reactivation import (
    EVENT_KINDS,
    MAX_FLIP_COUNT,
    CheckpointView,
    ReactivationEvent,
    RecordView,
    evaluate,
)
from tameru.intent.reducer import Rejection, apply, record_conflict
from tameru.intent.state import IntentRecord, IntentState
from tameru.model.authority import Authority
from tameru.model.records import AuthContext
from tameru.storage import (
    BlobPolicy,
    BlobRef,
    MemoryStore,
    Rejected,
    ScopeKey,
)


# ----------------------------------------------------------------- helpers


def _auth(
    branch: str = "main",
    principal: str = "tester",
    rights: frozenset[str] = frozenset({"read", "write"}),
) -> AuthContext:
    return AuthContext(
        principal=principal, rights=rights,
        branch=branch, epoch=1)


def _irec(
    record_id: str,
    kind: str,
    status: str,
    *,
    authority: str = "user",
    pinned: bool = False,
    evidence: tuple[str, ...] = (),
    branch: str = "main",
) -> IntentRecord:
    return IntentRecord(
        record_id=record_id, kind=kind, status=status, authority=authority,
        payload_digest=f"d:{record_id}", valid_from_revision=1,
        branch=branch, pinned=pinned, evidence=tuple(evidence),
        provenance="derived" if kind in ("hypothesis", "decision") else "host")


def _view(
    rec: IntentRecord,
    *,
    depends_on: tuple[str, ...] = (),
    flip_count: int = 0,
    last_versions: tuple[str, ...] = (),
) -> RecordView:
    return RecordView(
        record_id=rec.record_id, kind=rec.kind, status=rec.status,
        authority=rec.authority, pinned=rec.pinned,
        evidence_refs=rec.evidence, depends_on_records=depends_on,
        flip_count=flip_count, last_evidence_versions=last_versions)


def _checkpoint(
    records: tuple[RecordView, ...],
    *,
    branch: str = "main",
    revision: int = 5,
    evidence_deps: tuple[tuple[str, tuple[str, ...]], ...] = (),
    blocklist: frozenset[str] = frozenset(),
    revoked_refs: frozenset[str] = frozenset(),
    derived_caches: tuple[tuple[str, tuple[str, ...]], ...] = (),
) -> CheckpointView:
    return CheckpointView(
        branch=branch, revision=revision, records=records,
        evidence_deps=evidence_deps, blocklist=blocklist,
        revoked_refs=revoked_refs, derived_caches=derived_caches)


def _event(
    kind: str,
    *,
    event_id: str = "ev-1",
    branch: str = "main",
    authority: Authority = Authority.USER,
    target_refs: tuple[str, ...] = (),
    replacement_refs: tuple[str, ...] = (),
    target_records: tuple[str, ...] = (),
    evidence_digest: str | None = None,
    reason: str = "",
) -> ReactivationEvent:
    return ReactivationEvent(
        event_id=event_id, kind=kind, branch=branch, authority=authority,
        target_refs=target_refs, replacement_refs=replacement_refs,
        target_records=target_records, evidence_digest=evidence_digest,
        reason=reason)


def _op_targets(plan, op: str | None = None) -> set[str]:
    out: set[str] = set()
    for d in plan.deltas:
        for o in d.operations:
            if op is None or o.op == op:
                out.add(o.target)
    return out


def _state_with(records: tuple[IntentRecord, ...]) -> IntentState:
    return IntentState(branch="main", revision=5, records=records)


def _apply_plan(state: IntentState, plan) -> IntentState:
    out = state
    for d in plan.deltas:
        res = apply(out, d)
        assert not isinstance(res, Rejection), f"delta rejected: {res}"
        out = res
    for c in plan.conflicts:
        out = record_conflict(out, c.record_id, c.reason, c.lineages)
    return out


# ------------------------------------------------------- file_version_changed


def test_file_version_changed_repairs_selectively() -> None:
    goal = _irec("g1", "goal", "active")
    constraint = _irec("c1", "constraint", "active")
    task = _irec("t1", "task", "complete", evidence=("ev-old",))
    hyp = _irec("h1", "hypothesis", "active", evidence=("ev-old",))
    hyp2 = _irec("h2", "hypothesis", "active", evidence=("ev-old-2",))
    task3 = _irec("t3", "task", "complete")
    unrelated = _irec("t2", "task", "complete", evidence=("ev-x",))
    views = (
        _view(goal), _view(constraint), _view(task), _view(hyp),
        _view(hyp2), _view(task3, depends_on=("h1",)), _view(unrelated),
    )
    cp = _checkpoint(
        views,
        evidence_deps=(("ev-old", ("ev-old-2",)), ("ev-old-2", ())),
    )
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-old",),
               replacement_refs=("ev-new",), reason="file rotated"),
        cp, _auth())

    assert plan.rejected_reason is None
    assert _op_targets(plan, "invalidate") == {"h1", "h2"}
    assert _op_targets(plan, "reopen") == {"t1", "t3"}
    # recovery prefers replacement refs and respects the byte budget
    assert [r.ref_id for r in plan.recovery_requests] == ["ev-new"]
    assert plan.recovery_requests[0].byte_budget == 65_536
    assert plan.work_truncated is False
    assert plan.allow_size_increase is True


def test_file_version_changed_apply_leaves_unrelated_untouched() -> None:
    records = (
        _irec("g1", "goal", "active"),
        _irec("c1", "constraint", "active"),
        _irec("t1", "task", "complete", evidence=("ev-old",)),
        _irec("h1", "hypothesis", "active", evidence=("ev-old",)),
        _irec("t2", "task", "complete", evidence=("ev-x",)),
    )
    views = tuple(_view(r) for r in records)
    cp = _checkpoint(views)
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-old",),
               replacement_refs=("ev-new",)), cp, _auth())
    new_state = _apply_plan(_state_with(records), plan)

    assert new_state.record("h1") is not None
    assert new_state.record("h1").status == "invalidated"  # type: ignore[union-attr]
    assert new_state.record("t1") is not None
    assert new_state.record("t1").status == "active"  # type: ignore[union-attr]
    for rid in ("g1", "c1", "t2"):
        before = next(r for r in records if r.record_id == rid)
        after = new_state.record(rid)
        assert after is not None
        assert (after.status, after.evidence, after.payload_digest) == (
            before.status, before.evidence, before.payload_digest)


def test_file_version_changed_flip_loop_emits_conflict() -> None:
    task = _irec("t1", "task", "complete", evidence=("ev-a",))
    view = _view(task, flip_count=MAX_FLIP_COUNT,
                 last_versions=("ev-a", "ev-b"))
    cp = _checkpoint((view,))
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-a",),
               replacement_refs=("ev-b",)), cp, _auth())
    # flipping back to a seen version at the cap: conflict, no auto-repair
    assert _op_targets(plan) == set()
    assert [c.reason for c in plan.conflicts] == ["repair-flip-loop"]
    assert plan.conflicts[0].record_id == "t1"


def test_file_version_changed_flip_beyond_max_stops() -> None:
    hyp = _irec("h1", "hypothesis", "active", evidence=("ev-a",))
    view = _view(hyp, flip_count=MAX_FLIP_COUNT + 1,
                 last_versions=("ev-z",))
    cp = _checkpoint((view,))
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-a",),
               replacement_refs=("ev-new",)), cp, _auth())
    assert _op_targets(plan) == set()
    assert [c.reason for c in plan.conflicts] == ["repair-flip-loop"]


def test_file_version_change_new_version_at_cap_repairs() -> None:
    hyp = _irec("h1", "hypothesis", "active", evidence=("ev-a",))
    view = _view(hyp, flip_count=MAX_FLIP_COUNT, last_versions=("ev-z",))
    cp = _checkpoint((view,))
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-a",),
               replacement_refs=("ev-brand-new",)), cp, _auth())
    # at the cap but flipping to an unseen version: repair still allowed
    assert _op_targets(plan, "invalidate") == {"h1"}
    assert plan.conflicts == ()


# -------------------------------------------------------- contradictory_result


def test_contradictory_result_evidenced_conflict() -> None:
    hyp = _irec("h1", "hypothesis", "active", evidence=("ev-a",))
    cp = _checkpoint((_view(hyp),))
    plan = evaluate(
        _event("contradictory_result", target_refs=("ev-a",),
               replacement_refs=("ev-contradict",)), cp, _auth())
    assert _op_targets(plan, "invalidate") == {"h1"}
    assert [c.reason for c in plan.conflicts] == ["evidenced-contradiction"]
    assert plan.conflicts[0].evidence_refs == ("ev-contradict",)
    assert [r.ref_id for r in plan.recovery_requests] == ["ev-contradict"]


def test_contradictory_result_digest_only_conflict() -> None:
    hyp = _irec("h1", "hypothesis", "active", evidence=("ev-a",))
    cp = _checkpoint((_view(hyp),))
    plan = evaluate(
        _event("contradictory_result", target_refs=("ev-a",),
               evidence_digest="ab" * 32), cp, _auth())
    assert [c.reason for c in plan.conflicts] == ["evidenced-contradiction"]
    assert plan.conflicts[0].evidence_refs == ("ev-a",)


def test_contradictory_result_no_evidence_no_conflict() -> None:
    hyp = _irec("h1", "hypothesis", "active", evidence=("ev-a",))
    cp = _checkpoint((_view(hyp),))
    plan = evaluate(
        _event("contradictory_result", target_refs=("ev-a",)), cp, _auth())
    # negative control: never invent a conflict without contradicting proof
    assert plan.conflicts == ()
    assert plan.recovery_requests == ()


# ------------------------------------------------------------------ goal_changed


def test_goal_changed_reopens_dependent_tasks_only() -> None:
    goal = _irec("g1", "goal", "active")
    task = _irec("t1", "task", "complete")
    hyp = _irec("h1", "hypothesis", "active")
    other_goal = _irec("g2", "goal", "active")
    other_task = _irec("t2", "task", "complete")
    views = (
        _view(goal), _view(task, depends_on=("g1",)),
        _view(hyp, depends_on=("g1",)),
        _view(other_goal), _view(other_task),
    )
    cp = _checkpoint(views)
    plan = evaluate(
        _event("goal_changed", target_records=("g1",),
               reason="user changed objective"), cp, _auth())
    assert _op_targets(plan, "reopen") == {"t1"}
    assert _op_targets(plan, "invalidate") == {"h1"}
    # the changed goal itself and every unrelated record: zero ops
    assert "g1" not in _op_targets(plan)
    assert "g2" not in _op_targets(plan)
    assert "t2" not in _op_targets(plan)
    assert plan.recovery_requests == ()


# --------------------------------------------------------------- explicit_reopen


def test_explicit_reopen_reopens_and_recovers_clean_refs() -> None:
    task = _irec("t1", "task", "complete", evidence=("ev-a", "ev-revoked"))
    hyp = _irec("h1", "hypothesis", "retracted", evidence=("ev-b",))
    pinned = _irec("p1", "task", "complete", pinned=True, evidence=("ev-p",))
    cp = _checkpoint(
        (_view(task), _view(hyp), _view(pinned)),
        revoked_refs=frozenset({"ev-revoked"}))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1", "h1", "p1")),
        cp, _auth())
    assert _op_targets(plan, "reopen") == {"t1", "h1"}
    # revoked citation stripped from the reopened version's evidence
    reopen_ops = [o for d in plan.deltas for o in d.operations
                  if o.op == "reopen" and o.target == "t1"]
    assert reopen_ops[0].evidence == ("ev-a",)
    assert sorted(r.ref_id for r in plan.recovery_requests) == ["ev-a", "ev-b"]
    assert plan.skipped_revoked_refs == ("ev-revoked",)


def test_explicit_reopen_revoked_never_recovered() -> None:
    task = _irec("t1", "task", "complete",
                 evidence=("ev-revoked", "ev-gone"))
    cp = _checkpoint((_view(task),),
                     revoked_refs=frozenset({"ev-revoked", "ev-gone"}))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1",)), cp, _auth())
    # every citation blocked: fail closed with an unresolved conflict —
    # a reopen op with empty evidence would revive the blocked refs through
    # the reducer's keep-on-empty fallback, so none is emitted
    assert _op_targets(plan, "reopen") == set()
    assert [c.reason for c in plan.conflicts] == ["reopen-strips-all-evidence"]
    assert plan.conflicts[0].record_id == "t1"
    assert plan.recovery_requests == ()
    assert plan.skipped_revoked_refs == ("ev-gone", "ev-revoked")


def test_reopen_strip_conflict_leaves_record_closed() -> None:
    # reducer-level proof: the conflicted record is never reopened, so no
    # successor version can retain a blocked ref
    task = _irec("t1", "task", "complete", evidence=("ev-revoked",))
    cp = _checkpoint((_view(task),),
                     revoked_refs=frozenset({"ev-revoked"}))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1",)), cp, _auth())
    assert all(o.op != "reopen" for d in plan.deltas for o in d.operations)
    new_state = _apply_plan(_state_with((task,)), plan)
    current = new_state.record("t1")
    assert current is not None
    assert current.status == "complete"
    assert current.evidence == ("ev-revoked",)  # closed history, not revived
    assert any(c.reason == "reopen-strips-all-evidence"
               for c in new_state.conflicts)


def test_reopen_strip_conflict_replay_is_idempotent() -> None:
    # replaying the same plan must not duplicate the conflict or advance
    # the ledger revision — deltas dedup by delta_id, conflicts dedup by
    # identical (record_id, reason, lineages) content
    task = _irec("t1", "task", "complete", evidence=("ev-revoked",))
    cp = _checkpoint((_view(task),),
                     revoked_refs=frozenset({"ev-revoked"}))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1",), event_id="re-1"),
        cp, _auth())
    state = _state_with((task,))
    once = _apply_plan(state, plan)
    twice = _apply_plan(once, plan)
    assert twice == once
    assert len(twice.conflicts) == 1
    assert twice.conflicts[0].reason == "reopen-strips-all-evidence"


# ------------------------------------------------------- poisoned / revoked


def _poisoned_checkpoint() -> CheckpointView:
    hyp = _irec("h1", "hypothesis", "active", evidence=("ev-p",))
    hyp2 = _irec("h2", "hypothesis", "active", evidence=("ev-p2",))
    task = _irec("t1", "task", "complete", evidence=("ev-p",))
    pinned = _irec("p1", "task", "complete", pinned=True, evidence=("ev-p",))
    perm = _irec("perm1", "permission_ref", "active", authority="system")
    views = (_view(hyp), _view(hyp2), _view(task), _view(pinned),
             _view(perm))
    return _checkpoint(
        views,
        evidence_deps=(("ev-p", ("ev-p2",)), ("ev-p2", ())),
        derived_caches=(
            ("cache-1", ("ev-p",)), ("cache-2", ("ev-q",)),
            ("cache-3", ("ev-p2",))))


def test_evidence_poisoned_blocklist_invalidation_caches() -> None:
    cp = _poisoned_checkpoint()
    plan = evaluate(
        _event("evidence_poisoned", target_refs=("ev-p",),
               reason="upstream feed compromised"), cp, _auth())
    assert plan.blocklist_additions == ("ev-p",)
    assert _op_targets(plan, "invalidate") == {"h1", "h2"}
    # t1's only citation is the poisoned ref: an evidence-less reopen op
    # would let the reducer KEEP it, so the plan fails closed with a strip
    # conflict instead of reviving the citation.
    assert _op_targets(plan, "reopen") == set()
    assert plan.cache_invalidations == ("cache-1", "cache-3")
    # zero recovery for the poisoned ref — it is skipped, not revived
    assert plan.recovery_requests == ()
    assert plan.skipped_revoked_refs == ("ev-p",)
    # pinned record underpinned by poisoned evidence: conflict, not mutation
    assert {c.reason for c in plan.conflicts} == {
        "pinned-record-affected", "reopen-strips-all-evidence"}
    assert plan.conflicts[0].record_id == "p1"
    # permission_ref is never auto-touched
    assert "perm1" not in _op_targets(plan)


def test_evidence_revoked_uses_existing_blocklist() -> None:
    cp = _poisoned_checkpoint()
    plan = evaluate(
        _event("evidence_revoked", target_refs=("ev-p",)), cp, _auth())
    assert plan.blocklist_additions == ("ev-p",)
    assert plan.recovery_requests == ()


def test_poisoned_ref_never_recovered_with_replacement() -> None:
    cp = _poisoned_checkpoint()
    plan = evaluate(
        _event("evidence_poisoned", target_refs=("ev-p",),
               replacement_refs=("ev-p", "ev-clean")), cp, _auth())
    # the clean replacement may be recovered; the poisoned one never is
    assert [r.ref_id for r in plan.recovery_requests] == ["ev-clean"]
    assert plan.skipped_revoked_refs == ("ev-p",)


# ------------------------------------------------------------- guards/bounds


def test_work_bound_truncates_cleanly() -> None:
    # chain t0 <- t1 <- ... <- t9 via depends_on_records
    recs = tuple(
        _irec(f"r{i}", "task", "complete") for i in range(10))
    views = tuple(
        _view(r, depends_on=(f"r{i - 1}",) if i else ())
        for i, r in enumerate(recs))
    cp = _checkpoint(views)
    plan = evaluate(
        _event("file_version_changed", target_records=("r0",),
               replacement_refs=("ev-new",)),
        cp, _auth(), max_work=3)
    assert plan.work_truncated is True
    assert len(_op_targets(plan)) <= 3


def test_unauthorised_foreign_branch_fails_closed() -> None:
    cp = _checkpoint((_view(_irec("t1", "task", "complete")),))
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-a",)),
        cp, _auth(branch="dev"))
    assert plan.rejected_reason == "unauthorised"
    assert plan.deltas == () and plan.recovery_requests == ()


def test_event_branch_mismatch_fails_closed() -> None:
    cp = _checkpoint((_view(_irec("t1", "task", "complete")),))
    plan = evaluate(
        _event("file_version_changed", branch="other",
               target_refs=("ev-a",)), cp, _auth())
    assert plan.rejected_reason == "unauthorised"


def test_empty_principal_fails_closed() -> None:
    cp = _checkpoint((_view(_irec("t1", "task", "complete")),))
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-a",)),
        cp, _auth(principal=""))
    assert plan.rejected_reason == "unauthorised"


def test_empty_rights_fail_closed() -> None:
    cp = _checkpoint((_view(_irec("t1", "task", "complete",
                                 evidence=("ev-a",))),))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1",)), cp,
        _auth(rights=frozenset()))
    assert plan.rejected_reason == "unauthorised"
    assert plan.deltas == () and plan.recovery_requests == ()
    assert plan.conflicts == ()


def test_non_io_rights_fail_closed() -> None:
    # a valid right that is neither read nor write consumes no channel
    cp = _checkpoint((_view(_irec("t1", "task", "complete",
                                 evidence=("ev-a",))),))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1",)), cp,
        _auth(rights=frozenset({"gc"})))
    assert plan.rejected_reason == "unauthorised"
    assert plan.deltas == () and plan.recovery_requests == ()


def test_unknown_rights_fail_closed() -> None:
    cp = _checkpoint((_view(_irec("t1", "task", "complete",
                                 evidence=("ev-a",))),))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1",)), cp,
        _auth(rights=frozenset({"read", "write", "bogus-right"})))
    assert plan.rejected_reason == "unauthorised"
    assert plan.deltas == () and plan.recovery_requests == ()


def test_read_only_withholds_mutation_effects() -> None:
    task = _irec("t1", "task", "complete", evidence=("ev-a",))
    cp = _checkpoint((_view(task),))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1",)), cp,
        _auth(rights=frozenset({"read"})))
    assert plan.rejected_reason is None
    assert plan.deltas == () and plan.conflicts == ()
    assert plan.blocklist_additions == () and plan.cache_invalidations == ()
    # recovery reads remain available to a read-only caller
    assert [r.ref_id for r in plan.recovery_requests] == ["ev-a"]


def test_write_only_withholds_recovery_reads() -> None:
    task = _irec("t1", "task", "complete", evidence=("ev-a",))
    cp = _checkpoint((_view(task),))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1",)), cp,
        _auth(rights=frozenset({"write"})))
    assert plan.rejected_reason is None
    assert _op_targets(plan, "reopen") == {"t1"}
    assert plan.recovery_requests == ()


def test_unknown_event_kind_rejected() -> None:
    cp = _checkpoint((_view(_irec("t1", "task", "complete")),))
    plan = evaluate(
        _event("bogus_kind", target_refs=("ev-a",)), cp, _auth())
    assert plan.rejected_reason == "unknown_event_kind"
    assert plan.deltas == ()


def test_recovery_byte_budget_propagates() -> None:
    cp = _checkpoint((_view(_irec("t1", "task", "complete",
                                 evidence=("ev-a",))),))
    plan = evaluate(
        _event("explicit_reopen", target_records=("t1",)), cp, _auth(),
        byte_budget=1024, time_budget_ms=50)
    assert len(plan.recovery_requests) == 1
    req = plan.recovery_requests[0]
    assert req.byte_budget == 1024 and req.time_budget_ms == 50
    assert req.span_start == 0 and req.span_end is None


def test_deltas_chunk_at_ops_bound() -> None:
    recs = tuple(
        _irec(f"h{i}", "hypothesis", "active", evidence=("ev-a",))
        for i in range(70))
    views = tuple(_view(r) for r in recs)
    cp = _checkpoint(views)
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-a",),
               replacement_refs=("ev-new",)), cp, _auth())
    assert len(plan.deltas) == 2
    assert [len(d.operations) for d in plan.deltas] == [64, 6]
    assert plan.deltas[0].delta_id == "repair:ev-1:0"
    assert plan.deltas[1].delta_id == "repair:ev-1:1"
    assert all(len(d.operations) <= 64 for d in plan.deltas)


def test_plan_is_deterministic() -> None:
    cp = _poisoned_checkpoint()
    event = _event("evidence_poisoned", target_refs=("ev-p",))
    p1 = evaluate(event, cp, _auth())
    p2 = evaluate(event, cp, _auth())
    assert p1 == p2
    assert [d.delta_id for d in p1.deltas] == [d.delta_id for d in p2.deltas]


# ------------------------------------------------- C08 reducer integration


def test_apply_plan_through_reducer() -> None:
    records = (
        _irec("t1", "task", "complete", evidence=("ev-old",)),
        _irec("h1", "hypothesis", "active", evidence=("ev-old",)),
    )
    views = tuple(_view(r) for r in records)
    cp = _checkpoint(views)
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-old",),
               replacement_refs=("ev-new",), event_id="fix-1"),
        cp, _auth())
    new_state = _apply_plan(_state_with(records), plan)
    assert new_state.record("t1") is not None
    assert new_state.record("t1").status == "active"  # type: ignore[union-attr]
    assert new_state.record("h1") is not None
    assert new_state.record("h1").status == "invalidated"  # type: ignore[union-attr]
    # repair delta_ids are recorded — replay is a no-op
    assert {d.delta_id for d in plan.deltas} <= new_state.applied_delta_ids


def test_chunked_repair_applies_end_to_end() -> None:
    # >64 ops split into chained deltas: each chunk's base_seq is the
    # revision the previous chunk leaves, so the whole plan applies
    records = tuple(
        _irec(f"h{i}", "hypothesis", "active", evidence=("ev-old",))
        for i in range(70))
    cp = _checkpoint(tuple(_view(r) for r in records))
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-old",),
               replacement_refs=("ev-new",), event_id="big-1"),
        cp, _auth())
    assert [len(d.operations) for d in plan.deltas] == [64, 6]
    assert [d.base_seq for d in plan.deltas] == [5, 6]
    new_state = _apply_plan(_state_with(records), plan)
    assert new_state.revision == 5 + len(plan.deltas)
    for i in range(70):
        rec = new_state.record(f"h{i}")
        assert rec is not None and rec.status == "invalidated"
    assert {d.delta_id for d in plan.deltas} <= new_state.applied_delta_ids


def test_repair_plan_replay_is_idempotent() -> None:
    records = (
        _irec("t1", "task", "complete", evidence=("ev-old",)),
        _irec("h1", "hypothesis", "active", evidence=("ev-old",)),
    )
    cp = _checkpoint(tuple(_view(r) for r in records))
    plan = evaluate(
        _event("file_version_changed", target_refs=("ev-old",),
               replacement_refs=("ev-new",), event_id="fix-2"),
        cp, _auth())
    state = _state_with(records)
    once = _apply_plan(state, plan)
    # second application of the same deltas: every one dedups to a no-op
    twice = once
    for d in plan.deltas:
        res = apply(twice, d)
        assert res is twice or res == twice
        twice = res  # type: ignore[assignment]
    assert twice.records == once.records
    assert twice.revision == once.revision


def test_conflict_proposals_flow_through_record_conflict() -> None:
    hyp = _irec("h1", "hypothesis", "active", evidence=("ev-a",))
    cp = _checkpoint((_view(hyp),))
    plan = evaluate(
        _event("contradictory_result", target_refs=("ev-a",),
               replacement_refs=("ev-b",), event_id="contra-1"),
        cp, _auth())
    state = _apply_plan(_state_with((hyp,)), plan)
    assert any(c.reason == "evidenced-contradiction"
               and c.record_id == "h1" for c in state.conflicts)


# ------------------------------------------------- MemoryStore blocklist proof


def test_blocklist_additions_persist_as_gc_proof_blobs() -> None:
    store = MemoryStore(clock=lambda: 0.0)
    auth = mint_auth("admin", ["blob_write", "gc", "read"], branch="main")
    scope = ScopeKey(None, "main", "s1")

    cp = _poisoned_checkpoint()
    plan = evaluate(
        _event("evidence_poisoned", target_refs=("ev-p",)), cp, _auth())
    assert plan.blocklist_additions

    blobs = []
    for ref in plan.blocklist_additions:
        out = store.put_blob(
            auth, scope, ref.encode("utf-8"),
            BlobPolicy(pinned=True, retention_class="blocklist"))
        assert isinstance(out, BlobRef)
        blobs.append(out)

    report = store.gc(auth, scope)
    assert not isinstance(report, Rejected)
    assert report.reclaimed_blobs == 0  # type: ignore[union-attr]

    # read_range enforces auth and byte bounds on the persisted entries
    foreign = mint_auth("intruder", ["read"], branch="dev")
    assert isinstance(store.read_range(foreign, blobs[0].ref_id), Rejected)
    data = store.read_range(auth, blobs[0].ref_id, 0, 4)
    assert data == plan.blocklist_additions[0][:4].encode("utf-8")  # type: ignore[union-attr]


# ------------------------------------------------------------------ properties


def _expected_affected(
    checkpoint: CheckpointView, event: ReactivationEvent,
    max_work: int,
) -> frozenset[str]:
    """Independent test-side recomputation of the affected record set —
    the spec's two-phase bounded walk, written out longhand."""
    ev_deps = dict(checkpoint.evidence_deps)
    affected_ev: set[str] = set()
    queue = sorted(set(event.target_refs))
    while queue and len(affected_ev) < max_work:
        node = queue.pop(0)
        if node in affected_ev:
            continue
        affected_ev.add(node)
        queue.extend(n for n in ev_deps.get(node, ()) if n not in affected_ev)
    depended: dict[str, list[str]] = {}
    for r in checkpoint.records:
        for d in r.depends_on_records:
            depended.setdefault(d, []).append(r.record_id)
    seeds = set(event.target_records) | {
        r.record_id for r in checkpoint.records
        if set(r.evidence_refs) & affected_ev}
    affected: set[str] = set()
    queue = sorted(seeds)
    while queue and len(affected) < max_work:
        node = queue.pop(0)
        if node in affected:
            continue
        affected.add(node)
        queue.extend(n for n in depended.get(node, ()) if n not in affected)
    return frozenset(affected)


def test_property_ops_only_touch_affected_records() -> None:
    rng = random.Random(20260307)
    kinds = ("goal", "constraint", "task", "hypothesis", "decision",
             "plan_dependency", "evidence")
    statuses = ("proposed", "active", "complete", "retracted",
                "invalidated", "blocked")
    ev_pool = tuple(f"ev-{i}" for i in range(12))
    for trial in range(60):
        n = rng.randint(2, 14)
        recs = []
        for i in range(n):
            rid = f"r{i}"
            deps = tuple(rng.sample(
                [f"r{j}" for j in range(n) if j != i],
                rng.randint(0, min(2, n - 1))))
            evs = tuple(rng.sample(ev_pool, rng.randint(0, 3)))
            recs.append(_view(
                _irec(rid, rng.choice(kinds), rng.choice(statuses),
                      pinned=rng.random() < 0.15,
                      evidence=evs),
                depends_on=deps))
        caches = tuple(
            (f"cache-{i}", tuple(rng.sample(ev_pool, 2)))
            for i in range(4))
        cp = _checkpoint(tuple(recs),
                         evidence_deps=tuple(
                             (e, tuple(rng.sample(ev_pool, 2)))
                             for e in ev_pool[:6]),
                         derived_caches=caches)
        kind = rng.choice(EVENT_KINDS)
        event = _event(
            kind,
            target_refs=tuple(rng.sample(ev_pool, rng.randint(0, 3))),
            replacement_refs=tuple(rng.sample(ev_pool, rng.randint(0, 2))),
            target_records=tuple(
                rng.sample([f"r{i}" for i in range(n)],
                           rng.randint(0, min(3, n)))),
            evidence_digest=("ab" * 32) if rng.random() < 0.4 else None)
        plan = evaluate(event, cp, _auth(), max_work=64)
        if plan.rejected_reason is not None:
            continue
        affected = _expected_affected(cp, event, 64)
        touched = _op_targets(plan) | {c.record_id for c in plan.conflicts}
        assert touched <= affected, (
            f"trial {trial}: ops/conflicts escaped affected set: "
            f"{touched - affected}")
        # determinism: same inputs → identical plan
        assert evaluate(event, cp, _auth(), max_work=64) == plan


def test_property_repair_replay_idempotent() -> None:
    rng = random.Random(99)
    recs = tuple(
        _irec(f"r{i}", rng.choice(("task", "hypothesis", "decision")),
              rng.choice(("active", "complete", "retracted")),
              evidence=(f"ev-{i % 5}",))
        for i in range(12))
    views = tuple(_view(r) for r in recs)
    cp = _checkpoint(views)
    event = _event("file_version_changed",
                   target_refs=tuple(f"ev-{i}" for i in range(5)),
                   replacement_refs=("ev-new",), event_id="prop-1")
    plan = evaluate(event, cp, _auth())
    state = _state_with(recs)
    once = _apply_plan(state, plan)
    for d in plan.deltas:
        res = apply(once, d)
        assert res is once  # delta_id dedup: literal no-op
    assert once.applied_delta_ids >= {d.delta_id for d in plan.deltas}


def test_property_poisoned_stays_blocked_across_retries() -> None:
    cp = _poisoned_checkpoint()
    event = _event("evidence_poisoned", target_refs=("ev-p",),
                   event_id="poison-1")
    for _ in range(3):
        plan = evaluate(event, cp, _auth())
        assert "ev-p" in plan.blocklist_additions
        assert all(r.ref_id != "ev-p" for r in plan.recovery_requests)
        assert "ev-p" in plan.skipped_revoked_refs
        # identical plan every retry — no drift, no revival
        assert evaluate(event, cp, _auth()) == plan
