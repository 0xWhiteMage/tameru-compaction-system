"""Deterministic intent-ledger reducer (C08, WP-P1-01a).

``apply(state, delta) -> IntentState | Rejection`` — pure, total, and
idempotent. Every mutation rule is data or a named invariant, never a
conditional scattered through control flow:

* the transition table is data: op × status → outcome, uniform across kinds
  except where a kind overrides sparsely;
* authority never rises: a delta mutates a record only when its authority
  is at least the record's under the ADR-007 lattice (lower rank number =
  higher authority — a delta at rank N may mutate records at rank ≥ N);
* pinned records change only through ``supersede`` at user authority or
  higher, and never through a ``model_proposal`` delta;
* ``complete`` requires evidence refs on the operation;
* unknown targets are rejected; unexplained removal is rejected (``update``
  and friends never delete — only the terminal ops close a record, and they
  keep the record in history with a closed interval);
* duplicate ``delta_id`` within the same branch is an idempotent no-op
  returning the state unchanged — the branch check runs first, so a
  wrong-branch reuse of an applied id rejects instead of no-oping;
* ``delta.base_seq`` must equal ``state.revision`` before mutation —
  stale or future parents reject ``stale-parent`` (replay dedup runs
  first, so a resent delta still no-ops);
* bounds are hard caps: operations per delta; conflicts are never
  truncated — reaching ``MAX_CONFLICTS`` raises the host-visible
  ``needs_clarification`` flag instead.

WP-P1-01b adds the trusted-context surface (evidence resolvability,
``permission_ref`` host grants, derived-proposal policy), explicit
``fork``/``merge`` branching with union dedup and never-auto-resolved
conflicts, conflict-cap escalation to ``needs_clarification``, and
``materialise_handoff`` for portable cross-harness checkpoints.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from ..model.authority import Authority
from ..model.records import StateDelta
from .state import (
    Conflict,
    HandoffCheckpoint,
    IntentRecord,
    IntentState,
)

OPS = ("add", "update", "complete", "supersede", "retract",
       "invalidate", "reopen", "block")

MAX_OPS_PER_DELTA = 64
MAX_CONFLICTS = 32

# Delta-schema kind vocabulary → canonical state kind. The wire schema
# names ``permission``; the state kind is ``permission_ref``. State-only
# kinds (``plan_dependency``, ``evidence``, ``permission_ref`` itself)
# are not wire kinds and reject ``unknown-kind``.
KIND_MAP = {
    "goal": "goal",
    "constraint": "constraint",
    "fact": "fact",
    "hypothesis": "hypothesis",
    "task": "task",
    "decision": "decision",
    "permission": "permission_ref",
}

# Kinds whose completion may not rest on observation_untrusted evidence alone.
EVIDENCE_GUARD_KINDS = frozenset({"constraint", "goal", "task"})

# Fields compared when deciding whether two current records conflict on merge.
_CONFLICT_FIELDS = ("kind", "status", "payload_digest", "evidence", "pinned", "authority")

# op × current-status → resulting status, or None = shape-rejected.
# Uniform across kinds; the sparse kind overrides live in KIND_OVERRIDES.
# Terminal statuses accept no op except where listed — a closed interval
# stays closed.
TRANSITIONS: dict[tuple[str, str], str | None] = {
    ("update", "proposed"): "proposed",
    ("update", "active"): "active",
    ("update", "blocked"): "blocked",
    ("complete", "proposed"): "complete",
    ("complete", "active"): "complete",
    ("complete", "blocked"): "complete",
    ("supersede", "proposed"): "superseded",
    ("supersede", "active"): "superseded",
    ("supersede", "blocked"): "superseded",
    ("retract", "proposed"): "retracted",
    ("retract", "active"): "retracted",
    ("retract", "blocked"): "retracted",
    ("invalidate", "proposed"): "invalidated",
    ("invalidate", "active"): "invalidated",
    ("invalidate", "blocked"): "invalidated",
    ("invalidate", "complete"): "invalidated",
    ("reopen", "complete"): "active",
    ("reopen", "retracted"): "active",
    ("reopen", "invalidated"): "active",
    ("reopen", "blocked"): "active",
    ("block", "proposed"): "blocked",
    ("block", "active"): "blocked",
}


@dataclass(frozen=True)
class Rejection:
    """A rejected delta: the reason is a closed vocabulary for receipts."""

    delta_id: str
    reason: str
    detail: str = ""


@dataclass(frozen=True)
class TrustedContext:
    """Host/policy context for one ``apply`` — every field deny-by-default.

    ``allowed_evidence_ids`` is the explicit resolvable allow-list:
    ``None`` means NO evidence resolves — ``complete`` requires a
    provided set, deny-by-default. ``blocked_evidence_ids``
    are quarantined/revoked refs; ``untrusted_only_evidence_ids`` are refs
    archived solely from ``observation_untrusted`` input — they cannot alone
    satisfy ``complete`` on pinned or constraint/goal/task records.
    ``host_permission_grant`` is the fresh host-authority ingest that may
    re-grant a revoked ``permission_ref``. ``allow_derived_proposal`` is the
    C13 policy relabel permitting C17 ``model_proposal`` deltas to mutate
    ``derived`` records.
    """

    allowed_evidence_ids: frozenset[str] | None = None
    blocked_evidence_ids: frozenset[str] = frozenset()
    untrusted_only_evidence_ids: frozenset[str] = frozenset()
    host_permission_grant: bool = False
    allow_derived_proposal: bool = False


def _rank(authority: str) -> int:
    return int(Authority.parse(authority))


def _may_mutate(delta_authority: Authority, record: IntentRecord) -> bool:
    """The lattice rule: at-least-the-record's authority, never raising."""
    return int(delta_authority) <= _rank(record.authority)


def _is_host_authority(authority: Authority) -> bool:
    """SYSTEM/DEVELOPER — the host planes that alone may touch permissions."""
    return int(authority) <= int(Authority.DEVELOPER)


def _provenance_for(authority: Authority) -> str:
    """Record provenance assigned at ``add`` from the delta's authority."""
    if authority == Authority.ASSISTANT:
        return "model_proposal"
    if authority in (Authority.USER, Authority.USER_PIN):
        return "user"
    if authority in (Authority.TOOL, Authority.OBSERVATION,
                     Authority.OBSERVATION_UNTRUSTED):
        return "derived"
    return "host"


def _pin_guard(delta: StateDelta, record: IntentRecord, op: str) -> str | None:
    """Pin immutability — returns the rejection reason or None."""
    if not record.pinned:
        return None
    if op != "supersede":
        return "pinned-immutable"
    if delta.authority == Authority.OBSERVATION_UNTRUSTED or int(delta.authority) > int(Authority.USER):
        return "pin-requires-user-authority"
    return None


def _proposal_guard(delta: StateDelta, record: IntentRecord,
                    trusted_ctx: TrustedContext) -> str | None:
    """C17 ``model_proposal`` deltas: derived records need the policy grant,
    user-instruction records are never mutable — returns reason or None."""
    if delta.authority != Authority.ASSISTANT:
        return None
    if record.provenance == "user":
        return "user-record-immutable"
    if record.provenance == "derived" and not trusted_ctx.allow_derived_proposal:
        return "derived-requires-policy-grant"
    return None


def _evidence_guard(op_evidence: tuple[str, ...], record: IntentRecord,
                    trusted_ctx: TrustedContext) -> str | None:
    """Completion-evidence resolvability — returns the rejection reason or None."""
    allowed = trusted_ctx.allowed_evidence_ids
    if allowed is None or not set(op_evidence) <= allowed:
        return "evidence-unresolved"
    if set(op_evidence) & trusted_ctx.blocked_evidence_ids:
        return "evidence-blocked"
    if ((record.pinned or record.kind in EVIDENCE_GUARD_KINDS)
            and all(e in trusted_ctx.untrusted_only_evidence_ids for e in op_evidence)):
        return "evidence-untrusted-only"
    return None


def apply(state: IntentState, delta: StateDelta,
          trusted_ctx: TrustedContext | None = None,
          expected_parent_revision: int | None = None) -> IntentState | Rejection:
    """Apply one validated delta — pure transition, total function.

    ``trusted_ctx`` carries host/policy grants (all deny-by-default);
    ``expected_parent_revision`` is the caller's stale-parent claim — when
    given it must equal ``state.revision``. ``delta.base_seq`` is the
    canonical parent claim and must always equal ``state.revision``.
    Branch scope is checked before replay dedup, so a wrong-branch reuse
    of an applied ``delta_id`` rejects; a same-branch replay still
    dedups before the stale-parent check and stays an idempotent no-op.
    """
    if len(delta.operations) > MAX_OPS_PER_DELTA:
        return Rejection(delta.delta_id, "delta-too-large")
    if delta.branch != state.branch:
        return Rejection(delta.delta_id, "branch-mismatch")
    if delta.delta_id in state.applied_delta_ids:
        return state  # idempotent no-op: lineage-keyed dedup
    if delta.base_seq != state.revision:
        return Rejection(delta.delta_id, "stale-parent")
    if expected_parent_revision is not None and expected_parent_revision != state.revision:
        return Rejection(delta.delta_id, "stale-parent")

    seen_targets: set[str] = set()
    for op in delta.operations:
        if op.target in seen_targets:
            return Rejection(delta.delta_id, "duplicate-target", op.target)
        seen_targets.add(op.target)

    ctx = trusted_ctx if trusted_ctx is not None else TrustedContext()
    records = list(state.records)
    conflicts = list(state.conflicts)
    revoked = set(state.revoked_permissions)

    for op in delta.operations:
        if op.op not in OPS:
            return Rejection(delta.delta_id, "unknown-op", op.op)
        if op.kind is not None and op.kind not in KIND_MAP:
            return Rejection(delta.delta_id, "unknown-kind", op.kind)
        if op.op == "add":
            kind = KIND_MAP[op.kind] if op.kind is not None else "task"
            is_permission = kind == "permission_ref"
            resurrecting = is_permission and op.target in revoked
            if not resurrecting and (state.record(op.target) is not None or any(
                r.record_id == op.target and r.current for r in records
            )):
                return Rejection(delta.delta_id, "add-existing", op.target)
            if is_permission:
                if not _is_host_authority(delta.authority):
                    return Rejection(delta.delta_id, "permission-requires-host-authority", op.target)
                if resurrecting and not ctx.host_permission_grant:
                    return Rejection(delta.delta_id, "permission-requires-host-grant", op.target)
            if resurrecting:
                # re-grant closes the revoked version's open interval, then
                # opens the fresh grant — one current version per record id.
                for i, r in enumerate(records):
                    if r.record_id == op.target and r.current:
                        records[i] = replace(r, valid_to_revision=state.revision + 1)
                revoked.discard(op.target)
            records.append(IntentRecord(
                record_id=op.target,
                kind=kind,
                status="active",
                authority=delta.authority.name.lower(),
                payload_digest=op.payload_digest or "",
                valid_from_revision=state.revision + 1,
                branch=state.branch,
                evidence=op.evidence,
                provenance=_provenance_for(delta.authority),
            ))
            continue

        idx = next(
            (i for i, r in enumerate(records) if r.record_id == op.target and r.current),
            None,
        )
        if idx is None:
            return Rejection(delta.delta_id, "unknown-target", op.target)
        record = records[idx]

        outcome = TRANSITIONS.get((op.op, record.status))
        if outcome is None:
            return Rejection(
                delta.delta_id, "illegal-transition",
                f"{op.op} on {record.status}",
            )
        if not _may_mutate(delta.authority, record):
            return Rejection(delta.delta_id, "authority-insufficient", op.target)
        pin = _pin_guard(delta, record, op.op)
        if pin is not None:
            return Rejection(delta.delta_id, pin, op.target)
        proposal = _proposal_guard(delta, record, ctx)
        if proposal is not None:
            return Rejection(delta.delta_id, proposal, op.target)
        if op.op == "complete" and not op.evidence:
            return Rejection(delta.delta_id, "complete-requires-evidence", op.target)
        if op.op == "complete":
            evidence = _evidence_guard(op.evidence, record, ctx)
            if evidence is not None:
                return Rejection(delta.delta_id, evidence, op.target)
        if record.kind == "permission_ref":
            if op.op in ("retract", "invalidate"):
                revoked.add(op.target)
            elif op.op == "reopen" and op.target in revoked:
                # re-opening a revoked grant is a re-grant: it passes the
                # same fresh host-grant gate as the add-resurrection path
                if not _is_host_authority(delta.authority):
                    return Rejection(delta.delta_id, "permission-requires-host-authority", op.target)
                if not ctx.host_permission_grant:
                    return Rejection(delta.delta_id, "permission-requires-host-grant", op.target)
                revoked.discard(op.target)

        # interval closes on the old version, opens on the successor —
        # removal never happens, history is append-only.
        closed = IntentRecord(
            record_id=record.record_id, kind=record.kind, status=record.status,
            authority=record.authority, payload_digest=record.payload_digest,
            valid_from_revision=record.valid_from_revision,
            branch=record.branch,
            valid_to_revision=state.revision + 1,
            pinned=record.pinned, evidence=record.evidence,
            provenance=record.provenance,
        )
        successor = IntentRecord(
            record_id=record.record_id, kind=record.kind, status=outcome,
            authority=record.authority,
            payload_digest=op.payload_digest or record.payload_digest,
            valid_from_revision=state.revision + 1,
            branch=state.branch,
            pinned=record.pinned,
            evidence=op.evidence or record.evidence,
            provenance=record.provenance,
        )
        records[idx] = closed
        records.append(successor)

    needs_clarification = len(conflicts) >= MAX_CONFLICTS

    # invariant: no granting current permission_ref may have its id in
    # revoked_permissions — fail closed rather than emit an inconsistent state
    if any(r.kind == "permission_ref" and r.current and r.status == "active"
           and r.record_id in revoked for r in records):
        return Rejection(delta.delta_id, "permission-revocation-conflict")

    return state.with_revision(
        records=tuple(records),
        conflicts=tuple(conflicts),
        applied=state.applied_delta_ids | {delta.delta_id},
        needs_clarification=needs_clarification,
        revoked_permissions=frozenset(revoked),
    )


def _records_conflict(a: IntentRecord, b: IntentRecord) -> bool:
    """Two current records conflict when a spec field differs — never
    auto-resolved on merge."""
    return any(getattr(a, f) != getattr(b, f) for f in _CONFLICT_FIELDS)


def fork(state: IntentState, new_branch: str) -> IntentState | Rejection:
    """Explicit branch point: same ledger, fresh ``revision=0`` lineage.

    Inherited current versions re-anchor ``valid_from_revision`` to the
    child's baseline (0) and take the child's ``branch`` coordinate:
    every interval the child lineage writes is stamped in its own
    revision sequence, so the first child mutation can never close an
    interval before its start. Closed versions keep their original
    branch coordinates verbatim; parent history stays reachable through
    ``parents``/``lineage``.

    The name must be unused as a record coordinate: a merge keeps only
    the target's ``lineage`` while imported closed intervals retain
    their source ``branch`` tags, so a reused name would give one
    ``(branch, revision)`` lookup two versions of the same record.
    """
    if (not new_branch or new_branch == state.branch
            or new_branch in state.lineage
            or any(r.branch == new_branch for r in state.records)):
        return Rejection(f"fork:{new_branch}", "invalid-branch")
    return IntentState(
        branch=new_branch, revision=0,
        records=tuple(
            replace(r, valid_from_revision=0, branch=new_branch) if r.current else r
            for r in state.records
        ),
        conflicts=state.conflicts,
        applied_delta_ids=state.applied_delta_ids,
        lineage=state.lineage + (new_branch,),
        parents=((state.branch, state.revision),),
        needs_clarification=state.needs_clarification,
        revoked_permissions=state.revoked_permissions,
        gc_roots=state.gc_roots,
    )


def merge(target: IntentState, source: IntentState) -> IntentState | Rejection:
    """Explicit merge anchored on ``target.branch`` at ``target.revision + 1``.

    Dedup lineage and revoked permissions are the UNION of both sides, so a
    ``delta_id`` applied on either lineage stays deduped afterwards.
    Records union mechanically; same-``record_id`` currents differing in
    kind, status, payload_digest, evidence, pinned or authority are never
    auto-resolved — the target's chain is kept and a ``Conflict`` referencing
    both lineages is appended. An imported source-only current opens at the
    merge revision so target intervals stay in the target's own sequence.
    Every version keeps the ``branch`` coordinate its interval is expressed
    in: imported closed history stays tagged with its source lineage while
    the re-anchored current takes the target's, so per-branch historical
    lookup never reads one lineage's interval against another's revisions.
    Any conflict touching the source lineage keeps ``source.branch`` as a
    GC root. Reaching ``MAX_CONFLICTS`` raises
    ``needs_clarification`` once, post-merge; every conflict is retained.
    A merge that would leave a granting current ``permission_ref`` whose
    id sits in ``revoked_permissions`` rejects
    ``permission-revocation-conflict`` — revocation stays fail-closed
    until the divergence is clarified on a parent.
    """
    if target.branch == source.branch:
        return Rejection(f"merge:{source.branch}", "same-branch")

    def _by_id(state: IntentState) -> dict[str, list[IntentRecord]]:
        grouped: dict[str, list[IntentRecord]] = {}
        for r in state.records:
            grouped.setdefault(r.record_id, []).append(r)
        return grouped

    target_versions = _by_id(target)
    source_versions = _by_id(source)

    conflicts = list(target.conflicts)
    seen_conflicts = {c.conflict_id for c in conflicts}
    for c in source.conflicts:
        if c.conflict_id not in seen_conflicts:
            conflicts.append(c)
            seen_conflicts.add(c.conflict_id)

    records: list[IntentRecord] = []
    merge_conflicts: list[Conflict] = []
    for record_id in sorted(set(target_versions) | set(source_versions)):
        t_versions = target_versions.get(record_id, [])
        s_versions = source_versions.get(record_id, [])
        t_current = next((r for r in t_versions if r.current), None)
        s_current = next((r for r in s_versions if r.current), None)
        if (t_current is not None and s_current is not None
                and _records_conflict(t_current, s_current)):
            # divergent current: keep the target's whole chain; the source
            # chain stays reachable through its lineage (a GC root below).
            records.extend(t_versions)
            conflict_id = f"merge:{target.branch}:{source.branch}:{record_id}"
            if conflict_id not in seen_conflicts:
                merge_conflicts.append(Conflict(
                    conflict_id=conflict_id,
                    record_id=record_id, reason="merge-conflict",
                    lineages=(target.branch, source.branch),
                ))
                seen_conflicts.add(conflict_id)
            continue
        records.extend(t_versions)
        have = set(t_versions)
        for r in s_versions:
            if r in have:
                continue
            if r is s_current and t_current is not None:
                # field-equal currents on both sides: one open interval wins
                # (the target's); the source's identical current is dropped.
                continue
            if r is s_current:
                # imported current opens at the merge revision on the
                # target lineage — source coordinates never stamp target
                # intervals, so a later update closes a valid interval.
                # Its interval is now expressed in target revisions, so
                # the version takes the target's branch coordinate;
                # imported closed versions keep their source coordinate.
                r = replace(r, valid_from_revision=target.revision + 1,
                            branch=target.branch)
            records.append(r)
            have.add(r)
    conflicts.extend(merge_conflicts)

    referenced: set[str] = set()
    for c in conflicts:
        referenced.update(c.lineages)
    gc = set(target.gc_roots) | set(source.gc_roots)
    if referenced & set(source.lineage):
        gc.add(source.branch)

    cap_hit = len(conflicts) >= MAX_CONFLICTS

    merged_revoked = target.revoked_permissions | source.revoked_permissions
    # invariant: no granting current permission_ref may have its id in
    # revoked_permissions — a merge that would produce one fails closed
    # and leaves both parents untouched for clarification
    if any(r.kind == "permission_ref" and r.current and r.status == "active"
           and r.record_id in merged_revoked for r in records):
        return Rejection(f"merge:{source.branch}", "permission-revocation-conflict")

    return IntentState(
        branch=target.branch, revision=target.revision + 1,
        records=tuple(records), conflicts=tuple(conflicts),
        applied_delta_ids=target.applied_delta_ids | source.applied_delta_ids,
        lineage=target.lineage,
        parents=((target.branch, target.revision),
                 (source.branch, source.revision)),
        needs_clarification=(target.needs_clarification
                             or source.needs_clarification
                             or cap_hit),
        revoked_permissions=merged_revoked,
        gc_roots=tuple(sorted(gc)),
    )


def record_conflict(state: IntentState, record_id: str, reason: str,
                    lineages: tuple[str, ...] = ()) -> IntentState:
    """Append an unresolved conflict entry (e.g. an ambiguous goal change).

    Conflicts are kept, never auto-resolved and never truncated;
    reaching ``MAX_CONFLICTS`` raises the host-visible
    ``needs_clarification`` flag while every entry stays available for
    clarification or recovery. Recording is idempotent: an identical
    unresolved ``(record_id, reason, lineages)`` entry already carries the
    same open issue, so a replayed proposal returns the state unchanged
    instead of duplicating the entry and advancing the revision — the
    same discipline ``apply`` gives delta ids.
    """
    key = (record_id, reason, tuple(lineages))
    if any((c.record_id, c.reason, c.lineages) == key
           for c in state.conflicts):
        return state
    revision = state.revision + 1
    conflict = Conflict(
        conflict_id=f"{state.branch}:{revision}:{record_id}:{reason}:{len(state.conflicts)}",
        record_id=record_id, reason=reason, lineages=tuple(lineages),
    )
    conflicts = state.conflicts + (conflict,)
    needs_clarification = len(conflicts) >= MAX_CONFLICTS
    gc = set(state.gc_roots)
    gc.update(ln for ln in lineages if ln != state.branch)
    return IntentState(
        branch=state.branch, revision=revision,
        records=state.records, conflicts=conflicts,
        applied_delta_ids=state.applied_delta_ids, lineage=state.lineage,
        parents=((state.branch, state.revision),),
        needs_clarification=state.needs_clarification or needs_clarification,
        revoked_permissions=state.revoked_permissions,
        gc_roots=tuple(sorted(gc)),
    )


def materialise_handoff(state: IntentState) -> HandoffCheckpoint:
    """Materialise the portable hand-off candidate (WP-P1-01b).

    Keeps every current and historical record except ``permission_ref`` —
    host-local grants, worktree state and provider state never cross
    harnesses. Conflicts, lineage and parents are preserved verbatim.
    """
    return HandoffCheckpoint(
        branch=state.branch, revision=state.revision,
        records=tuple(r for r in state.records if r.kind != "permission_ref"),
        conflicts=state.conflicts, lineage=state.lineage,
        parents=state.parents,
    )
