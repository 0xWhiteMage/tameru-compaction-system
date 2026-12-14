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
* ``base_seq`` binds the patch to its parent: it must equal the state's
  current revision. The check runs after replay dedup, so a re-sent delta
  stays an idempotent no-op even though its base is now stale;
* duplicate ``delta_id`` within the same branch lineage is an idempotent
  no-op returning the state unchanged — but only after the branch check,
  so a cross-branch reuse of an applied id is a rejection, not a silent
  success;
* the delta-schema kind vocabulary maps onto the canonical state kinds —
  ``permission`` is the wire spelling of ``permission_ref`` — and anything
  outside the map rejects rather than crashing the record constructor;
* bounds are hard caps: operations per delta and changes per apply.
  Unresolved conflicts are never truncated — the cap escalation lands
  with the merge path that can mint them.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..model.authority import Authority
from ..model.records import StateDelta
from .state import (
    IntentRecord,
    IntentState,
)

OPS = ("add", "update", "complete", "supersede", "retract",
       "invalidate", "reopen", "block")

MAX_OPS_PER_DELTA = 64

# Delta-schema kind (tameru.state-delta/1) → canonical state kind. The wire
# vocabulary is the proposer's coarse grammar; ``permission`` is the wire
# spelling of the canonical ``permission_ref`` grant record. State-only
# kinds (``plan_dependency``, ``evidence``) are not wire kinds and reject.
KIND_MAP = {
    "goal": "goal",
    "constraint": "constraint",
    "fact": "fact",
    "hypothesis": "hypothesis",
    "task": "task",
    "decision": "decision",
    "permission": "permission_ref",
}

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


def _rank(authority: str) -> int:
    return int(Authority.parse(authority))


def _may_mutate(delta_authority: Authority, record: IntentRecord) -> bool:
    """The lattice rule: at-least-the-record's authority, never raising."""
    return int(delta_authority) <= _rank(record.authority)


def _provenance_for(authority: Authority) -> str:
    """Origin label for a record created by a delta of this authority."""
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


def apply(state: IntentState, delta: StateDelta) -> IntentState | Rejection:
    """Apply one validated delta — pure transition, total function."""
    if len(delta.operations) > MAX_OPS_PER_DELTA:
        return Rejection(delta.delta_id, "delta-too-large")
    if delta.branch != state.branch:
        return Rejection(delta.delta_id, "branch-mismatch")
    if delta.delta_id in state.applied_delta_ids:
        return state  # idempotent no-op: lineage-keyed dedup
    if delta.base_seq != state.revision:
        return Rejection(delta.delta_id, "stale-parent")

    records = list(state.records)

    for op in delta.operations:
        if op.op not in OPS:
            return Rejection(delta.delta_id, "unknown-op", op.op)
        if op.kind is not None and op.kind not in KIND_MAP:
            return Rejection(delta.delta_id, "unknown-kind", op.kind)
        if op.op == "add":
            if state.record(op.target) is not None or any(
                r.record_id == op.target and r.current for r in records
            ):
                return Rejection(delta.delta_id, "add-existing", op.target)
            records.append(IntentRecord(
                record_id=op.target,
                kind=KIND_MAP[op.kind or "task"],
                status="active",
                authority=delta.authority.name.lower(),
                payload_digest=op.payload_digest or "",
                valid_from_revision=state.revision + 1,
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
        if op.op == "complete" and not op.evidence:
            return Rejection(delta.delta_id, "complete-requires-evidence", op.target)

        # interval closes on the old version, opens on the successor —
        # removal never happens, history is append-only.
        closed = IntentRecord(
            record_id=record.record_id, kind=record.kind, status=record.status,
            authority=record.authority, payload_digest=record.payload_digest,
            valid_from_revision=record.valid_from_revision,
            valid_to_revision=state.revision + 1,
            pinned=record.pinned, evidence=record.evidence,
            provenance=record.provenance,
        )
        successor = IntentRecord(
            record_id=record.record_id, kind=record.kind, status=outcome,
            authority=record.authority,
            payload_digest=op.payload_digest or record.payload_digest,
            valid_from_revision=state.revision + 1,
            pinned=record.pinned,
            evidence=op.evidence or record.evidence,
            provenance=record.provenance,
        )
        records[idx] = closed
        records.append(successor)

    return state.with_revision(
        records=tuple(records),
        conflicts=state.conflicts,
        applied=state.applied_delta_ids | {delta.delta_id},
    )
