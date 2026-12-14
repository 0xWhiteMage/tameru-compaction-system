"""Canonical intent-state model (C08, WP-P1-01a).

Goals, constraints, decisions, tasks, hypotheses, plan dependencies and
supporting evidence are distinct record kinds — a working plan is a
strategy, not a new user instruction. Every record carries its origin's
authority, and revisions form intervals: ``valid_from_revision`` opens when
the record version is created, ``valid_to_revision`` closes when superseded
or retracted, so any historical state is reconstructible.

The state itself is immutable data; the reducer produces successor states.
"""
from __future__ import annotations

from dataclasses import dataclass

STATE_KINDS = (
    "goal", "constraint", "decision", "task", "hypothesis", "fact",
    "plan_dependency", "evidence", "permission_ref",
)

STATUSES = (
    "proposed", "active", "complete", "superseded", "retracted",
    "invalidated", "blocked", "needs_clarification",
)

TERMINAL_STATUSES = frozenset({"complete", "superseded", "retracted", "invalidated"})


@dataclass(frozen=True)
class IntentRecord:
    """One canonical intent record version."""

    record_id: str
    kind: str
    status: str
    authority: str  # ADR-007 wire spelling; mutation rules consult the lattice
    payload_digest: str
    valid_from_revision: int
    valid_to_revision: int | None = None  # None = open (current)
    pinned: bool = False
    evidence: tuple[str, ...] = ()
    provenance: str = "host"  # host | user | model_proposal | derived

    def __post_init__(self) -> None:
        if self.kind not in STATE_KINDS:
            raise ValueError(f"unknown state kind: {self.kind!r}")
        if self.status not in STATUSES:
            raise ValueError(f"unknown status: {self.status!r}")

    @property
    def current(self) -> bool:
        return self.valid_to_revision is None


@dataclass(frozen=True)
class Conflict:
    """An unresolved conflict entry — kept, never auto-resolved."""

    conflict_id: str
    record_id: str
    reason: str
    lineages: tuple[str, ...] = ()


@dataclass(frozen=True)
class IntentState:
    """The materialised canonical state a checkpoint points at."""

    branch: str
    revision: int
    records: tuple[IntentRecord, ...] = ()
    conflicts: tuple[Conflict, ...] = ()
    applied_delta_ids: frozenset[str] = frozenset()
    lineage: tuple[str, ...] = ("main",)

    def record(self, record_id: str) -> IntentRecord | None:
        for r in self.records:
            if r.record_id == record_id and r.current:
                return r
        return None

    def with_revision(self, records: tuple[IntentRecord, ...],
                      conflicts: tuple[Conflict, ...],
                      applied: frozenset[str]) -> "IntentState":
        return IntentState(
            branch=self.branch, revision=self.revision + 1,
            records=records, conflicts=conflicts,
            applied_delta_ids=applied, lineage=self.lineage,
        )
