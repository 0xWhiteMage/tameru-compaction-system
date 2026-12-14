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
    """One canonical intent record version.

    ``branch`` names the branch whose revision sequence bounds this
    version's interval. After ``fork``/``merge`` one record chain can mix
    coordinate spaces, so historical lookup and dedup must read it.
    """

    record_id: str
    kind: str
    status: str
    authority: str  # ADR-007 wire spelling; mutation rules consult the lattice
    payload_digest: str
    valid_from_revision: int
    branch: str
    valid_to_revision: int | None = None  # None = open (current)
    pinned: bool = False
    evidence: tuple[str, ...] = ()
    provenance: str = "host"  # host | user | model_proposal | derived

    def __post_init__(self) -> None:
        if self.kind not in STATE_KINDS:
            raise ValueError(f"unknown state kind: {self.kind!r}")
        if self.status not in STATUSES:
            raise ValueError(f"unknown status: {self.status!r}")
        if not self.branch:
            raise ValueError("record version requires a coordinate branch")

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
class HandoffCheckpoint:
    """Materialised candidate for cross-harness transfer (WP-P1-01b).

    Carries only portable intent: current and historical records minus
    ``permission_ref`` (host-local grants never cross harnesses), plus
    conflicts, lineage and parent coordinates. Each record version keeps
    its coordinate ``branch``, so imported history stays interpretable
    against the right revision sequence. Host worktree state and
    provider-specific state are excluded by construction.
    """

    branch: str
    revision: int
    records: tuple[IntentRecord, ...]
    conflicts: tuple[Conflict, ...]
    lineage: tuple[str, ...]
    parents: tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class IntentState:
    """The materialised canonical state a checkpoint points at."""

    branch: str
    revision: int
    records: tuple[IntentRecord, ...] = ()
    conflicts: tuple[Conflict, ...] = ()
    applied_delta_ids: frozenset[str] = frozenset()
    lineage: tuple[str, ...] = ("main",)
    needs_clarification: bool = False
    revoked_permissions: frozenset[str] = frozenset()
    gc_roots: tuple[str, ...] = ()
    parents: tuple[tuple[str, int], ...] = ()

    def record(self, record_id: str) -> IntentRecord | None:
        for r in self.records:
            if r.record_id == record_id and r.current:
                return r
        return None

    def with_revision(self, records: tuple[IntentRecord, ...],
                      conflicts: tuple[Conflict, ...],
                      applied: frozenset[str], *,
                      needs_clarification: bool = False,
                      revoked_permissions: frozenset[str] | None = None,
                      gc_roots: tuple[str, ...] | None = None) -> "IntentState":
        return IntentState(
            branch=self.branch, revision=self.revision + 1,
            records=records, conflicts=conflicts,
            applied_delta_ids=applied, lineage=self.lineage,
            parents=((self.branch, self.revision),),
            needs_clarification=self.needs_clarification or needs_clarification,
            revoked_permissions=(self.revoked_permissions
                                 if revoked_permissions is None else revoked_permissions),
            gc_roots=self.gc_roots if gc_roots is None else gc_roots,
        )
