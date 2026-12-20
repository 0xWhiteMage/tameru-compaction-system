"""Revision-aware evidence reactivation and selective repair (C07, WP-P1-03).

``evaluate`` is a pure, total function: a :class:`ReactivationEvent` plus a
structural :class:`CheckpointView` (the C07-side projection of canonical
state — C07 never imports C08) yields a :class:`RepairPlan` of C06
``StateDelta``s, bounded ``RecoveryReadRequest``s, blocklist additions,
cache invalidations, ``ConflictProposal``s and skip accounting.

Load-bearing disciplines:

* fail-closed authorisation before any work — a foreign branch, empty
  principal, unknown event kind or missing/unknown rights returns an
  empty plan with ``rejected_reason`` set;
* blocklist/revoked refs are never revived: recovery candidates inside the
  effective blocklist land in ``skipped_revoked_refs``, never in
  ``RecoveryReadRequest``;
* traversal is bounded by ``max_work`` and cycle-safe — exceeding the bound
  sets ``work_truncated`` instead of looping or silently dropping;
* unrelated state is untouched by construction: only records reachable from
  the event seeds through evidence/record dependency edges are considered;
* deltas are deterministic — sorted ops chunked at the C08
  ``MAX_OPS_PER_DELTA`` bound with ``delta_id = repair:<event>:<chunk>``, so
  re-evaluating the same event replays idempotently through the C08 reducer;
* pinned records and ``permission_ref`` are never auto-mutated; poisoned
  evidence under-pinning a record yields a ``ConflictProposal`` instead.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from ..model.authority import Authority
from ..model.records import AuthContext, DeltaOperation, StateDelta
from ..model.validate import load_schema

EVENT_KINDS = (
    "file_version_changed", "contradictory_result", "goal_changed",
    "explicit_reopen", "evidence_poisoned", "evidence_revoked",
)

MAX_REPAIR_WORK = 256
MAX_FLIP_COUNT = 3
DEFAULT_RECOVERY_BYTE_BOUND = 65_536
DEFAULT_RECOVERY_TIME_MS = 500

# Matches C08 MAX_OPS_PER_DELTA — kept local so C07 stays DAG-clean of C08.
_MAX_OPS_PER_DELTA = 64

# Closed rights vocabulary from the bundled auth-context/1 schema — the
# canonical C06 source; C12's STORAGE_RIGHTS is unreachable without a new
# DAG edge. Repair effects need "write" (deltas/conflicts/blocklist/cache)
# or "read" (recovery requests); each channel fails closed on its own.
_KNOWN_RIGHTS = frozenset(
    load_schema("auth-context/1")["properties"]["rights"]["items"]["enum"])

# Record kinds repair may invalidate: derived claims only. Goals,
# constraints, tasks (reopen-only), permission_ref and pinned records are
# never invalidated by automatic repair.
_INVALIDATE_KINDS = frozenset(
    {"hypothesis", "decision", "plan_dependency", "evidence"})

# Statuses the C08 transition table accepts for each repair op.
_INVALIDATABLE_STATUSES = frozenset(
    {"proposed", "active", "blocked", "complete"})
_REOPENABLE_STATUSES = frozenset(
    {"complete", "retracted", "invalidated", "blocked"})

_PINNED_CONFLICT_REASON = "pinned-record-affected"
_FLIP_CONFLICT_REASON = "repair-flip-loop"
_CONTRADICTION_REASON = "evidenced-contradiction"
_STRIP_CONFLICT_REASON = "reopen-strips-all-evidence"


@dataclass(frozen=True)
class ReactivationEvent:
    """One revision-aware reactivation trigger (closed kind vocabulary)."""

    event_id: str
    kind: str
    branch: str
    authority: Authority
    target_refs: tuple[str, ...] = ()
    replacement_refs: tuple[str, ...] = ()
    target_records: tuple[str, ...] = ()
    evidence_digest: str | None = None
    reason: str = ""


@dataclass(frozen=True)
class RecordView:
    """Structural C07 view of one canonical state record.

    Built by the caller (C13/tests) from C08 ``IntentRecord`` — C07 never
    imports C08, so the dependency graph stays acyclic.
    """

    record_id: str
    kind: str
    status: str
    authority: str
    pinned: bool
    evidence_refs: tuple[str, ...]
    depends_on_records: tuple[str, ...] = ()
    flip_count: int = 0
    last_evidence_versions: tuple[str, ...] = ()


@dataclass(frozen=True)
class CheckpointView:
    """Frozen projection of canonical state at one branch revision.

    ``evidence_deps`` pairs ``(ref_id, dependent_ref_ids)`` — every id in the
    second element transitively depends on the first, so traversal flows
    ref → dependents. ``derived_caches`` pairs ``(cache_key,
    source_evidence_ref_ids)`` for cache invalidation. Tuple pairs keep the
    view hashable and frozen.
    """

    branch: str
    revision: int
    records: tuple[RecordView, ...]
    evidence_deps: tuple[tuple[str, tuple[str, ...]], ...] = ()
    blocklist: frozenset[str] = frozenset()
    revoked_refs: frozenset[str] = frozenset()
    derived_caches: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class RecoveryReadRequest:
    """A bounded, authorised read the caller executes via StoragePort."""

    ref_id: str
    span_start: int
    span_end: int | None
    byte_budget: int
    time_budget_ms: int
    reason: str


@dataclass(frozen=True)
class ConflictProposal:
    """A never-auto-resolved conflict candidate for the C08 ledger."""

    record_id: str
    reason: str
    lineages: tuple[str, ...]
    evidence_refs: tuple[str, ...]


@dataclass(frozen=True)
class RepairPlan:
    """The complete, deterministic output of one ``evaluate`` call."""

    event_id: str
    deltas: tuple[StateDelta, ...]
    recovery_requests: tuple[RecoveryReadRequest, ...]
    blocklist_additions: tuple[str, ...]
    cache_invalidations: tuple[str, ...]
    conflicts: tuple[ConflictProposal, ...]
    skipped_revoked_refs: tuple[str, ...]
    work_truncated: bool = False
    allow_size_increase: bool = True
    rejected_reason: str | None = None


def _reject(event_id: str, reason: str) -> RepairPlan:
    return RepairPlan(
        event_id=event_id, deltas=(), recovery_requests=(),
        blocklist_additions=(), cache_invalidations=(), conflicts=(),
        skipped_revoked_refs=(), work_truncated=False,
        allow_size_increase=True, rejected_reason=reason)


def _bounded_walk(
    seeds: tuple[str, ...] | frozenset[str],
    neighbours: dict[str, tuple[str, ...]],
    bound: int,
) -> tuple[frozenset[str], bool]:
    """Breadth-first reach with a hard node cap — the closure.py discipline:
    cycle-safe by visited set, loud by the ``truncated`` flag (never a
    silent partial result)."""
    seen: set[str] = set()
    queue: deque[str] = deque(sorted(seeds))
    truncated = False
    while queue:
        node = queue.popleft()
        if node in seen:
            continue
        if len(seen) >= bound:
            truncated = True
            break
        seen.add(node)
        for nb in neighbours.get(node, ()):
            if nb not in seen:
                queue.append(nb)
    return frozenset(seen), truncated


def _authority_allows(event_authority: Authority, rec: RecordView) -> bool:
    """The C08 lattice pre-filter: never emit an op the reducer would reject
    as authority-insufficient (one bad op fails the whole delta)."""
    try:
        return int(event_authority) <= int(Authority.parse(rec.authority))
    except ValueError:
        return False


def _flip_blocked(rec: RecordView, version_refs: tuple[str, ...]) -> bool:
    """Flip-loop guard: more than MAX_FLIP_COUNT flips always stops; at the
    cap a flip back to a previously seen evidence version stops too."""
    if rec.flip_count > MAX_FLIP_COUNT:
        return True
    if rec.flip_count >= MAX_FLIP_COUNT and (
            set(version_refs) & set(rec.last_evidence_versions)):
        return True
    return False


def _auto_mutable(rec: RecordView, event_authority: Authority) -> bool:
    """Records repair may touch: unpinned, never permission_ref, and only
    when the event authority reaches the record's under the lattice."""
    return (not rec.pinned and rec.kind != "permission_ref"
            and _authority_allows(event_authority, rec))


def evaluate(
    event: ReactivationEvent,
    checkpoint: CheckpointView,
    auth_context: AuthContext,
    *,
    max_work: int = MAX_REPAIR_WORK,
    byte_budget: int = DEFAULT_RECOVERY_BYTE_BOUND,
    time_budget_ms: int = DEFAULT_RECOVERY_TIME_MS,
) -> RepairPlan:
    """Evaluate one reactivation event against a checkpoint view.

    Pure and total: every input yields a plan; rejection is data
    (``rejected_reason``), never an exception.
    """
    if (not auth_context.principal
            or auth_context.branch != checkpoint.branch
            or event.branch != checkpoint.branch):
        return _reject(event.event_id, "unauthorised")
    # Rights fail closed: unknown strings reject outright; a caller holding
    # neither "read" nor "write" can consume no effect channel at all.
    if (auth_context.rights - _KNOWN_RIGHTS
            or not {"read", "write"} & auth_context.rights):
        return _reject(event.event_id, "unauthorised")
    can_read = "read" in auth_context.rights
    can_write = "write" in auth_context.rights
    if event.kind not in EVENT_KINDS:
        return _reject(event.event_id, "unknown_event_kind")
    # Bounds fail closed before any traversal: bool is an int subclass and a
    # non-int would raise inside the walk, breaking totality.
    if (isinstance(max_work, bool) or not isinstance(max_work, int)
            or max_work <= 0):
        return _reject(event.event_id, "bad_work_bound")
    if ((isinstance(byte_budget, bool) or not isinstance(byte_budget, int)
            or byte_budget <= 0)
            or (isinstance(time_budget_ms, bool)
                or not isinstance(time_budget_ms, int)
                or time_budget_ms <= 0)):
        return _reject(event.event_id, "bad_budget")

    # --- blocklist & revocation -------------------------------------------
    blocklist_additions: set[str] = set()
    effective_blocklist = set(checkpoint.blocklist) | set(checkpoint.revoked_refs)
    if event.kind in ("evidence_poisoned", "evidence_revoked"):
        blocklist_additions = set(event.target_refs)
        effective_blocklist |= blocklist_additions

    # --- bounded dependency traversal -------------------------------------
    evidence_deps = dict(checkpoint.evidence_deps)
    affected_evidence, ev_trunc = _bounded_walk(
        event.target_refs, evidence_deps, max_work)

    depended_on_by_lists: dict[str, list[str]] = {}
    for rec in checkpoint.records:
        for dep in rec.depends_on_records:
            depended_on_by_lists.setdefault(dep, []).append(rec.record_id)
    depended_on_by = {
        k: tuple(sorted(v)) for k, v in depended_on_by_lists.items()}

    record_seeds = set(event.target_records) | {
        r.record_id for r in checkpoint.records
        if set(r.evidence_refs) & affected_evidence}
    affected_records, rec_trunc = _bounded_walk(
        frozenset(record_seeds), depended_on_by, max_work)
    work_truncated = ev_trunc or rec_trunc

    by_id = {r.record_id: r for r in checkpoint.records}
    affected = sorted(
        (by_id[rid] for rid in affected_records if rid in by_id),
        key=lambda r: r.record_id)

    version_refs = event.replacement_refs or event.target_refs
    ops: list[DeltaOperation] = []
    conflicts: list[ConflictProposal] = []
    recovery: dict[str, RecoveryReadRequest] = {}
    skipped: set[str] = set()
    cache_invalidations: set[str] = set()

    def _recoverable(ref: str) -> bool:
        nonlocal work_truncated
        if ref in effective_blocklist:
            skipped.add(ref)
            return False
        if len(recovery) >= max_work:
            work_truncated = True
            return False
        recovery[ref] = RecoveryReadRequest(
            ref_id=ref, span_start=0, span_end=None,
            byte_budget=byte_budget, time_budget_ms=time_budget_ms,
            reason=event.reason or f"reactivation:{event.kind}")
        return True

    def _recover_candidates(candidates: tuple[str, ...]) -> None:
        for ref in sorted(set(candidates)):
            _recoverable(ref)

    # --- per-kind selective repair -----------------------------------------
    if event.kind == "file_version_changed":
        for rec in affected:
            if not _auto_mutable(rec, event.authority):
                continue
            if _flip_blocked(rec, version_refs):
                conflicts.append(ConflictProposal(
                    record_id=rec.record_id, reason=_FLIP_CONFLICT_REASON,
                    lineages=(checkpoint.branch,),
                    evidence_refs=tuple(sorted(version_refs))))
                continue
            if (rec.kind in _INVALIDATE_KINDS
                    and rec.status in _INVALIDATABLE_STATUSES):
                ops.append(DeltaOperation("invalidate", rec.record_id))
            elif rec.kind == "task" and rec.status == "complete":
                ops.append(DeltaOperation("reopen", rec.record_id))
        _recover_candidates(version_refs)

    elif event.kind == "contradictory_result":
        evidenced = (bool(event.replacement_refs)
                     or event.evidence_digest is not None)
        contradicting = event.replacement_refs or event.target_refs
        for rec in affected:
            if not _auto_mutable(rec, event.authority):
                continue
            if (rec.kind in _INVALIDATE_KINDS
                    and rec.status in _INVALIDATABLE_STATUSES):
                ops.append(DeltaOperation("invalidate", rec.record_id))
            if evidenced:
                conflicts.append(ConflictProposal(
                    record_id=rec.record_id,
                    reason=_CONTRADICTION_REASON,
                    lineages=(checkpoint.branch,),
                    evidence_refs=tuple(sorted(contradicting))))
        _recover_candidates(event.replacement_refs)

    elif event.kind == "goal_changed":
        for rec in affected:
            if not _auto_mutable(rec, event.authority):
                continue
            if rec.kind == "task" and rec.status == "complete":
                ops.append(DeltaOperation("reopen", rec.record_id))
            elif (rec.kind in _INVALIDATE_KINDS
                    and rec.status in _INVALIDATABLE_STATUSES):
                ops.append(DeltaOperation("invalidate", rec.record_id))

    elif event.kind == "explicit_reopen":
        wanted = set(event.target_records)
        for rec in affected:
            if rec.record_id not in wanted:
                continue
            if not _auto_mutable(rec, event.authority):
                continue
            if rec.status not in _REOPENABLE_STATUSES:
                continue
            # Strip blocklisted refs from the reopened version's evidence:
            # a revoked/poisoned citation is never revived as truth.
            clean_refs = tuple(
                sorted(set(rec.evidence_refs) - effective_blocklist))
            for ref in sorted(set(rec.evidence_refs)):
                _recoverable(ref)
            if rec.evidence_refs and not clean_refs:
                # Every citation is blocked: the C06 wire cannot express
                # "clear evidence" (an empty tuple means keep), so a reopen
                # op would let the reducer fallback revive the blocked refs.
                # Fail closed with an unresolved conflict instead.
                conflicts.append(ConflictProposal(
                    record_id=rec.record_id,
                    reason=_STRIP_CONFLICT_REASON,
                    lineages=(checkpoint.branch,),
                    evidence_refs=tuple(sorted(rec.evidence_refs))))
                continue
            ops.append(DeltaOperation(
                "reopen", rec.record_id, evidence=clean_refs))

    else:  # evidence_poisoned | evidence_revoked
        for rec in affected:
            if rec.kind == "permission_ref":
                continue
            if rec.pinned:
                underpin = tuple(sorted(
                    set(rec.evidence_refs) & affected_evidence
                    or set(rec.evidence_refs)))
                conflicts.append(ConflictProposal(
                    record_id=rec.record_id,
                    reason=_PINNED_CONFLICT_REASON,
                    lineages=(checkpoint.branch,),
                    evidence_refs=underpin))
                continue
            if not _authority_allows(event.authority, rec):
                continue
            if (rec.kind in _INVALIDATE_KINDS
                    and rec.status in _INVALIDATABLE_STATUSES):
                ops.append(DeltaOperation("invalidate", rec.record_id))
            elif rec.kind == "task" and rec.status == "complete":
                # Same guard as explicit_reopen: an evidence-less reopen op
                # makes the reducer KEEP the old refs — here those refs are
                # the poisoned/revoked ones, so strip the blocklist and fail
                # closed with a conflict when nothing clean remains.
                clean_refs = tuple(
                    sorted(set(rec.evidence_refs) - effective_blocklist))
                if rec.evidence_refs and not clean_refs:
                    conflicts.append(ConflictProposal(
                        record_id=rec.record_id,
                        reason=_STRIP_CONFLICT_REASON,
                        lineages=(checkpoint.branch,),
                        evidence_refs=tuple(sorted(rec.evidence_refs))))
                    continue
                ops.append(DeltaOperation(
                    "reopen", rec.record_id, evidence=clean_refs))
        for cache_key, sources in checkpoint.derived_caches:
            if set(sources) & affected_evidence:
                cache_invalidations.add(cache_key)
        _recover_candidates(version_refs)

    # --- deterministic delta construction ----------------------------------
    # Chunks chain parent revisions: each applied delta advances the ledger
    # by one, so chunk N claims base_seq = checkpoint.revision + N.
    ops_sorted = sorted(ops, key=lambda o: (o.target, o.op))
    deltas: list[StateDelta] = []
    for idx in range(0, len(ops_sorted), _MAX_OPS_PER_DELTA):
        chunk = ops_sorted[idx:idx + _MAX_OPS_PER_DELTA]
        chunk_seq = idx // _MAX_OPS_PER_DELTA
        deltas.append(StateDelta(
            delta_id=f"repair:{event.event_id}:{chunk_seq}",
            branch=checkpoint.branch,
            base_seq=checkpoint.revision + chunk_seq,
            authority=event.authority, operations=tuple(chunk)))

    # Rights gate the effect channels independently: mutation proposals
    # need "write", recovery reads need "read" — each fails closed alone.
    if not can_write:
        deltas = []
        conflicts = []
        blocklist_additions = set()
        cache_invalidations = set()
    if not can_read:
        recovery = {}

    return RepairPlan(
        event_id=event.event_id, deltas=tuple(deltas),
        recovery_requests=tuple(
            recovery[ref] for ref in sorted(recovery)),
        blocklist_additions=tuple(sorted(blocklist_additions)),
        cache_invalidations=tuple(sorted(cache_invalidations)),
        conflicts=tuple(sorted(
            conflicts, key=lambda c: (c.record_id, c.reason))),
        skipped_revoked_refs=tuple(sorted(skipped)),
        work_truncated=work_truncated,
        allow_size_increase=True, rejected_reason=None)
