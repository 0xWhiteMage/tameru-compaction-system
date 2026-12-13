"""Pure transaction kernel (C09, WP-P0-07a): prepare → verify → to_commit.

Every canonical-state mutation travels this pipeline. ``prepare`` validates
the delta against its schema and freezes the evaluation context;
``verify`` runs gates in fixed order and stops at the first rejection —
the verdict is total: every input yields exactly one outcome, never an
exception for a well-formed-enough-to-parse proposal. ``to_commit`` is the
only constructor of commit requests: no verification pass, no commit object.

Gate order (fixed, cross-language pinned):

* V0 structure_invalid — schema shape, closed enums, digest formats.
* V1 lexical_mismatch — digest-width and reference-shape consistency.
* V2 constraint_loss — authority discipline: a delta may not mutate records
  above its own authority (ADR-007 lattice, hard direction: never rises).
* V3 dependency_unresolved — every target/evidence reference resolves in
  the declared state view.
* V4 uneconomic — the delta has effect: at least one operation is not a
  pure no-op against the declared view.
* V6 authority_violation — security hard veto (fail-closed): a delta never
  mutates records of strictly higher authority, and never mutates an
  existing record without trusted authority metadata. V5/V7+ land in P1-07.

V5+ arrive with their own milestones; the gate list is closed per version.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..model.authority import Authority
from ..model.records import DeltaOperation, StateDelta
from ..model.validate import load_schema, validate

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class GateResult:
    """One gate's verdict: gate id, pass/reject, reason code."""

    gate: str
    passed: bool
    reason: str  # "ok" or the closed reason-code for the rejection


@dataclass(frozen=True)
class PreparedTransaction:
    """A schema-validated delta plus its frozen evaluation context."""

    delta: StateDelta
    known_targets: frozenset[str]
    known_evidence: frozenset[str]
    target_authorities: dict[str, Authority | None]
    pinned_targets: frozenset[str] = frozenset()
    current_payloads: dict[str, str] = field(default_factory=dict)
    current_kinds: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class VerificationOutcome:
    """The total verdict: every gate result in order, plus the verdict."""

    gates: tuple[GateResult, ...]
    passed: bool
    rejecting_gate: str | None
    reason_codes: tuple[str, ...]


def prepare(
    delta_data: dict[str, Any],
    *,
    known_targets: Iterable[str] = (),
    known_evidence: Iterable[str] = (),
    target_authorities: dict[str, Authority | None] | None = None,
    pinned_targets: Iterable[str] = (),
    current_payloads: dict[str, str] | None = None,
    current_kinds: dict[str, str] | None = None,
) -> PreparedTransaction:
    """Validate the raw delta and freeze the evaluation context.

    Raises ValidationFailure for schema-invalid input — that is a caller
    error, not a verification verdict. Verification is total over prepared
    transactions; preparation is strict at the boundary.

    ``current_payloads``/``current_kinds`` declare each known target's
    current payload digest and record kind so V4 can prove a true no-op;
    ``target_authorities`` values may be None (or absent) to mark authority
    as missing/ambiguous — V6 fails closed on either for any mutation of an
    existing record.
    """
    validate(delta_data, load_schema("state-delta/1"))
    delta = StateDelta.from_dict(delta_data)
    return PreparedTransaction(
        delta=delta,
        known_targets=frozenset(known_targets),
        known_evidence=frozenset(known_evidence),
        target_authorities=dict(target_authorities or {}),
        pinned_targets=frozenset(pinned_targets),
        current_payloads=dict(current_payloads or {}),
        current_kinds=dict(current_kinds or {}),
    )


def _v0_structure(prep: PreparedTransaction) -> GateResult:
    # schema-valid but structurally inconsistent operations: evidence-backed
    # completion needs evidence; supersede/invalidate must name the record kind
    # so the reducer can enforce kind-specific invariants.
    for op in prep.delta.operations:
        if op.op == "complete" and not op.evidence:
            return GateResult("V0", False, "structure_invalid")
        if op.op in ("supersede", "invalidate") and op.kind is None:
            return GateResult("V0", False, "structure_invalid")
    return GateResult("V0", True, "ok")


def _v1_lexical(prep: PreparedTransaction) -> GateResult:
    # digest-width/reference-shape consistency; content lexical verification
    # binds here once the evidence layer supplies spans (P0-03).
    for ref in prep.delta.operations:
        for ev in ref.evidence:
            if not ev or not isinstance(ev, str):
                return GateResult("V1", False, "lexical_mismatch")
    return GateResult("V1", True, "ok")


def _v2_constraint(prep: PreparedTransaction) -> GateResult:
    # pin immutability is a user-level functional constraint: a pinned record
    # may not be mutated, full stop. Functional fail-open class — the mutation
    # is rejected but the system keeps last valid state.
    for op in prep.delta.operations:
        if op.op not in ("add",) and op.target in prep.pinned_targets:
            return GateResult("V2", False, "constraint_loss")
    return GateResult("V2", True, "ok")


def _v3_dependency(prep: PreparedTransaction) -> GateResult:
    for op in prep.delta.operations:
        if op.op != "add" and op.target not in prep.known_targets:
            return GateResult("V3", False, "dependency_unresolved")
        for ev in op.evidence:
            if ev not in prep.known_evidence:
                return GateResult("V3", False, "dependency_unresolved")
    return GateResult("V3", True, "ok")


def _v4_effective(op: DeltaOperation, prep: PreparedTransaction) -> bool:
    """An op is effective unless it provably changes nothing: a payload op
    on a known target whose declared current payload already equals the
    proposal and whose kind assertion (if any) matches the declared current
    kind. Lifecycle ops and unresolvable comparisons stay effective — V4
    rejects only proven no-ops, never guesses."""
    if op.op not in ("add", "update") or op.payload_digest is None:
        return True
    if op.target not in prep.known_targets:
        return True
    if prep.current_payloads.get(op.target) != op.payload_digest:
        return True
    return op.kind is not None and prep.current_kinds.get(op.target) != op.kind


def _v4_economic(prep: PreparedTransaction) -> GateResult:
    effective = sum(1 for op in prep.delta.operations if _v4_effective(op, prep))
    if effective == 0:
        return GateResult("V4", False, "uneconomic")
    return GateResult("V4", True, "ok")


def _v6_authority(prep: PreparedTransaction) -> GateResult:
    # ADR-007 lattice as a security hard veto (fail-closed): a delta may never
    # mutate records of strictly higher authority. Unlike functional gates this
    # is not a keep-last-valid-state matter — it is a privilege violation.
    # Fail-closed on evidence: mutating an existing record without trusted
    # authority metadata is itself a violation, and an `add` on an existing
    # target mutates it, so it faces the same check as every other mutation.
    # "Existing" covers the pre-state view and targets this delta already
    # added — a duplicate-target add is a mutation, never a fresh create.
    created: set[str] = set()
    for op in prep.delta.operations:
        if op.op == "add" and op.target not in prep.known_targets and op.target not in created:
            created.add(op.target)
            continue  # genuine add of a new record: no existing authority to violate
        target_auth = prep.target_authorities.get(op.target)
        if not isinstance(target_auth, Authority):
            return GateResult("V6", False, "authority_violation")
        if target_auth.dominates(prep.delta.authority):
            return GateResult("V6", False, "authority_violation")
    return GateResult("V6", True, "ok")


_GATES = (
    ("V0", _v0_structure),
    ("V1", _v1_lexical),
    ("V2", _v2_constraint),
    ("V3", _v3_dependency),
    ("V4", _v4_economic),
    ("V6", _v6_authority),
)


def verify(prep: PreparedTransaction) -> VerificationOutcome:
    """Run gates in fixed order, stopping at the first rejection.

    The outcome is total and deterministic: identical prepared input always
    yields the identical verdict object.
    """
    results: list[GateResult] = []
    rejecting: str | None = None
    for gate_id, fn in _GATES:
        result = fn(prep)
        results.append(result)
        if not result.passed:
            rejecting = gate_id
            break
    passed = rejecting is None
    codes = tuple(r.reason for r in results if r.reason != "ok")
    return VerificationOutcome(
        gates=tuple(results), passed=passed,
        rejecting_gate=rejecting, reason_codes=codes,
    )


def to_commit(
    prep: PreparedTransaction,
    outcome: VerificationOutcome,
    *,
    correlation_id: str,
    auth_context_digest: str,
) -> dict[str, Any]:
    """The only commit-request constructor. A rejected outcome raises —
    there is no repair path for a failed verification, by design.

    Returns the commit-request/1-shaped dict (schema-validated).
    """
    if not outcome.passed:
        raise PermissionError(f"verification rejected at {outcome.rejecting_gate}")
    import hashlib

    from ..foundation.canonical_json import canonical_bytes

    # The decision digest binds the complete decision evidence: the full
    # canonical delta (branch, base revision, authority, ordered operations),
    # the frozen verification context that produced the verdict, the gate
    # outcomes, and the auth context. delta_id is branch-scoped, so it alone
    # cannot identify a decision — two different approved deltas must never
    # share a commit id.
    decision_digest = hashlib.sha256(canonical_bytes({
        "delta": prep.delta.to_dict(),
        "context": {
            "known_targets": sorted(prep.known_targets),
            "known_evidence": sorted(prep.known_evidence),
            "target_authorities": {
                t: (a.name.lower() if isinstance(a, Authority) else None)
                for t, a in prep.target_authorities.items()
            },
            "pinned_targets": sorted(prep.pinned_targets),
            "current_payloads": prep.current_payloads,
            "current_kinds": prep.current_kinds,
        },
        "gates": [[g.gate, g.passed, g.reason] for g in outcome.gates],
        "auth_context_digest": auth_context_digest,
    })).hexdigest()
    request = {
        "schema": "tameru.commit-request/1",
        "commit_id": "c" + decision_digest[:24],
        "correlation_id": correlation_id,
        "decision_digest": decision_digest,
        "delta_id": prep.delta.delta_id,
        "branch": prep.delta.branch,
        "auth_context_digest": auth_context_digest,
        "gates_passed": [g.gate for g in outcome.gates],
    }
    validate(request, load_schema("commit-request/1"))
    return request
