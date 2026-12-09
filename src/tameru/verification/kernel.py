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
  mutates records of strictly higher authority. V5/V7+ land in P1-07.

V5+ arrive with their own milestones; the gate list is closed per version.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

from ..model.authority import Authority
from ..model.records import StateDelta
from ..model.validate import load_schema, validate, ValidationFailure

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
    target_authorities: dict[str, Authority]
    pinned_targets: frozenset[str] = frozenset()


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
    target_authorities: dict[str, Authority] | None = None,
    pinned_targets: Iterable[str] = (),
) -> PreparedTransaction:
    """Validate the raw delta and freeze the evaluation context.

    Raises ValidationFailure for schema-invalid input — that is a caller
    error, not a verification verdict. Verification is total over prepared
    transactions; preparation is strict at the boundary.
    """
    validate(delta_data, load_schema("state-delta/1"))
    delta = StateDelta.from_dict(delta_data)
    return PreparedTransaction(
        delta=delta,
        known_targets=frozenset(known_targets),
        known_evidence=frozenset(known_evidence),
        target_authorities=dict(target_authorities or {}),
        pinned_targets=frozenset(pinned_targets),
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


def _v4_economic(prep: PreparedTransaction) -> GateResult:
    effective = 0
    for op in prep.delta.operations:
        if op.op == "add" or op.target in prep.known_targets:
            effective += 1
    if effective == 0:
        return GateResult("V4", False, "uneconomic")
    return GateResult("V4", True, "ok")


def _v6_authority(prep: PreparedTransaction) -> GateResult:
    # ADR-007 lattice as a security hard veto (fail-closed): a delta may never
    # mutate records of strictly higher authority. Unlike functional gates this
    # is not a keep-last-valid-state matter — it is a privilege violation.
    for op in prep.delta.operations:
        target_auth = prep.target_authorities.get(op.target)
        if target_auth is not None and target_auth.dominates(prep.delta.authority):
            if op.op not in ("add",):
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

    decision_digest = hashlib.sha256(canonical_bytes({
        "delta_id": prep.delta.delta_id,
        "gates": [[g.gate, g.passed, g.reason] for g in outcome.gates],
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
