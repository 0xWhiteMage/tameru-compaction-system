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

import dataclasses
import hashlib
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from ..foundation.canonical_json import canonical_bytes, canonical_dumps

from ..model.authority import Authority
from ..model.records import (
    AuthContext,
    DeltaOperation,
    Receipt,
    StateDelta,
    TokenCount,
)
from ..model.validate import load_schema, validate

if TYPE_CHECKING:
    from .gates import (
        DisclosureCheck,
        ProvenanceCheck,
        ResourceBudget,
        ResourceUsage,
        V5Budget,
        V5Hook,
    )

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

#: Reason marker for a gate whose check context was legitimately absent.
#: It is recorded explicitly on the gate result but is neither a pass
#: stamp nor a rejection code — missing versus not-applicable stays
#: distinguishable all the way to the commit request.
NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True)
class GateResult:
    """One gate's verdict: gate id, pass/reject, reason code.

    ``metrics`` carries optional integer accounting produced while the
    gate ran (the V5 hook's attempts/tokens/model calls). It is evidence
    for the outcome and receipt — never an input to the verdict.
    """

    gate: str
    passed: bool
    reason: str  # "ok", NOT_APPLICABLE or the closed rejection code
    metrics: tuple[tuple[str, int], ...] = ()


# a genuinely immutable empty mapping shared by the dict-typed defaults —
# the frozen dataclass's contract covers the mapping fields too
_EMPTY_MAP: Mapping[str, Any] = MappingProxyType({})


@dataclass(frozen=True)
class PreparedTransaction:
    """A schema-validated delta plus its frozen evaluation context.

    The mapping fields are read-only views: ``prepare`` wraps them in
    ``MappingProxyType`` so neither the V5 hook nor any consumer can
    rewrite authority or payload evidence between gates — the frozen
    dataclass is only shallowly frozen, and V5 runs before V6 consumes
    ``target_authorities``."""

    delta: StateDelta
    known_targets: frozenset[str]
    known_evidence: frozenset[str]
    target_authorities: Mapping[str, Authority | None]
    pinned_targets: frozenset[str] = frozenset()
    # WP-P1-07 production context — all optional; supplying any of the
    # security inputs (or ``production_gates``) switches ``verify`` to the
    # full V0–V10 pipeline.
    production_gates: bool = False
    v5_hook: V5Hook | None = None
    v5_budget: V5Budget | None = None
    auth_context: AuthContext | None = None
    expected_scope: tuple[str | None, str] | None = None
    required_right: str = "commit"
    revoked_principals: frozenset[str] = frozenset()
    min_epoch: int | None = None
    current_seq: int | None = None
    resource_budget: ResourceBudget | None = None
    resource_usage: ResourceUsage | None = None
    disclosure: DisclosureCheck | None = None
    provenance: ProvenanceCheck | None = None
    policy_digest: str | None = None
    current_payloads: Mapping[str, str] = field(default_factory=lambda: _EMPTY_MAP)
    current_kinds: Mapping[str, str] = field(default_factory=lambda: _EMPTY_MAP)


@dataclass(frozen=True)
class VerificationOutcome:
    """The total verdict: every gate result in order, plus the verdict."""

    gates: tuple[GateResult, ...]
    passed: bool
    rejecting_gate: str | None
    reason_codes: tuple[str, ...]
    policy_digest: str | None = None
    # V5 hook accounting — attempts dispatched, tokens measured across the
    # whole retry chain, and model calls (= attempts). Zero when V5 did
    # not run; carried into the receipt as reason-code stamps.
    v5_attempts: int = 0
    v5_tokens_used: int = 0
    v5_llm_calls: int = 0
    # Canonical digest of the PreparedTransaction that produced this verdict.
    # Bound alongside the private ``_verified`` / ``_v5_hook`` markers set only
    # by ``verify()`` so ``to_commit`` and ``build_receipt`` reject forged or
    # mix-and-match outcomes (R-0074).
    prep_digest: str | None = None
    _verified: bool = field(default=False, init=False, repr=False, compare=False)
    _v5_hook: Any = field(default=None, init=False, repr=False, compare=False)

    @property
    def security_reject(self) -> bool:
        """True iff the rejecting gate is service-held security (V6–V10)."""
        from .gates import service_held_gates

        return self.rejecting_gate in service_held_gates()

    def v5_codes(self) -> tuple[str, ...]:
        """The ``v5:`` receipt stamps for this outcome's hook accounting —
        empty when the V5 hook never ran (or measured nothing)."""
        if not (self.v5_attempts or self.v5_tokens_used
                or self.v5_llm_calls):
            return ()
        return (f"v5:attempts={self.v5_attempts}",
                f"v5:tokens={self.v5_tokens_used}",
                f"v5:llm_calls={self.v5_llm_calls}")


def _frozen_provenance(check: "ProvenanceCheck | None") -> "ProvenanceCheck | None":
    """Snapshot provenance context into an exact immutable check at the
    preparation boundary, before the V5 hook can observe it.

    ``seen_delta_ids``/``seen_manifest_ids`` are copied into fresh
    ``frozenset`` objects when they are exact ``set``/``frozenset``
    instances, so a mutable or subclassed container passed by the caller
    cannot change between preparation and V10's consumption — and the
    hook receives only the frozen copy. Anything else (a plain ``str``
    is iterable and would otherwise explode into characters, a
    subclassed set with a lying ``__contains__``, a list, bytes) is
    passed through unchanged: V10's exact-type validation rejects it
    closed. Every field is read exactly once into a plain
    ``ProvenanceCheck``, so subclassed checks with read-count-dependent
    properties yield one consistent snapshot. Any failure keeps the
    original object: V10's own exact-type validation fails closed on
    whatever arrives.
    """
    if check is None:
        return None
    try:
        from .gates import ProvenanceCheck

        def _exact_frozen(value: Any) -> Any:
            if type(value) in (set, frozenset):
                return frozenset(value)
            return value

        return ProvenanceCheck(
            expected_parent_revision=check.expected_parent_revision,
            actual_revision=check.actual_revision,
            seen_delta_ids=_exact_frozen(check.seen_delta_ids),
            seen_manifest_ids=_exact_frozen(check.seen_manifest_ids),
            manifest_id=check.manifest_id,
            source_digest=check.source_digest,
            expected_source_digest=check.expected_source_digest,
            policy_digest=check.policy_digest,
            expected_policy_digest=check.expected_policy_digest,
        )
    except Exception:
        return check


def prepare(
    delta_data: dict[str, Any],
    *,
    known_targets: Iterable[str] = (),
    known_evidence: Iterable[str] = (),
    target_authorities: dict[str, Authority | None] | None = None,
    pinned_targets: Iterable[str] = (),
    production_gates: bool = False,
    v5_hook: V5Hook | None = None,
    v5_budget: V5Budget | None = None,
    auth_context: AuthContext | None = None,
    expected_scope: tuple[str | None, str] | None = None,
    required_right: str = "commit",
    revoked_principals: Iterable[str] = (),
    min_epoch: int | None = None,
    current_seq: int | None = None,
    resource_budget: ResourceBudget | None = None,
    resource_usage: ResourceUsage | None = None,
    disclosure: DisclosureCheck | None = None,
    provenance: ProvenanceCheck | None = None,
    policy_digest: str | None = None,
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
        target_authorities=MappingProxyType(dict(target_authorities or {})),
        pinned_targets=frozenset(pinned_targets),
        production_gates=production_gates,
        v5_hook=v5_hook,
        v5_budget=v5_budget,
        auth_context=auth_context,
        expected_scope=expected_scope,
        required_right=required_right,
        revoked_principals=frozenset(revoked_principals),
        min_epoch=min_epoch,
        current_seq=current_seq,
        resource_budget=resource_budget,
        resource_usage=resource_usage,
        disclosure=disclosure,
        provenance=_frozen_provenance(provenance),
        policy_digest=policy_digest,
        current_payloads=MappingProxyType(dict(current_payloads or {})),
        current_kinds=MappingProxyType(dict(current_kinds or {})),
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
    # is rejected but the system keeps last valid state. The `add` exemption
    # covers genuine creation only: re-adding an existing pinned target is a
    # mutation of it (V6 models duplicate adds the same way), never a create —
    # and "existing" includes targets this delta already added, so the second
    # `add` on one id is a mutation, not a second creation.
    created: set[str] = set()
    for op in prep.delta.operations:
        if op.op == "add" and op.target not in prep.known_targets \
                and op.target not in created:
            created.add(op.target)
            continue
        if op.target in prep.pinned_targets:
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


# The fixed production order: V0–V4 functional, V5 bounded-semantic hook,
# V6 hard authority veto, V7–V10 service-held security gates.
_PRODUCTION_ORDER = (
    "V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9", "V10")


def _canonical_prep_value(value: Any) -> Any:
    """Type-tagged canonical JSON representation for any PreparedTransaction
    field. Total: hostile or non-JSON values degrade to a tagged sentinel
    rather than raising, and distinct Python types (e.g. ``True`` vs ``1``)
    never collide."""
    try:
        if value is None:
            return None
        if type(value) is bool:
            return ["bool", value]
        if type(value) is int:
            return ["int", value]
        if type(value) is str:
            return ["str", value]
        if isinstance(value, Authority):
            return ["authority", value.name.lower()]
        if type(value) in (frozenset, set):
            items = [_canonical_prep_value(v) for v in value]
            items.sort(key=canonical_dumps)
            return ["set", items]
        if type(value) in (tuple, list):
            return [type(value).__name__, [_canonical_prep_value(v) for v in value]]
        if isinstance(value, Mapping):
            pairs = [
                [_canonical_prep_value(k), _canonical_prep_value(v)]
                for k, v in value.items()
            ]
            pairs.sort(key=canonical_dumps)
            return ["map", pairs]
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            return [
                type(value).__qualname__,
                [
                    [f.name, _canonical_prep_value(getattr(value, f.name))]
                    for f in dataclasses.fields(value)
                ],
            ]
        return ["other", type(value).__qualname__, repr(value)]
    except Exception:
        return ["unreadable", type(value).__qualname__, id(value)]


def _prep_digest(prep: PreparedTransaction) -> str:
    """Deterministic SHA-256 digest of a PreparedTransaction's full canonical
    delta and evaluation context."""
    payload = {
        "delta": prep.delta.to_dict(),
        "known_targets": _canonical_prep_value(prep.known_targets),
        "known_evidence": _canonical_prep_value(prep.known_evidence),
        "target_authorities": _canonical_prep_value(prep.target_authorities),
        "pinned_targets": _canonical_prep_value(prep.pinned_targets),
        "production_gates": _canonical_prep_value(prep.production_gates),
        "has_v5_hook": prep.v5_hook is not None,
        "v5_budget": _canonical_prep_value(prep.v5_budget),
        "auth_context": _canonical_prep_value(prep.auth_context),
        "expected_scope": _canonical_prep_value(prep.expected_scope),
        "required_right": _canonical_prep_value(prep.required_right),
        "revoked_principals": _canonical_prep_value(prep.revoked_principals),
        "min_epoch": _canonical_prep_value(prep.min_epoch),
        "current_seq": _canonical_prep_value(prep.current_seq),
        "resource_budget": _canonical_prep_value(prep.resource_budget),
        "resource_usage": _canonical_prep_value(prep.resource_usage),
        "disclosure": _canonical_prep_value(prep.disclosure),
        "provenance": _canonical_prep_value(prep.provenance),
        "policy_digest": _canonical_prep_value(prep.policy_digest),
        "current_payloads": _canonical_prep_value(prep.current_payloads),
        "current_kinds": _canonical_prep_value(prep.current_kinds),
    }
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def _outcome_bound(
    prep: PreparedTransaction,
    outcome: VerificationOutcome,
) -> bool:
    """True iff ``outcome`` was returned by ``verify()`` for this exact
    prepared transaction (same canonical digest and same V5 hook callable)."""
    if not isinstance(prep, PreparedTransaction) or not isinstance(outcome, VerificationOutcome):
        return False
    if outcome._verified is not True:
        return False
    if outcome._v5_hook is not prep.v5_hook:
        return False
    return (
        type(outcome.prep_digest) is str
        and outcome.prep_digest == _prep_digest(prep)
    )


def _production_pipeline(prep: PreparedTransaction) -> bool:
    """True when the full V0–V10 pipeline must run.

    ``production_gates=True`` always does; otherwise any supplied security
    input (v5 hook, auth context, resource budget, disclosure or provenance
    check) switches the pipeline on. With none of them the historic
    six-gate P0-07a tuple runs unchanged.
    """
    return prep.production_gates or any((
        prep.v5_hook is not None,
        prep.auth_context is not None,
        prep.expected_scope is not None,
        bool(prep.revoked_principals),
        prep.min_epoch is not None,
        prep.current_seq is not None,
        prep.resource_budget is not None,
        prep.disclosure is not None,
        prep.provenance is not None,
    ))


def verify(prep: PreparedTransaction) -> VerificationOutcome:
    """Run gates in fixed order, stopping at the first rejection.

    The outcome is total and deterministic: identical prepared input always
    yields the identical verdict object.
    """
    if _production_pipeline(prep):
        from .gates import V5_V10_GATES

        gate_fns = dict(_GATES) | dict(V5_V10_GATES)
        gates = tuple((gid, gate_fns[gid]) for gid in _PRODUCTION_ORDER)
    else:
        gates = _GATES
    results: list[GateResult] = []
    rejecting: str | None = None
    for gate_id, fn in gates:
        result = fn(prep)
        results.append(result)
        if not result.passed:
            rejecting = gate_id
            break
    passed = rejecting is None
    # not_applicable is dropped only for a gate that genuinely did not
    # run (passed with no check context); a rejected not_applicable —
    # e.g. a V5 hook verdict — is the rejection reason and must surface
    codes = tuple(
        r.reason for r in results
        if r.reason != "ok"
        and not (r.passed and r.reason == NOT_APPLICABLE))
    v5_metrics: dict[str, int] = {}
    for g in results:
        if g.gate == "V5" and g.metrics:
            v5_metrics = dict(g.metrics)
            break
    outcome = VerificationOutcome(
        gates=tuple(results), passed=passed,
        rejecting_gate=rejecting, reason_codes=codes,
        policy_digest=prep.policy_digest,
        v5_attempts=v5_metrics.get("attempts", 0),
        v5_tokens_used=v5_metrics.get("tokens", 0),
        v5_llm_calls=v5_metrics.get("llm_calls", 0),
        prep_digest=_prep_digest(prep),
    )
    object.__setattr__(outcome, "_verified", True)
    object.__setattr__(outcome, "_v5_hook", prep.v5_hook)
    return outcome


def to_commit(
    prep: PreparedTransaction,
    outcome: VerificationOutcome,
    *,
    correlation_id: str,
    auth_context_digest: str,
) -> dict[str, Any]:
    """The only commit-request constructor. A rejected, forged, or mismatched
    outcome raises — there is no repair path for a failed verification, by
    design.

    Returns the commit-request/1-shaped dict (schema-validated).
    """
    if not _outcome_bound(prep, outcome):
        raise PermissionError(
            "verification outcome is not bound to this prepared transaction: "
            "run verify(prep) first"
        )
    if not outcome.passed:
        raise PermissionError(f"verification rejected at {outcome.rejecting_gate}")

    # The decision digest binds the complete decision evidence: the full
    # canonical delta (branch, base revision, authority, ordered operations),
    # the frozen verification context that produced the verdict, the gate
    # outcomes, and the auth context. delta_id is branch-scoped, so it alone
    # cannot identify a decision — two different approved deltas must never
    # share a commit id.
    decision_input: dict[str, Any] = {
        "delta": prep.delta.to_dict(),
        "context": {
            "known_targets": sorted(prep.known_targets),
            "known_evidence": sorted(prep.known_evidence),
            "target_authorities": {
                t: (a.name.lower() if isinstance(a, Authority) else None)
                for t, a in prep.target_authorities.items()
            },
            "pinned_targets": sorted(prep.pinned_targets),
            "current_payloads": dict(prep.current_payloads),
            "current_kinds": dict(prep.current_kinds),
        },
        "gates": [[g.gate, g.passed, g.reason] for g in outcome.gates],
        "auth_context_digest": auth_context_digest,
    }
    if prep.policy_digest is not None:
        # the commit is cryptographically bound to the policy in force
        decision_input["policy_digest"] = prep.policy_digest
    decision_digest = hashlib.sha256(canonical_bytes(decision_input)).hexdigest()
    request = {
        "schema": "tameru.commit-request/1",
        "commit_id": "c" + decision_digest[:24],
        "correlation_id": correlation_id,
        "decision_digest": decision_digest,
        "delta_id": prep.delta.delta_id,
        "branch": prep.delta.branch,
        "auth_context_digest": auth_context_digest,
        # only gates that actually ran AND passed are stamped — a gate
        # with no check context is not_applicable, never a passed check
        "gates_passed": [
            g.gate for g in outcome.gates
            if g.passed and g.reason == "ok"],
    }
    validate(request, load_schema("commit-request/1"))
    return request


def build_receipt(
    prep: PreparedTransaction,
    outcome: VerificationOutcome,
    *,
    correlation_id: str,
    input_digest: str,
    output_digest: str,
    tokens_before: int = 0,
    tokens_after: int = 0,
) -> Receipt:
    """Total receipt for one verified transaction (receipt/2 shape).

    Every outcome — pass or reject — yields a receipt: the non-``ok`` gate
    reasons lead ``reason_codes``, followed by the ``gates:`` stamp (ids of
    the gates that passed, in order) and, when the transaction carried a
    policy digest, the ``policy:`` stamp binding the receipt to it. A
    security-gate rejection sets ``veto``.
    """
    if not _outcome_bound(prep, outcome):
        raise ValueError(
            "verification outcome is not bound to this prepared transaction: "
            "pass the VerificationOutcome returned by verify(prep)"
        )
    codes = list(outcome.reason_codes)
    codes.append("gates:" + ",".join(
        g.gate for g in outcome.gates
        if g.passed and g.reason == "ok"))
    if prep.policy_digest is not None:
        codes.append("policy:" + prep.policy_digest[:16])
    # the semantic hook's real cost is receipted, never hidden
    codes.extend(outcome.v5_codes())
    cid = correlation_id[:100]
    return Receipt(
        receipt_id=f"rcpt:{cid}:{input_digest[:16]}"[:128],
        correlation_id=cid[:128],
        input_digest=input_digest,
        output_digest=output_digest,
        tokens_before=TokenCount(
            value=tokens_before, exact=False, source="estimate:v1"),
        tokens_after=TokenCount(
            value=tokens_after, exact=False, source="estimate:v1"),
        reason_codes=tuple(codes), veto=outcome.security_reject)
