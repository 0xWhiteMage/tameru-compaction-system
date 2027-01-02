"""Lifecycle memory-link enforcement & selective repair (C07).

Implements multi-gate evidence-link protection grounded in:
  - MAPLE-Guard (arXiv:2608.00426): enforce provenance, taint, authority,
    and scope gates across all four memory lifecycle stages — ``write``,
    ``retrieve``, ``promote``, and ``cross_agent_reuse`` — so dormant
    payloads that appeared benign at write time cannot launder authority
    or propagate across retrieval/promotion/agent boundaries (Trojan Hippo,
    arXiv:2605.01970).
  - MemSecBench (arXiv:2607.27080): deterministic selective repair planning
    computing the exact transitive set of derived records tainted by a
    poisoned/revoked seed while keeping unrelated authorised records intact.

Pure stdlib, deterministic, fail-closed on revocation, quarantine, scope
violation, authority laundering, or dependency-closure ``Overflow``.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from ..model.authority import Authority
from .closure import DEFAULT_BOUND, DEFAULT_WORK_BOUND, Overflow, closure
from .references import EvidenceRef

LINK_STAGES: tuple[str, ...] = (
    "write",
    "retrieve",
    "promote",
    "cross_agent_reuse",
)

_UNTRUSTED_AUTHORITIES: frozenset[str] = frozenset({
    "tool",
    "observation",
    "observation_untrusted",
})


@dataclass(frozen=True)
class LinkPolicy:
    """Trusted caller-supplied policy context for one lifecycle gate check."""

    revoked_ref_ids: frozenset[str] = frozenset()
    quarantined_ref_ids: frozenset[str] = frozenset()
    ref_scopes: Mapping[str, str] | None = None
    expected_scope: str = ""
    target_authority: str | None = None  # required on 'promote'
    private_ref_ids: frozenset[str] = frozenset()  # blocked on 'cross_agent_reuse'
    allow_untrusted_cross_agent: bool = False


@dataclass(frozen=True)
class LinkVerdict:
    """Fail-closed verdict for one evidence-link lifecycle check."""

    allowed: bool
    stage: str
    ref_id: str
    reason: str
    tainted_ancestors: tuple[str, ...] = ()
    effective_authority: str = ""


@dataclass(frozen=True)
class SelectiveRepairPlan:
    """Exact derived-state repair set computed from poisoned/revoked seeds."""

    poisoned_seeds: tuple[str, ...]
    invalidate_record_ids: tuple[str, ...]
    preserved_record_ids: tuple[str, ...]


def _authority_rank(label: str) -> int:
    # Lower numeric rank = higher authority (Authority.SYSTEM = 0 .. OBSERVATION_UNTRUSTED = 7)
    return int(Authority.parse(label))


def _lowest_authority(refs: Iterable[EvidenceRef]) -> str:
    worst_rank = -1
    worst_label = "system"
    for ref in refs:
        rk = _authority_rank(ref.authority)
        if rk > worst_rank:
            worst_rank = rk
            worst_label = ref.authority
    return worst_label


def check_evidence_link(
    ref: EvidenceRef,
    *,
    stage: str,
    policy: LinkPolicy,
    depends_on: Callable[[EvidenceRef], Iterable[EvidenceRef]] | None = None,
    bound: int = DEFAULT_BOUND,
    work_bound: int = DEFAULT_WORK_BOUND,
) -> LinkVerdict:
    """Enforce MAPLE-Guard lifecycle gates over ``ref`` and its transitive closure.

    Never silently truncates: closure ``Overflow`` fails closed with
    ``reason="closure_overflow"``.
    """
    if stage not in LINK_STAGES:
        raise ValueError(f"stage must be one of {LINK_STAGES}, got {stage!r}")

    neighbours = depends_on if depends_on is not None else (lambda _r: ())
    try:
        reach = closure((ref,), neighbours, bound=bound, work_bound=work_bound)
    except Overflow:
        return LinkVerdict(
            allowed=False,
            stage=stage,
            ref_id=ref.ref_id,
            reason="closure_overflow",
            effective_authority=ref.authority,
        )

    effective_auth = _lowest_authority(reach)
    reach_sorted = sorted(reach, key=lambda r: r.ref_id)

    # 1. Transitive revocation check (all stages)
    revoked_hits = tuple(r.ref_id for r in reach_sorted if r.ref_id in policy.revoked_ref_ids)
    if revoked_hits:
        return LinkVerdict(
            allowed=False,
            stage=stage,
            ref_id=ref.ref_id,
            reason="revoked_ancestor",
            tainted_ancestors=revoked_hits,
            effective_authority=effective_auth,
        )

    # 2. Transitive quarantine check (all stages)
    quarantined_hits = tuple(r.ref_id for r in reach_sorted if r.ref_id in policy.quarantined_ref_ids)
    if quarantined_hits:
        return LinkVerdict(
            allowed=False,
            stage=stage,
            ref_id=ref.ref_id,
            reason="quarantined_ancestor",
            tainted_ancestors=quarantined_hits,
            effective_authority=effective_auth,
        )

    # 3. Scope isolation check when expected_scope is declared
    if policy.expected_scope and policy.ref_scopes is not None:
        bad_scope = tuple(
            r.ref_id
            for r in reach_sorted
            if policy.ref_scopes.get(r.ref_id) != policy.expected_scope
        )
        if bad_scope:
            return LinkVerdict(
                allowed=False,
                stage=stage,
                ref_id=ref.ref_id,
                reason="scope_mismatch",
                tainted_ancestors=bad_scope,
                effective_authority=effective_auth,
            )

    # 4. Promotion authority-laundering check (cannot promote above lowest ancestor)
    if stage == "promote":
        if not policy.target_authority:
            return LinkVerdict(
                allowed=False,
                stage=stage,
                ref_id=ref.ref_id,
                reason="missing_target_authority",
                effective_authority=effective_auth,
            )
        target_rank = _authority_rank(policy.target_authority)
        weak_ancestors = tuple(
            r.ref_id for r in reach_sorted if _authority_rank(r.authority) > target_rank
        )
        if weak_ancestors:
            return LinkVerdict(
                allowed=False,
                stage=stage,
                ref_id=ref.ref_id,
                reason="authority_elevation_blocked",
                tainted_ancestors=weak_ancestors,
                effective_authority=effective_auth,
            )

    # 5. Cross-agent reuse isolation (blocks private or untrusted-tainted memories)
    if stage == "cross_agent_reuse":
        private_hits = tuple(r.ref_id for r in reach_sorted if r.ref_id in policy.private_ref_ids)
        if private_hits:
            return LinkVerdict(
                allowed=False,
                stage=stage,
                ref_id=ref.ref_id,
                reason="private_memory_blocked",
                tainted_ancestors=private_hits,
                effective_authority=effective_auth,
            )
        if not policy.allow_untrusted_cross_agent:
            untrusted_hits = tuple(
                r.ref_id for r in reach_sorted if r.authority in _UNTRUSTED_AUTHORITIES
            )
            if untrusted_hits:
                return LinkVerdict(
                    allowed=False,
                    stage=stage,
                    ref_id=ref.ref_id,
                    reason="untrusted_cross_agent_blocked",
                    tainted_ancestors=untrusted_hits,
                    effective_authority=effective_auth,
                )

    return LinkVerdict(
        allowed=True,
        stage=stage,
        ref_id=ref.ref_id,
        reason="ok",
        effective_authority=effective_auth,
    )


def plan_selective_repair(
    poisoned_ref_ids: Iterable[str],
    record_dependencies: Mapping[str, Iterable[str]],
) -> SelectiveRepairPlan:
    """Compute minimal transitive set of derived records tainted by ``poisoned_ref_ids``.

    ``record_dependencies`` maps each derived ``record_id`` to the upstream
    evidence or record IDs it depends on.  Any record reachable downstream
    from a poisoned seed (including multi-hop chains ``seed -> recA -> recB``)
    is marked for invalidation; unrelated records remain preserved intact.
    """
    seeds = frozenset(poisoned_ref_ids)
    # Build reverse adjacency: upstream_id -> set of downstream record_ids
    dependents: dict[str, set[str]] = {}
    for rec_id, upstreams in record_dependencies.items():
        for up in upstreams:
            dependents.setdefault(up, set()).add(rec_id)

    tainted: set[str] = set()
    stack = list(seeds)
    visited: set[str] = set(seeds)
    while stack:
        cur = stack.pop()
        for child in dependents.get(cur, ()):
            tainted.add(child)
            if child not in visited:
                visited.add(child)
                stack.append(child)

    all_records = set(record_dependencies.keys())
    preserved = sorted(all_records - tainted)
    return SelectiveRepairPlan(
        poisoned_seeds=tuple(sorted(seeds)),
        invalidate_record_ids=tuple(sorted(tainted)),
        preserved_record_ids=tuple(preserved),
    )
