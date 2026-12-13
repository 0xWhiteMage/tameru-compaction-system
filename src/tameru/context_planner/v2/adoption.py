"""Adoption reconciliation (WP-P0-06 part 2, AD-10): proposal ≠ applied.

The planner proposes; only the host applies. Every candidate travels the
funnel considered → eligible → attempted → prepared → verified → committed
→ host_applied, and the core rule is load-bearing: a prepared, verified or
even committed action is NEVER reported as applied — realisation exists
only when the host confirms. Content-free throughout: counts, digests and
reason codes, never payload text.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Iterable

FUNNEL_STAGES = (
    "considered", "eligible", "attempted", "prepared",
    "verified", "committed", "host_applied",
)


@dataclass(frozen=True)
class CandidateOutcome:
    """One candidate's funnel position plus its closed reason code."""

    candidate_id: str
    furthest_stage: str  # a FUNNEL_STAGES member, or "rejected"/"fallback"
    reason_code: str
    host_confirmed: bool = False

    def __post_init__(self) -> None:
        valid = set(FUNNEL_STAGES) | {"rejected", "fallback"}
        if self.furthest_stage not in valid:
            raise ValueError(f"furthest_stage must be one of {sorted(valid)}")


@dataclass(frozen=True)
class AdoptionReceipt:
    """The reconciliation record: what was proposed vs what the host did."""

    session_scope: str
    branch: str
    parent_revision: int
    proposal_digest: str
    counts: dict[str, int]
    reconciliation: str  # applied | partial | none | unknown
    cache_state_at_apply: str
    config_digest: str

    def realised_count(self) -> int:
        """AD-10: only host-confirmed applications count as realised."""
        return self.counts.get("host_applied", 0)


@dataclass(frozen=True)
class ProposalCandidate:
    """One proposed action bound into the proposal digest.

    The digest covers identity AND material content: two proposals that
    share candidate ids but differ in action, position, content or
    provenance must never produce the same digest — a host confirmation
    reconciles against exactly the proposal that was prepared.
    """

    candidate_id: str
    action: str            # action type, e.g. extract | keep | restore
    position: int          # edit position in the rendered prompt
    content_digest: str    # sha256 hex of the canonical action parameters/content
    provenance: str        # where the candidate content came from


def proposal_digest_for(
    candidates: Iterable[ProposalCandidate], *, policy_id: str, parent_revision: int
) -> str:
    """Digest binding a proposal to its exact content and provenance.

    Canonical encoding: candidates sorted by id, each contributing its id,
    action, position, content digest and provenance, plus the policy id and
    parent revision — order-independent, mutation-sensitive.
    """
    payload = {
        "policy_id": policy_id,
        "parent_revision": parent_revision,
        "candidates": [
            {
                "candidate_id": c.candidate_id,
                "action": c.action,
                "position": c.position,
                "content_digest": c.content_digest,
                "provenance": c.provenance,
            }
            for c in sorted(candidates, key=lambda c: c.candidate_id)
        ],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def reconcile(
    outcomes: Iterable[CandidateOutcome],
    *,
    session_scope: str,
    branch: str,
    parent_revision: int,
    proposal_digest: str,
    cache_state_at_apply: str,
    config_digest: str,
) -> AdoptionReceipt:
    """Build the receipt from per-candidate funnel outcomes.

    Funnel invariants enforced at construction: stage counts are monotone
    non-increasing along the funnel (nothing can be further along than it
    was earlier), and host_applied never exceeds committed. Violations are
    caller errors — the receipt never fabricates a plausible-looking but
    inconsistent funnel.
    """
    outcomes = tuple(outcomes)
    counts: dict[str, int] = {stage: 0 for stage in FUNNEL_STAGES}
    counts["rejected"] = 0
    counts["fallback"] = 0
    for outcome in outcomes:
        stage = outcome.furthest_stage
        if stage in ("rejected", "fallback"):
            counts[stage] += 1
            counts["considered"] += 1
            continue
        idx = FUNNEL_STAGES.index(stage)
        for s in FUNNEL_STAGES[: idx + 1]:
            counts[s] += 1
        # AD-10: host_applied requires explicit host confirmation — reaching
        # the committed stage alone never upgrades a candidate to applied.
        if stage == "host_applied" and not outcome.host_confirmed:
            raise ValueError(
                f"candidate {outcome.candidate_id}: host_applied requires host_confirmed=True"
            )
    for earlier, later in zip(FUNNEL_STAGES, FUNNEL_STAGES[1:]):
        if counts[later] > counts[earlier]:
            raise ValueError(f"funnel violation: {later} exceeds {earlier}")
    applied = counts["host_applied"]
    considered = counts["considered"]
    if applied == 0:
        reconciliation = "none" if considered else "unknown"
    elif applied == counts["committed"] == considered:
        reconciliation = "applied"
    else:
        reconciliation = "partial"
    return AdoptionReceipt(
        session_scope=session_scope, branch=branch,
        parent_revision=parent_revision, proposal_digest=proposal_digest,
        counts=counts, reconciliation=reconciliation,
        cache_state_at_apply=cache_state_at_apply, config_digest=config_digest,
    )
