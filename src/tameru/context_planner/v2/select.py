"""Planner v2 decision kernel (WP-P0-06): comparator discipline + joint
transaction accounting.

ADT01 — the comparator depends on event kind, never on convenience:
* optional events compare against ``keep_now`` — scoring an optional keep
  relative to stock is forbidden even when stock is enabled;
* forced events compare against the stock action only when stock is
  genuinely enabled;
* stock disabled or stale-trigger compares against the ACTUAL feasible host
  fallback — never a hypothetical compulsory stock cut.

ADT02 — candidates evaluate as ONE joint transaction: utility against the
earliest changed rendered token, overlapping suffix reconstruction charged
ONCE (union, not independent sum), rejected candidates earn zero credit.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .cost import CostProfile

EVENT_KINDS = ("optional", "forced")
STOCK_STATES = ("enabled", "disabled", "stale_trigger")
COMPARATORS = ("keep_now", "stock_action", "actual_host_fallback")


@dataclass(frozen=True)
class CandidateAction:
    """One proposed rewrite: edit position plus expected utility in µtok."""

    position: int
    kind: str
    utility_utok: int


@dataclass(frozen=True)
class DecisionContext:
    """The decision frame: event, cache, stock — orthogonal by contract."""

    event_kind: str
    cache_state: str
    stock_state: str
    total_tokens: int
    block_size: int


@dataclass(frozen=True)
class PlannerDecision:
    """The joint-transaction outcome: chosen actions, charged once."""

    comparator: str
    chosen: tuple[CandidateAction, ...]
    rejected_count: int
    earliest_changed_token: int | None  # None = no-op keep
    suffix_charge_tokens: int
    cost_utok: int
    utility_utok: int
    net_utok: int
    acted: bool


def comparator_for(ctx: DecisionContext) -> str:
    """ADT01: comparator selection is a pure function of the frame."""
    if ctx.event_kind == "optional":
        return "keep_now"
    if ctx.stock_state == "enabled":
        return "stock_action"
    return "actual_host_fallback"


def earliest_changed(positions: Iterable[int]) -> int | None:
    """The single-count rewrite position across chosen candidates."""
    pos = sorted(p for p in positions if p >= 0)
    return pos[0] if pos else None


def joint_suffix_charge(positions: Iterable[int], total_tokens: int) -> int:
    """ADT02 union charge: from the earliest edit onward, exactly once.

    Independent per-candidate suffix sums overcount overlapping
    reconstruction; the union charges the longest suffix — everything after
    the earliest edit — a single time. Zero positions means no charge.
    """
    earliest = earliest_changed(positions)
    if earliest is None:
        return 0
    return total_tokens - min(earliest, total_tokens)


def select(
    candidates: Iterable[CandidateAction],
    ctx: DecisionContext,
    cost_profile: CostProfile,
    *,
    reused_tokens: int = 0,
) -> PlannerDecision:
    """Evaluate candidates as one joint transaction against the comparator.

    A candidate is chosen only when its marginal utility is positive under
    the joint accounting — but the suffix charge is computed once over the
    union of chosen positions, never per candidate. Rejected candidates earn
    zero credit and zero cost. ``net_utok`` is utility minus cost in integer
    µtok; acting requires a strictly positive net over the comparator,
    otherwise the decision is a first-class no-op: ``chosen`` is empty,
    ``acted`` is False and every candidate counts as rejected, while the
    evaluated accounting is still reported.
    """
    cands = tuple(candidates)
    positive = tuple(c for c in cands if c.utility_utok > 0)
    rejected = len(cands) - len(positive)
    positions = [c.position for c in positive]
    earliest = earliest_changed(positions)
    suffix = joint_suffix_charge(positions, ctx.total_tokens)
    cost = 0
    if positive:
        reprocessed = suffix
        cost = cost_profile.uncached_cost(reprocessed) + cost_profile.cached_cost(reused_tokens)
    utility = sum(c.utility_utok for c in positive)
    net = utility - cost
    acted = bool(positive) and net > 0
    return PlannerDecision(
        comparator=comparator_for(ctx),
        chosen=positive if acted else (),
        rejected_count=rejected if acted else len(cands),
        earliest_changed_token=earliest if acted else None,
        suffix_charge_tokens=suffix,
        cost_utok=cost,
        utility_utok=utility,
        net_utok=net,
        acted=acted,
    )
