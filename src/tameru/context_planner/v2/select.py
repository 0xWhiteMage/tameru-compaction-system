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
The transaction is the best suffix subset: every useful edit from one
position onward, so an early edit never vetoes a profitable tail.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from .cost import CostProfile, transaction_cost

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


@dataclass(frozen=True)
class HostTransaction:
    """One WHOLE mutually-exclusive pre-screened, host-verified rendered
    transaction over one request — never a per-item delta.

    ``verified_prefix_tokens`` is host-confirmed matching complete blocks
    AFTER the edit (no inferred hits); ``rebuild_tokens`` is the union of
    suffix work replacing — not adding to — uncached prefill on those
    tokens; ``overhead_utok`` prices generation, verification, rework and
    risk; ``avoided_work_utok`` credits work avoided, excluding input
    costs already priced. No raw host strings: identity is the content
    digest only.
    """

    action: str
    content_digest: str
    rendered_tokens: int
    verified_prefix_tokens: int = 0
    rebuild_tokens: int = 0
    resident_bytes: int = 0
    overhead_utok: int = 0
    avoided_work_utok: int = 0

    def __post_init__(self) -> None:
        if self.action not in (*COMPARATORS, "compact", "restore", "update"):
            raise ValueError(f"unknown host transaction action: {self.action!r}")
        if not isinstance(self.content_digest, str) \
                or re.fullmatch(r"[0-9a-f]{64}", self.content_digest) is None:
            raise ValueError("content_digest must be 64 lowercase hex chars")
        for name in ("rendered_tokens", "verified_prefix_tokens",
                     "rebuild_tokens", "resident_bytes", "overhead_utok",
                     "avoided_work_utok"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) \
                    or not 0 <= value <= (1 << 62):
                raise ValueError(f"{name} must be an int in 0..2**62")
        if self.verified_prefix_tokens + self.rebuild_tokens \
                > self.rendered_tokens:
            raise ValueError(
                "verified_prefix_tokens + rebuild_tokens exceeds "
                "rendered_tokens")

    def net_cost(
        self,
        profile: CostProfile,
        cache_state: str,
        *,
        future_reads: int = 0,
    ) -> int:
        """µtok cost of this transaction under ``profile``/``cache_state``.

        Only ``warm``/``partial`` cache earns verified-prefix reuse;
        ``cold``, ``unknown`` and anything else reprocess it. Verified
        prefix and rebuild regions never overlap, so nothing is priced
        twice. ``future_reads`` amortises the per-read cost of the
        resulting context over the turns still to come: each future read
        re-reads ``rendered_tokens`` at the cached-read price when the
        cache state is ``warm``/``partial``/``cold`` (the rewrite is what
        makes those reads cheap) and at the uncached price otherwise,
        plus the resident-memory price — while overhead and avoided work
        are charged once, on this request only.
        """
        if isinstance(future_reads, bool) or not isinstance(future_reads, int) \
                or not 0 <= future_reads <= (1 << 20):
            raise ValueError("future_reads must be an int in 0..2**20")
        reuse = (self.verified_prefix_tokens
                 if cache_state in ("warm", "partial") else 0)
        read_price = (profile.cached_read_token
                      if cache_state in ("warm", "partial", "cold")
                      else profile.uncached_token)
        return (transaction_cost(
            profile=profile, reused_tokens=reuse,
            reprocessed_tokens=(
                self.rendered_tokens - reuse - self.rebuild_tokens),
            suffix_rebuilt_tokens=self.rebuild_tokens,
            resident_payload_bytes=self.resident_bytes,
            cache_state=cache_state)
            + self.overhead_utok - self.avoided_work_utok
            + future_reads * (
                self.rendered_tokens * read_price
                + profile.memory_cost(self.resident_bytes)))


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


def _best_suffix(
    candidates: tuple[CandidateAction, ...],
    total_tokens: int,
    cost_profile: CostProfile,
) -> tuple[CandidateAction, ...]:
    """The suffix subset with the highest utility net of its rebuild.

    Only the earliest edit sets the rebuild charge, so once a position is
    paid for, every positive-utility edit at or after it is free to join:
    the optimum over all subsets is always a suffix. One right-to-left
    sweep finds it in O(n log n). Ties keep the later start, which leaves
    more of the warm prefix intact. ``candidates`` must all have positive
    utility; input order is preserved.
    """
    def charge(c: CandidateAction) -> int:
        return joint_suffix_charge((c.position,), total_tokens)

    best_net: int | None = None
    best_charge = 0
    utility = 0
    for c in sorted(candidates, key=charge):
        # Inside a same-charge group the last member has the highest net,
        # so the group never needs to be split or detected.
        utility += c.utility_utok
        net = utility - cost_profile.suffix_cost(charge(c))
        if best_net is None or net > best_net:
            best_net, best_charge = net, charge(c)
    return tuple(c for c in candidates if charge(c) <= best_charge)


def select(
    candidates: Iterable[CandidateAction],
    ctx: DecisionContext,
    cost_profile: CostProfile,
    *,
    reused_tokens: int = 0,
) -> PlannerDecision:
    """Evaluate candidates as one joint transaction against the comparator.

    The transaction is the suffix subset of positive-utility candidates
    with the highest net: an early edit joins only when it pays for the
    extra suffix it invalidates. The suffix charge is computed once over
    the union of chosen positions, never per candidate. Rejected candidates
    earn zero credit and zero cost. ``net_utok`` is utility minus cost in
    integer µtok; acting requires a strictly positive net over the
    comparator, otherwise the decision is a first-class no-op: ``chosen`` is
    empty, ``acted`` is False and every candidate counts as rejected, while
    the accounting of the best evaluated subset is still reported.
    """
    cands = tuple(candidates)
    best = _best_suffix(
        tuple(c for c in cands if c.utility_utok > 0),
        ctx.total_tokens, cost_profile)
    positions = [c.position for c in best]
    earliest = earliest_changed(positions)
    suffix = joint_suffix_charge(positions, ctx.total_tokens)
    cost = 0
    if best:
        # the suffix is reconstruction work — priced at the profile's
        # suffix rate, not as fresh prefill; reused prefix earns the
        # cached-read price only under warm/partial cache — cold and
        # unknown re-read at full price.
        reused = (cost_profile.cached_cost(reused_tokens)
                  if ctx.cache_state in ("warm", "partial")
                  else cost_profile.uncached_cost(reused_tokens))
        cost = cost_profile.suffix_cost(suffix) + reused
    utility = sum(c.utility_utok for c in best)
    net = utility - cost
    acted = bool(best) and net > 0
    return PlannerDecision(
        comparator=comparator_for(ctx),
        chosen=best if acted else (),
        rejected_count=len(cands) - len(best) if acted else len(cands),
        earliest_changed_token=earliest if acted else None,
        suffix_charge_tokens=suffix,
        cost_utok=cost,
        utility_utok=utility,
        net_utok=net,
        acted=acted,
    )
