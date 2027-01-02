"""Online rent-vs-recompute prefix-edit scheduling (LazySweep, arXiv:2612.28038).

Under prefix caching, keeping dead/superseded tokens behind a warm prefix
incurs a recurring cached-read rent on every subsequent turn, whereas
rewriting the prefix pays a one-time recompute price over the retained
suffix.  LazySweep accumulates dead-token cached-read rent across turns
and triggers one coalesced prefix sweep once cumulative rent reaches the
current recompute price — proven ``2(1 + eta)``-competitive against the
hindsight-optimal sweep schedule.

Between sweeps (``reason == "defer_append_only"``), callers can append
compact supersession errata at the tail (preserving 100% warm prefix
reuse) instead of mutating mid-prefix history on every turn.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .cache import CACHE_STATES
from .cost import CostProfile

SWEEP_REASONS: tuple[str, ...] = (
    "no_dead_tokens",
    "cache_cold_immediate",
    "capacity_forced",
    "rent_reached_price",
    "defer_append_only",
)


def _nonneg_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative int, got {value!r}")
    return value


@dataclass(frozen=True)
class LazySweepState:
    """Immutable cross-turn rent accumulator for one session prefix."""

    cumulative_rent_utok: int = 0
    dead_tokens: int = 0
    sweeps: int = 0
    turns_since_sweep: int = 0

    def __post_init__(self) -> None:
        _nonneg_int(self.cumulative_rent_utok, "cumulative_rent_utok")
        _nonneg_int(self.dead_tokens, "dead_tokens")
        _nonneg_int(self.sweeps, "sweeps")
        _nonneg_int(self.turns_since_sweep, "turns_since_sweep")


@dataclass(frozen=True)
class SweepDecision:
    """Deterministic scheduling verdict for one turn."""

    should_sweep: bool
    reason: str
    cumulative_rent_utok: int
    sweep_price_utok: int
    dead_tokens: int
    retained_suffix_tokens: int
    next_state: LazySweepState


def sweep_recompute_price_utok(
    retained_suffix_tokens: int,
    cost_profile: CostProfile,
) -> int:
    """One-time incremental prefix-rewrite price in micro-tokens.

    When a prefix is rewritten, the retained suffix shifts from cached-read
    pricing to uncached prefill pricing for one turn.
    """
    suffix = _nonneg_int(retained_suffix_tokens, "retained_suffix_tokens")
    spread = max(0, cost_profile.uncached_token - cost_profile.cached_read_token)
    return suffix * spread


def evaluate_sweep(
    state: LazySweepState,
    *,
    dead_tokens: int,
    retained_suffix_tokens: int,
    cost_profile: CostProfile,
    cache_state: str,
    capacity_forced: bool = False,
    min_dead_tokens: int = 1,
) -> SweepDecision:
    """Decide whether to sweep the prefix now or defer with append-only errata.

    Fail-closed on unknown/cold cache states (ADT03): when ``cache_state``
    is ``"cold"`` or ``"unknown"``, no warm prefix exists to protect, so
    sweeping dead tokens incurs zero incremental cache penalty.
    """
    dead = _nonneg_int(dead_tokens, "dead_tokens")
    suffix = _nonneg_int(retained_suffix_tokens, "retained_suffix_tokens")
    min_dead = _nonneg_int(min_dead_tokens, "min_dead_tokens")
    if not isinstance(capacity_forced, bool):
        raise ValueError("capacity_forced must be a bool")
    if cache_state not in CACHE_STATES:
        raise ValueError(f"unknown cache_state: {cache_state!r}")

    price = sweep_recompute_price_utok(suffix, cost_profile)

    if dead < max(1, min_dead) and not capacity_forced:
        nxt = LazySweepState(
            cumulative_rent_utok=state.cumulative_rent_utok,
            dead_tokens=dead,
            sweeps=state.sweeps,
            turns_since_sweep=state.turns_since_sweep + 1,
        )
        return SweepDecision(
            should_sweep=False,
            reason="no_dead_tokens",
            cumulative_rent_utok=state.cumulative_rent_utok,
            sweep_price_utok=price,
            dead_tokens=dead,
            retained_suffix_tokens=suffix,
            next_state=nxt,
        )

    if capacity_forced:
        nxt = LazySweepState(
            cumulative_rent_utok=0,
            dead_tokens=0,
            sweeps=state.sweeps + 1,
            turns_since_sweep=0,
        )
        return SweepDecision(
            should_sweep=True,
            reason="capacity_forced",
            cumulative_rent_utok=state.cumulative_rent_utok,
            sweep_price_utok=price,
            dead_tokens=dead,
            retained_suffix_tokens=suffix,
            next_state=nxt,
        )

    # Cold or unknown cache: no verified warm prefix to lose — sweep cleanly.
    if cache_state not in ("warm", "partial"):
        nxt = LazySweepState(
            cumulative_rent_utok=0,
            dead_tokens=0,
            sweeps=state.sweeps + 1,
            turns_since_sweep=0,
        )
        return SweepDecision(
            should_sweep=True,
            reason="cache_cold_immediate",
            cumulative_rent_utok=state.cumulative_rent_utok,
            sweep_price_utok=0,
            dead_tokens=dead,
            retained_suffix_tokens=suffix,
            next_state=nxt,
        )

    turn_rent = dead * cost_profile.cached_read_token
    new_rent = state.cumulative_rent_utok + turn_rent

    if new_rent >= price and turn_rent > 0:
        nxt = LazySweepState(
            cumulative_rent_utok=0,
            dead_tokens=0,
            sweeps=state.sweeps + 1,
            turns_since_sweep=0,
        )
        return SweepDecision(
            should_sweep=True,
            reason="rent_reached_price",
            cumulative_rent_utok=new_rent,
            sweep_price_utok=price,
            dead_tokens=dead,
            retained_suffix_tokens=suffix,
            next_state=nxt,
        )

    nxt = LazySweepState(
        cumulative_rent_utok=new_rent,
        dead_tokens=dead,
        sweeps=state.sweeps,
        turns_since_sweep=state.turns_since_sweep + 1,
    )
    return SweepDecision(
        should_sweep=False,
        reason="defer_append_only",
        cumulative_rent_utok=new_rent,
        sweep_price_utok=price,
        dead_tokens=dead,
        retained_suffix_tokens=suffix,
        next_state=nxt,
    )


def hindsight_optimal_cost(
    new_dead_per_turn: Sequence[int],
    retained_suffix_per_turn: Sequence[int],
    cost_profile: CostProfile,
) -> int:
    """Exact dynamic-programming hindsight-optimal cost (utok) for offline benchmarking.

    At each turn ``t``, ``new_dead_per_turn[t]`` stale tokens accumulate
    before the call; either sweep before paying turn ``t``'s dead-token
    rent (paying ``sweep_recompute_price_utok(retained_suffix_per_turn[t])``
    and resetting accumulated dead tokens to 0) or defer and pay cached-read
    rent on all accumulated dead tokens since the previous sweep.
    """
    n = len(new_dead_per_turn)
    if len(retained_suffix_per_turn) != n:
        raise ValueError("new_dead_per_turn and retained_suffix_per_turn must have equal length")
    if n == 0:
        return 0
    for d, s in zip(new_dead_per_turn, retained_suffix_per_turn):
        _nonneg_int(d, "new_dead_per_turn entry")
        _nonneg_int(s, "retained_suffix_per_turn entry")

    cached = cost_profile.cached_read_token
    prices = [sweep_recompute_price_utok(s, cost_profile) for s in retained_suffix_per_turn]

    def seg_rent(start: int, end: int) -> int:
        acc = 0
        rent = 0
        for t in range(start, end):
            acc += new_dead_per_turn[t]
            rent += acc * cached
        return rent

    # dp[i] = minimum total cost over turns [i..n-1] starting at turn i with
    # 0 carried dead tokens.  At turn j >= i, sweeping clears all dead tokens
    # accumulated in [i..j], pays prices[j] (and 0 rent on turn j), then pays
    # dp[j + 1].
    dp = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        best = seg_rent(i, n)  # never sweep during [i..n-1]
        for j in range(i, n):
            cand = seg_rent(i, j) + prices[j] + dp[j + 1]
            if cand < best:
                best = cand
        dp[i] = best
    return dp[0]
