"""EWMA hit-rate reconciliation + hysteresis/cooldown (WP-P0-06).

The planner's predictions are continuously judged against observed outcomes:
an exponentially-weighted hit rate tracks estimate quality; divergence
beyond ±0.15 triggers fallback to conservative mode after a 5-event
minimum. Hysteresis/cooldown stop oscillation: once triggered, conservative
mode persists for the cooldown window regardless of single good events.

All state transitions are pure functions of (state, event) — deterministic,
replayable, no wall-clock reads inside the kernel. Step indices, not time.
"""
from __future__ import annotations

from dataclasses import dataclass

DIVERGENCE_THRESHOLD = 0.15
MIN_EVENTS_BEFORE_FALLBACK = 5
DEFAULT_COOLDOWN_STEPS = 3


@dataclass(frozen=True)
class ReconciliationState:
    """Immutable reconciliation state; transitions return new instances."""

    hit_rate_milli: int          # EWMA hit rate, integer milli-units (0..1000)
    events: int
    conservative: bool
    cooldown_remaining: int
    alpha_milli: int = 300       # EWMA weight for the newest event, milli-units


def initial_state(alpha_milli: int = 300) -> ReconciliationState:
    return ReconciliationState(hit_rate_milli=1000, events=0,
                               conservative=False, cooldown_remaining=0,
                               alpha_milli=alpha_milli)


def observe_outcome(
    state: ReconciliationState,
    *,
    estimated: int,
    observed: int,
    step: int,
) -> ReconciliationState:
    """Fold one outcome into the EWMA, integer-exact.

    Hit ratio is capped at 1.0 — over-delivery is not a signal of estimate
    quality in the conservative direction. Divergence beyond ±0.15 with at
    least 5 events flips conservative mode on; cooldown counts down in
    steps regardless of event quality.
    """
    if estimated <= 0:
        ratio_milli = 1000 if observed >= 0 else 0
    else:
        ratio_milli = min(1000, (observed * 1000) // estimated)
    new_rate = (
        state.hit_rate_milli * (1000 - state.alpha_milli)
        + ratio_milli * state.alpha_milli
    ) // 1000
    events = state.events + 1
    cooldown = max(0, state.cooldown_remaining - 1)
    conservative = state.conservative
    if events >= MIN_EVENTS_BEFORE_FALLBACK and not conservative:
        if new_rate < 1000 - int(DIVERGENCE_THRESHOLD * 1000):
            conservative = True
            cooldown = DEFAULT_COOLDOWN_STEPS
    elif conservative and cooldown == 0:
        # exit only after cooldown elapsed AND quality recovered
        if new_rate >= 1000 - int(DIVERGENCE_THRESHOLD * 1000):
            conservative = False
    return ReconciliationState(
        hit_rate_milli=new_rate, events=events,
        conservative=conservative, cooldown_remaining=cooldown,
        alpha_milli=state.alpha_milli,
    )


@dataclass(frozen=True)
class HysteresisGate:
    """Trigger hysteresis: a candidate action must beat the trigger by the
    margin, and re-triggering is suppressed during cooldown."""

    margin_utok: int
    cooldown_steps: int
    last_trigger_step: int = -10**9

    def __post_init__(self) -> None:
        for name in ("margin_utok", "cooldown_steps", "last_trigger_step"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an int")
        if self.margin_utok < 0 or self.cooldown_steps < 0:
            raise ValueError("margin_utok and cooldown_steps must be nonnegative")

    def may_trigger(self, net_utility_utok: int, step: int) -> tuple[bool, "HysteresisGate"]:
        in_cooldown = step - self.last_trigger_step < self.cooldown_steps
        if in_cooldown or net_utility_utok < self.margin_utok:
            return False, self
        return True, HysteresisGate(
            margin_utok=self.margin_utok,
            cooldown_steps=self.cooldown_steps,
            last_trigger_step=step,
        )
