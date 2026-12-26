"""Remaining-turns distribution (WP-P0-06): amortising rewrite cost over
an uncertain session horizon.

A rewrite pays off only across the reads that remain. The future is
unknowable, so the planner carries a distribution, never a point estimate
dressed as fact. The decision-relevant statistic is the CONSERVATIVE
expectation: a lower-quantile read count — acting on the mean would
systematically over-invest in rewrites that long sessions amortise but
typical sessions do not. Integer milli-probabilities throughout.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RemainingTurns:
    """A discrete distribution over remaining reads in the session."""

    # (turns, milli_probability) pairs, sorted by turns ascending,
    # probabilities summing to 1000 (integer-exact, no floats).
    outcomes: tuple[tuple[int, int], ...]

    def __post_init__(self) -> None:
        if not self.outcomes:
            raise ValueError("distribution must have at least one outcome")
        prev_turns = -1
        for outcome in self.outcomes:
            if not isinstance(outcome, (tuple, list)) or len(outcome) != 2:
                raise ValueError(
                    "each outcome must be a (turns, probability) pair")
            turns, prob = outcome
            if (isinstance(turns, bool) or isinstance(prob, bool)
                    or not isinstance(turns, int)
                    or not isinstance(prob, int)):
                raise ValueError("outcome members must be ints")
            if turns <= prev_turns:
                raise ValueError(
                    "outcome turns must be strictly ascending")
            prev_turns = turns
            if turns < 0 or prob < 0:
                raise ValueError(
                    "turns and probabilities must be non-negative")
        total = sum(p for _, p in self.outcomes)
        if total != 1000:
            raise ValueError(f"milli-probabilities must sum to 1000, got {total}")

    def expected_milli(self) -> int:
        """Mean remaining turns in milli-units (7.5 turns -> 7500).

        turns x milli-probability is already milli-turns — no rescaling.
        Information only; decisions use conservative_reads().
        """
        return sum(t * p for t, p in self.outcomes)

    def quantile(self, q_milli: int) -> int:
        """The turns value at cumulative probability q (milli-units)."""
        cumulative = 0
        for turns, prob in self.outcomes:
            cumulative += prob
            if cumulative >= q_milli:
                return turns
        return self.outcomes[-1][0]

    def conservative_reads(self) -> int:
        """Decision statistic: the 25% quantile — the planner amortises over
        what a quarter of sessions fall BELOW, never over the mean."""
        return self.quantile(250)


def degenerate(turns: int) -> RemainingTurns:
    """A known-exact horizon — tests and fixed-length episodes only."""
    return RemainingTurns(outcomes=((turns, 1000),))


def amortized_cost(total_cost_utok: int, horizon: RemainingTurns) -> int:
    """Per-read cost against the conservative horizon.

    A zero-conservative-horizon means no amortisation is justified at all:
    the full cost lands on the current read.
    """
    reads = horizon.conservative_reads()
    if reads <= 0:
        return total_cost_utok
    return total_cost_utok // reads
