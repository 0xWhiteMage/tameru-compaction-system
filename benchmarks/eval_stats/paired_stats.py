"""Paired evaluation statistics, commitment metrics and interaction-cost helpers.

Pure-stdlib helpers for benchmark evaluation:
  - Paired 2x2 discordant-pair testing (exact two-sided and one-sided McNemar
    p-values, paired-difference Wald normal-approximation CI, and a
    normal-approximation paired non-inferiority sample-size estimate —
    arXiv:2612.50984, arXiv:2411.00640).
  - Formal commitment metrics (Context Codec, arXiv:2605.17304):
    Critical Atom Recall, Weighted Atom Recall, Commitment Density,
    round-trip recoverability.
  - Interaction / reacquisition cost accounting (arXiv:2608.16370):
    reacquisition ratio, extra retrieval calls per task, effective cost per
    successful task.
"""
from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class PairedBinaryResult:
    """2x2 paired contingency summary for two arms (A = baseline, B = candidate)."""

    n: int
    both_pass: int     # n11
    a_only: int        # n10 (baseline wins)
    b_only: int        # n01 (candidate wins)
    both_fail: int     # n00
    rate_a: float
    rate_b: float
    diff_b_minus_a: float
    ci95_low: float
    ci95_high: float
    mcnemar_exact_two_sided_p: float
    mcnemar_exact_one_sided_b_gt_a_p: float
    non_inferior_at_margin: bool | None  # True=pass, False=fail, None=inconclusive


def _binom_cdf(k: int, n: int, p: float = 0.5) -> float:
    """Exact binomial CDF P(X <= k) for X ~ Binomial(n, p)."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    total = 0.0
    for i in range(k + 1):
        total += math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i))
    return min(1.0, total)


def paired_binary_analysis(
    outcomes_a: Sequence[bool],
    outcomes_b: Sequence[bool],
    *,
    non_inferiority_margin: float = -0.02,
) -> PairedBinaryResult:
    """Paired binary comparison with exact discordant counts and McNemar p-values.

    The confidence interval and non-inferiority bounds use the Wald normal
    approximation documented in the module docstring; they are not exact intervals.
    """
    n = len(outcomes_a)
    if len(outcomes_b) != n or n == 0:
        raise ValueError("outcomes_a and outcomes_b must be non-empty equal-length sequences")

    n11 = sum(1 for a, b in zip(outcomes_a, outcomes_b) if a and b)
    n10 = sum(1 for a, b in zip(outcomes_a, outcomes_b) if a and not b)
    n01 = sum(1 for a, b in zip(outcomes_a, outcomes_b) if (not a) and b)
    n00 = n - n11 - n10 - n01

    rate_a = (n11 + n10) / n
    rate_b = (n11 + n01) / n
    diff = rate_b - rate_a

    # Wald normal approximation on item-level differences d_i in {-1, 0, +1}.
    # Var(d_i) = (n01 + n10)/n - diff^2; the standard error of the mean difference
    # is sqrt(Var(d_i) / n).
    disc = n01 + n10
    var_d = max(0.0, (disc / n) - (diff * diff))
    se = math.sqrt(var_d / n)
    z95 = 1.959963984540054
    ci_lo = max(-1.0, diff - z95 * se)
    ci_hi = min(1.0, diff + z95 * se)

    # Exact McNemar test on discordant pairs (n01 + n10)
    if disc == 0:
        p_two = 1.0
        p_one = 1.0
    else:
        k_min = min(n01, n10)
        p_two = min(1.0, 2.0 * _binom_cdf(k_min, disc, 0.5))
        # One-sided P(B_only >= n01 | disc, p=0.5) = P(X <= disc - n01)
        p_one = _binom_cdf(disc - n01, disc, 0.5)

    # One-sided 95% Wald bounds (z=1.64485) for non-inferiority against margin.
    z90 = 1.6448536269514722
    ni_lo = diff - z90 * se
    ni_hi = diff + z90 * se
    if ni_lo > non_inferiority_margin:
        ni_verdict: bool | None = True
    elif ni_hi < non_inferiority_margin:
        ni_verdict = False
    else:
        ni_verdict = None  # underpowered / inconclusive

    return PairedBinaryResult(
        n=n,
        both_pass=n11,
        a_only=n10,
        b_only=n01,
        both_fail=n00,
        rate_a=round(rate_a, 4),
        rate_b=round(rate_b, 4),
        diff_b_minus_a=round(diff, 4),
        ci95_low=round(ci_lo, 4),
        ci95_high=round(ci_hi, 4),
        mcnemar_exact_two_sided_p=round(p_two, 6),
        mcnemar_exact_one_sided_b_gt_a_p=round(p_one, 6),
        non_inferior_at_margin=ni_verdict,
    )


def required_paired_n(
    discordance_rate: float,
    *,
    margin: float = 0.02,
    alpha_one_sided: float = 0.05,
    power: float = 0.80,
) -> int:
    """Approximate paired sample size for one-sided non-inferiority planning.

    Under true diff = 0, Var(d_i) = discordance_rate = P(A!=B). Using the
    normal approximation: N >= ceil(((z_alpha + z_beta)^2 * discordance_rate) / margin^2).
    This is a planning estimate, not an exact power calculation.
    """
    if not (0.0 < discordance_rate <= 1.0):
        raise ValueError("discordance_rate must be in (0, 1]")
    if margin <= 0.0:
        raise ValueError("margin must be positive")
    if not (0.0 < alpha_one_sided < 1.0):
        raise ValueError("alpha_one_sided must be in (0, 1)")
    if not (0.0 < power < 1.0):
        raise ValueError("power must be in (0, 1)")
    # Standard normal quantiles via inverse erf
    def _norm_ppf(q: float) -> float:
        # Rational Acklam-free bisection using math.erf (stdlib exact to 1e-12)
        lo, hi = -8.0, 8.0
        for _ in range(80):
            mid = 0.5 * (lo + hi)
            if 0.5 * (1.0 + math.erf(mid / math.sqrt(2.0))) < q:
                lo = mid
            else:
                hi = mid
        return 0.5 * (lo + hi)

    z_a = _norm_ppf(1.0 - alpha_one_sided)
    z_b = _norm_ppf(power)
    return math.ceil(((z_a + z_b) ** 2) * discordance_rate / (margin * margin))


@dataclass(frozen=True)
class CommitmentMetrics:
    """Context Codec (arXiv:2605.17304) formal commitment preservation metrics."""

    critical_atom_recall: float
    weighted_atom_recall: float
    commitment_density_per_1k_tok: float
    roundtrip_recoverable: bool


def compute_commitment_metrics(
    *,
    atoms_preserved: Sequence[bool],
    atom_weights: Sequence[float],
    atom_is_critical: Sequence[bool],
    rendered_tokens: int,
    roundtrip_ok: bool,
) -> CommitmentMetrics:
    """Compute Critical Atom Recall, Weighted Atom Recall, and Commitment Density."""
    n = len(atoms_preserved)
    if not (len(atom_weights) == len(atom_is_critical) == n) or n == 0:
        raise ValueError("atom arrays must be non-empty and equal length")
    if rendered_tokens <= 0:
        raise ValueError("rendered_tokens must be positive")

    crit_total = sum(1 for c in atom_is_critical if c)
    crit_kept = sum(1 for p, c in zip(atoms_preserved, atom_is_critical) if p and c)
    crit_recall = crit_kept / crit_total if crit_total > 0 else 1.0

    w_total = sum(atom_weights)
    w_kept = sum(w for p, w in zip(atoms_preserved, atom_weights) if p)
    w_recall = w_kept / w_total if w_total > 0 else 1.0

    kept_count = sum(1 for p in atoms_preserved if p)
    density = (kept_count * 1000.0) / rendered_tokens

    return CommitmentMetrics(
        critical_atom_recall=round(crit_recall, 4),
        weighted_atom_recall=round(w_recall, 4),
        commitment_density_per_1k_tok=round(density, 2),
        roundtrip_recoverable=roundtrip_ok,
    )


@dataclass(frozen=True)
class InteractionCostReport:
    """Interaction / reacquisition cost summary (arXiv:2608.16370)."""

    n_tasks: int
    success_rate: float
    mean_retrieval_calls_baseline: float
    mean_retrieval_calls_candidate: float
    extra_retrieval_calls_delta: float
    reacquisition_ratio: float  # candidate_retrieval / baseline_retrieval
    cost_per_success_baseline: float
    cost_per_success_candidate: float


def compute_interaction_costs(
    *,
    success_baseline: Sequence[bool],
    success_candidate: Sequence[bool],
    retrieval_calls_baseline: Sequence[int],
    retrieval_calls_candidate: Sequence[int],
    total_tokens_baseline: Sequence[int],
    total_tokens_candidate: Sequence[int],
) -> InteractionCostReport:
    """Expose hidden reacquisition turns alongside task completion and cost per success."""
    n = len(success_baseline)
    if not all(
        len(seq) == n
        for seq in (
            success_candidate,
            retrieval_calls_baseline,
            retrieval_calls_candidate,
            total_tokens_baseline,
            total_tokens_candidate,
        )
    ) or n == 0:
        raise ValueError("all input sequences must be non-empty and equal length")

    mean_rb = sum(retrieval_calls_baseline) / n
    mean_rc = sum(retrieval_calls_candidate) / n
    succ_b = sum(1 for s in success_baseline if s)
    succ_c = sum(1 for s in success_candidate if s)
    cps_b = sum(total_tokens_baseline) / succ_b if succ_b > 0 else float("inf")
    cps_c = sum(total_tokens_candidate) / succ_c if succ_c > 0 else float("inf")
    ratio = (mean_rc / mean_rb) if mean_rb > 0 else (1.0 if mean_rc == 0 else float("inf"))

    return InteractionCostReport(
        n_tasks=n,
        success_rate=round(succ_c / n, 4),
        mean_retrieval_calls_baseline=round(mean_rb, 2),
        mean_retrieval_calls_candidate=round(mean_rc, 2),
        extra_retrieval_calls_delta=round(mean_rc - mean_rb, 2),
        reacquisition_ratio=round(ratio, 3),
        cost_per_success_baseline=round(cps_b, 1),
        cost_per_success_candidate=round(cps_c, 1),
    )
