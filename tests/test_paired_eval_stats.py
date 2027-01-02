"""Tests for paired evaluation statistics, commitment metrics and interaction costs."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_STATS_DIR = Path(__file__).resolve().parents[1] / "benchmarks" / "eval_stats"
if str(_STATS_DIR) not in sys.path:
    sys.path.insert(0, str(_STATS_DIR))

from paired_stats import (  # noqa: E402
    compute_commitment_metrics,
    compute_interaction_costs,
    paired_binary_analysis,
    required_paired_n,
)


def test_paired_binary_analysis_exact_discordant_probabilities() -> None:
    # Two both-pass, one baseline-only, three candidate-only, two both-fail.
    outcomes_a = [True, True, True, False, False, False, False, False]
    outcomes_b = [True, True, False, True, True, True, False, False]

    res = paired_binary_analysis(outcomes_a, outcomes_b, non_inferiority_margin=-0.02)

    assert res.n == 8
    assert res.both_pass == 2
    assert res.a_only == 1
    assert res.b_only == 3
    assert res.both_fail == 2
    assert res.rate_a == pytest.approx(0.375)
    assert res.rate_b == pytest.approx(0.625)
    assert res.diff_b_minus_a == pytest.approx(0.25)
    # With four discordant pairs, P(X >= 3) for X ~ Binomial(4, 0.5) is 5/16.
    assert res.mcnemar_exact_one_sided_b_gt_a_p == pytest.approx(0.3125, abs=1e-6)
    # The exact two-sided tail at the observed minimum discordant count is 10/16.
    assert res.mcnemar_exact_two_sided_p == pytest.approx(0.625, abs=1e-6)
    assert res.non_inferior_at_margin is None


def test_paired_binary_analysis_no_discordance_is_inconclusive_free_pass() -> None:
    outcomes_a = [True, True, False, False]
    outcomes_b = [True, True, False, False]

    res = paired_binary_analysis(outcomes_a, outcomes_b)

    assert res.diff_b_minus_a == 0.0
    assert res.mcnemar_exact_two_sided_p == 1.0
    assert res.mcnemar_exact_one_sided_b_gt_a_p == 1.0
    assert res.ci95_low == 0.0
    assert res.ci95_high == 0.0
    assert res.non_inferior_at_margin is True


def test_paired_binary_analysis_rejects_invalid_input() -> None:
    with pytest.raises(ValueError, match="equal-length"):
        paired_binary_analysis([True], [True, False])
    with pytest.raises(ValueError, match="equal-length"):
        paired_binary_analysis([], [])


def test_required_paired_n_is_positive_and_decreases_with_lower_discordance() -> None:
    high = required_paired_n(0.25, margin=0.05, alpha_one_sided=0.05, power=0.80)
    low = required_paired_n(0.05, margin=0.05, alpha_one_sided=0.05, power=0.80)

    assert isinstance(high, int)
    assert high > 0
    assert low > 0
    assert low < high


def test_required_paired_n_rejects_invalid_input() -> None:
    for args, kwargs in (
        ((0.0,), {}),
        ((1.1,), {}),
        ((0.25,), {"margin": 0.0}),
        ((0.25,), {"alpha_one_sided": 0.0}),
        ((0.25,), {"alpha_one_sided": 1.0}),
        ((0.25,), {"power": 0.0}),
        ((0.25,), {"power": 1.0}),
    ):
        with pytest.raises(ValueError):
            required_paired_n(*args, **kwargs)  # type: ignore[arg-type]


def test_commitment_metrics_report_recall_density_and_recovery() -> None:
    metrics = compute_commitment_metrics(
        atoms_preserved=[True, True, False, True],
        atom_weights=[3.0, 2.0, 1.0, 2.0],
        atom_is_critical=[True, True, False, False],
        rendered_tokens=200,
        roundtrip_ok=True,
    )

    assert metrics.critical_atom_recall == 1.0
    assert metrics.weighted_atom_recall == pytest.approx(7.0 / 8.0, abs=1e-4)
    assert metrics.commitment_density_per_1k_tok == 15.0
    assert metrics.roundtrip_recoverable is True


def test_commitment_metrics_reject_mismatched_or_empty_input() -> None:
    with pytest.raises(ValueError, match="equal length"):
        compute_commitment_metrics(
            atoms_preserved=[True],
            atom_weights=[1.0, 1.0],
            atom_is_critical=[True],
            rendered_tokens=100,
            roundtrip_ok=True,
        )
    with pytest.raises(ValueError, match="positive"):
        compute_commitment_metrics(
            atoms_preserved=[True],
            atom_weights=[1.0],
            atom_is_critical=[True],
            rendered_tokens=0,
            roundtrip_ok=True,
        )


def test_interaction_cost_report_exposes_reacquisition_cost() -> None:
    report = compute_interaction_costs(
        success_baseline=[True, True, False, True],
        success_candidate=[True, True, False, True],
        retrieval_calls_baseline=[2, 1, 3, 2],
        retrieval_calls_candidate=[6, 4, 9, 5],
        total_tokens_baseline=[1000, 1000, 1000, 1000],
        total_tokens_candidate=[1200, 1200, 1200, 1200],
    )

    assert report.success_rate == 0.75
    assert report.reacquisition_ratio == 3.0
    assert report.extra_retrieval_calls_delta == 4.0
    assert report.cost_per_success_baseline == pytest.approx(1333.3, abs=0.1)
    assert report.cost_per_success_candidate == pytest.approx(1600.0, abs=0.1)


def test_interaction_costs_reject_mismatched_input() -> None:
    with pytest.raises(ValueError, match="equal length"):
        compute_interaction_costs(
            success_baseline=[True],
            success_candidate=[True, False],
            retrieval_calls_baseline=[1],
            retrieval_calls_candidate=[1],
            total_tokens_baseline=[100],
            total_tokens_candidate=[100],
        )
