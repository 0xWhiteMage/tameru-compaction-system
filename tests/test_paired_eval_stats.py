"""Tests for paired statistical power, Context Codec commitment metrics & interaction costs."""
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


def test_paired_binary_analysis_reproduces_exp1_compact_5_to_0_mcnemar() -> None:
    # Exact Exp 1 ConPACT per-scenario vector: prose (1/10) vs modal sidecar (6/10)
    prose = [False, False, False, True, False, False, False, False, False, False]
    modal = [True, False, True, True, True, True, False, True, False, False]
    res = paired_binary_analysis(prose, modal, non_inferiority_margin=-0.02)
    assert res.n == 10
    assert res.both_pass == 1
    assert res.a_only == 0
    assert res.b_only == 5
    assert res.both_fail == 4
    assert res.diff_b_minus_a == 0.5
    # Exact one-sided binomial (0.5)^5 = 0.03125
    assert res.mcnemar_exact_one_sided_b_gt_a_p == pytest.approx(0.03125, abs=1e-6)
    assert res.mcnemar_exact_two_sided_p == pytest.approx(0.0625, abs=1e-6)
    assert res.non_inferior_at_margin is True


def test_required_paired_n_explains_rb1_underpowered_305_sample() -> None:
    # At 25% pair discordance and -2pp non-inferiority margin (80% power, alpha=0.05):
    # required paired N is much larger than 305 (~3865), explaining why n=305 returned inconclusive.
    n_req = required_paired_n(0.25, margin=0.02, alpha_one_sided=0.05, power=0.80)
    assert n_req > 305
    # Lower discordance (5%) needs ~5x fewer pairs (directly demonstrating arXiv:2612.50984 paired advantage)
    n_low = required_paired_n(0.05, margin=0.02, alpha_one_sided=0.05, power=0.80)
    assert n_low < n_req / 4


def test_commitment_metrics_and_interaction_cost_reporting() -> None:
    cm = compute_commitment_metrics(
        atoms_preserved=[True, True, False, True],
        atom_weights=[3.0, 2.0, 1.0, 2.0],
        atom_is_critical=[True, True, False, False],
        rendered_tokens=200,
        roundtrip_ok=True,
    )
    assert cm.critical_atom_recall == 1.0
    assert cm.weighted_atom_recall == pytest.approx(7.0 / 8.0, abs=1e-4)
    assert cm.commitment_density_per_1k_tok == 15.0
    assert cm.roundtrip_recoverable is True

    ic = compute_interaction_costs(
        success_baseline=[True, True, False, True],
        success_candidate=[True, True, False, True],
        retrieval_calls_baseline=[2, 1, 3, 2],
        retrieval_calls_candidate=[6, 4, 9, 5],
        total_tokens_baseline=[1000, 1000, 1000, 1000],
        total_tokens_candidate=[1200, 1200, 1200, 1200],
    )
    # Completion stayed 75%, yet reacquisition tripled (ratio = 3.0x) — arXiv:2608.16370
    assert ic.success_rate == 0.75
    assert ic.reacquisition_ratio == 3.0
    assert ic.extra_retrieval_calls_delta == 4.0
