"""WP-P0-06: remaining-turns distribution — conservative amortisation."""
from __future__ import annotations

import pytest

from tameru.context_planner.v2.horizon import RemainingTurns, amortized_cost, degenerate

H = RemainingTurns(outcomes=((2, 250), (4, 250), (8, 250), (16, 250)))


def test_milli_probabilities_must_sum_to_1000():
    with pytest.raises(ValueError):
        RemainingTurns(outcomes=((4, 500),))
    with pytest.raises(ValueError):
        RemainingTurns(outcomes=())


def test_mean_is_milli_units_information_only():
    assert H.expected_milli() == 7500


def test_conservative_is_lower_quantile_never_mean():
    assert H.conservative_reads() == 2
    assert H.conservative_reads() * 1000 < H.expected_milli()


def test_amortisation_uses_conservative_horizon():
    assert amortized_cost(8000, H) == 4000


def test_zero_horizon_no_amortisation():
    assert amortized_cost(8000, degenerate(0)) == 8000


def test_degenerate_exact_horizon():
    d = degenerate(5)
    assert d.conservative_reads() == 5 and d.expected_milli() == 5000


def test_quantile_edges():
    assert H.quantile(1) == 2       # any positive mass starts at the bottom
    assert H.quantile(1000) == 16   # full cumulative reaches the tail
