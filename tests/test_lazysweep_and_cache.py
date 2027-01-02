"""Tests for LazySweep online prefix scheduling (arXiv:2612.28038) and KV09 CacheIdentity fixes."""
from __future__ import annotations

from dataclasses import replace

import pytest

from tameru.context_planner.v2 import (
    CLOUD_CACHED,
    LOCAL_SINGLE_STREAM,
    SWEEP_REASONS,
    CacheIdentity,
    CostProfile,
    LazySweepState,
    evaluate_sweep,
    hindsight_optimal_cost,
    reusable_prefix,
    sweep_recompute_price_utok,
)


def _simulate_lazysweep(
    new_dead_per_turn: list[int],
    suffix_per_turn: list[int],
    profile: CostProfile,
) -> tuple[int, int]:
    """Run online LazySweep over a warm trajectory; return (total_cost_utok, sweep_count)."""
    state = LazySweepState()
    acc_dead = 0
    total_cost = 0
    for dead_delta, suffix in zip(new_dead_per_turn, suffix_per_turn):
        acc_dead += dead_delta
        decision = evaluate_sweep(
            state,
            dead_tokens=acc_dead,
            retained_suffix_tokens=suffix,
            cost_profile=profile,
            cache_state="warm",
        )
        assert decision.reason in SWEEP_REASONS
        state = decision.next_state
        if decision.should_sweep:
            total_cost += decision.sweep_price_utok
            acc_dead = 0
        else:
            total_cost += acc_dead * profile.cached_read_token
    return total_cost, state.sweeps


def test_lazysweep_2_competitive_across_diverse_workloads() -> None:
    """LazySweep stays within the theoretical 2*(1+eta) competitive bound against
    the exact DP hindsight-optimal schedule across constant, growing, bursty,
    and declining suffix workloads."""
    workloads = [
        ("constant_dead_spike", [2000] + [0] * 29, [4000] * 30),
        ("steady_tool_accumulation", [500] * 25, [6000] * 25),
        ("bursty_logs", [0, 3000, 0, 0, 5000, 0, 0, 0, 4000, 0, 0, 0, 0, 2000, 0], [5000] * 15),
        ("growing_suffix", [800] * 20, [2000 + 250 * t for t in range(20)]),
        ("declining_suffix", [600] * 20, [8000 - 200 * t for t in range(20)]),
    ]
    for name, dead_series, suffix_series in workloads:
        online_cost, sweeps = _simulate_lazysweep(dead_series, suffix_series, CLOUD_CACHED)
        opt_cost = hindsight_optimal_cost(dead_series, suffix_series, CLOUD_CACHED)
        assert opt_cost > 0, name
        # Compute max relative suffix rise factor within workload (conservative upper bound)
        eta = max(
            0.0,
            max((suffix_series[t] - suffix_series[t - 1]) / max(1, suffix_series[t - 1])
                for t in range(1, len(suffix_series))),
        )
        # Allow tiny discrete-turn overshoot (one turn's rent) on top of 2*(1+eta)*OPT
        max_single_turn_rent = max(sum(dead_series) * CLOUD_CACHED.cached_read_token, 1)
        assert online_cost <= 2.0 * (1.0 + eta) * opt_cost + max_single_turn_rent, (
            f"{name}: online={online_cost} opt={opt_cost} sweeps={sweeps}"
        )
        # Must actually outperform naive sweep-every-turn when suffix is large
        sweep_every_turn = sum(
            sweep_recompute_price_utok(s, CLOUD_CACHED) for s in suffix_series
        )
        assert online_cost < sweep_every_turn, name


def test_lazysweep_no_dead_tokens_defers_without_rent() -> None:
    st = LazySweepState()
    d = evaluate_sweep(
        st,
        dead_tokens=0,
        retained_suffix_tokens=8000,
        cost_profile=CLOUD_CACHED,
        cache_state="warm",
    )
    assert d.should_sweep is False
    assert d.reason == "no_dead_tokens"
    assert d.next_state.cumulative_rent_utok == 0
    assert d.next_state.turns_since_sweep == 1


@pytest.mark.parametrize("cache_state", ["cold", "unknown"])
def test_lazysweep_cold_or_unknown_cache_sweeps_immediately(cache_state: str) -> None:
    """ADT03 fail-closed: when cache is cold or unknown, no warm prefix exists to protect."""
    st = LazySweepState(cumulative_rent_utok=500, dead_tokens=100, sweeps=1, turns_since_sweep=3)
    d = evaluate_sweep(
        st,
        dead_tokens=1000,
        retained_suffix_tokens=16000,
        cost_profile=CLOUD_CACHED,
        cache_state=cache_state,
    )
    assert d.should_sweep is True
    assert d.reason == "cache_cold_immediate"
    assert d.sweep_price_utok == 0
    assert d.next_state == LazySweepState(cumulative_rent_utok=0, dead_tokens=0, sweeps=2, turns_since_sweep=0)


def test_lazysweep_capacity_forced_overrides_warm_deferral() -> None:
    st = LazySweepState()
    d = evaluate_sweep(
        st,
        dead_tokens=100,
        retained_suffix_tokens=50000,
        cost_profile=CLOUD_CACHED,
        cache_state="warm",
        capacity_forced=True,
    )
    assert d.should_sweep is True
    assert d.reason == "capacity_forced"
    assert d.next_state.sweeps == 1
    assert d.next_state.cumulative_rent_utok == 0


def test_lazysweep_zero_cached_read_cost_never_triggers_rent_sweep() -> None:
    """If cached reads cost 0 in a profile, optional warm rent never triggers a rewrite."""
    zero_rent_profile = replace(CLOUD_CACHED, cached_read_token=0)
    d = evaluate_sweep(
        LazySweepState(),
        dead_tokens=1000,
        retained_suffix_tokens=1000,
        cost_profile=zero_rent_profile,
        cache_state="warm",
    )
    assert d.should_sweep is False
    assert d.reason == "defer_append_only"


def test_lazysweep_rejects_bad_inputs() -> None:
    with pytest.raises(ValueError):
        evaluate_sweep(
            LazySweepState(),
            dead_tokens=-1,
            retained_suffix_tokens=100,
            cost_profile=LOCAL_SINGLE_STREAM,
            cache_state="warm",
        )
    with pytest.raises(ValueError):
        evaluate_sweep(
            LazySweepState(),
            dead_tokens=True,  # type: ignore[arg-type]
            retained_suffix_tokens=100,
            cost_profile=LOCAL_SINGLE_STREAM,
            cache_state="warm",
        )
    with pytest.raises(ValueError):
        evaluate_sweep(
            LazySweepState(),
            dead_tokens=10,
            retained_suffix_tokens=100,
            cost_profile=LOCAL_SINGLE_STREAM,
            cache_state="bogus",
        )


def test_cache_identity_tokenizer_ref_and_exact_propagation() -> None:
    """KV09 fixes: tokenizer_ref participates in CacheIdentity matching, and
    reusable_prefix propagates EarliestChange.exact into PrefixReuse.verified."""
    base = CacheIdentity(
        model_ref="qwen3-4b",
        backend_ref="vllm",
        template_ref="qwen3",
        scope="proj-a",
        codec="canonical_en",
        tokenizer_ref="qwen3-tok-v1",
    )
    same = CacheIdentity(
        model_ref="qwen3-4b",
        backend_ref="vllm",
        template_ref="qwen3",
        scope="proj-a",
        codec="canonical_en",
        tokenizer_ref="qwen3-tok-v1",
    )
    diff_tok = CacheIdentity(
        model_ref="qwen3-4b",
        backend_ref="vllm",
        template_ref="qwen3",
        scope="proj-a",
        codec="canonical_en",
        tokenizer_ref="o200k_base",
    )
    assert base.matches(same) is True
    assert base.matches(diff_tok) is False

    # Tokenizer mismatch gates reuse to zero / cold
    gated = reusable_prefix(
        total_tokens=4096,
        earliest_changed_token=2048,
        cache_block_size=16,
        identity_matches=base.matches(diff_tok),
    )
    assert gated.state == "cold"
    assert gated.eligible_tokens == 0

    # exact=False marks PrefixReuse.verified=False (no fabricated verification)
    estimated = reusable_prefix(
        total_tokens=4096,
        earliest_changed_token=2048,
        cache_block_size=16,
        identity_matches=True,
        exact=False,
    )
    assert estimated.state == "partial"
    assert estimated.eligible_tokens == 2048
    assert estimated.verified is False

    with pytest.raises(ValueError):
        reusable_prefix(
            total_tokens=100,
            earliest_changed_token=50,
            cache_block_size=16,
            identity_matches=True,
            exact=1,  # type: ignore[arg-type]
        )
