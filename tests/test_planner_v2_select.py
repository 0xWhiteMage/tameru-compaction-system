"""WP-P0-06: planner v2 decision kernel — joint transaction vs comparator.

ADT01: acting requires a strictly positive joint ``net_utok`` over the
comparator selected by event kind and stock state; a candidate with
positive standalone utility can still lose once suffix reconstruction and
prefix re-read are charged once, jointly. A failed transaction is a
first-class no-op: nothing is chosen, ``acted`` is False, every candidate
counts as rejected, and the evaluated accounting is still reported.
"""
from __future__ import annotations

import itertools
import random

import pytest

from tameru.context_planner.v2.cost import (
    CLOUD_CACHED, LOCAL_CONCURRENT, PROFILES, transaction_cost,
)
from tameru.context_planner.v2.select import (
    CandidateAction, DecisionContext, HostTransaction, comparator_for,
    joint_suffix_charge, select,
)

TOTAL = 60_000
REUSED = 30_000  # verified warm prefix before the edit position


def _ctx(event_kind: str = "optional", cache_state: str = "warm",
         stock_state: str = "enabled") -> DecisionContext:
    return DecisionContext(event_kind=event_kind, cache_state=cache_state,
                           stock_state=stock_state, total_tokens=TOTAL,
                           block_size=16)


def test_optional_warm_positive_utility_still_noops_when_net_negative():
    # The optional-warm counterexample: one candidate with positive utility,
    # but the joint transaction (suffix rebuild + prefix re-read) costs more
    # than the benefit. keep_now must win — a useful warm context is not
    # rewritten when reduction does not justify its costs.
    cand = CandidateAction(position=30_000, kind="extract", utility_utok=2_000_000)
    d = select([cand], _ctx(), CLOUD_CACHED, reused_tokens=REUSED)
    assert d.comparator == "keep_now"          # ADT01: optional never stock-scored
    assert d.acted is False
    assert d.chosen == ()
    assert d.rejected_count == 1
    assert d.earliest_changed_token is None
    assert d.net_utok < 0                      # evaluated accounting still reported
    assert d.utility_utok == 2_000_000 and d.cost_utok > d.utility_utok


def test_positive_net_clears_margin_and_acts():
    cand = CandidateAction(position=30_000, kind="extract",
                           utility_utok=40_000_000_000)
    d = select([cand], _ctx(), CLOUD_CACHED, reused_tokens=REUSED)
    assert d.acted is True and d.net_utok > 0
    assert d.chosen == (cand,) and d.earliest_changed_token == 30_000
    assert d.rejected_count == 0


def test_zero_net_is_not_a_positive_margin():
    # utility exactly equal to the joint cost: net == 0 must not act —
    # the margin is strictly positive.
    suffix = TOTAL - 30_000
    cost = CLOUD_CACHED.uncached_cost(suffix) + CLOUD_CACHED.cached_cost(REUSED)
    cand = CandidateAction(position=30_000, kind="extract", utility_utok=cost)
    d = select([cand], _ctx(), CLOUD_CACHED, reused_tokens=REUSED)
    assert d.net_utok == 0 and d.acted is False and d.chosen == ()


def test_negative_net_regression_forced_fallback_comparator():
    # Forced event with stock disabled: the comparator is the actual host
    # fallback, and the same negative-net transaction must still no-op.
    ctx = _ctx(event_kind="forced", cache_state="cold", stock_state="disabled")
    assert comparator_for(ctx) == "actual_host_fallback"
    cand = CandidateAction(position=30_000, kind="extract", utility_utok=2_000_000)
    d = select([cand], ctx, CLOUD_CACHED, reused_tokens=REUSED)
    assert d.comparator == "actual_host_fallback"
    assert d.acted is False and d.chosen == () and d.net_utok < 0


def test_no_candidates_and_nonpositive_utility_still_noop():
    d = select([], _ctx(), CLOUD_CACHED, reused_tokens=REUSED)
    assert d.acted is False and d.chosen == () and d.rejected_count == 0
    weak = CandidateAction(position=10_000, kind="extract", utility_utok=0)
    d2 = select([weak], _ctx(), CLOUD_CACHED, reused_tokens=REUSED)
    assert d2.acted is False and d2.chosen == () and d2.rejected_count == 1


# ------------------------------------------------------------- host transactions


def _htxn(action: str = "compact", rendered: int = 100, **kw: int) -> HostTransaction:
    return HostTransaction(
        action=action, content_digest="ab" * 32, rendered_tokens=rendered,
        **kw)


def test_host_transaction_field_validation():
    # action vocabulary: comparators plus the host verbs, nothing else
    for bad in ("", "Compact", "bogus", "keep", "extract", "delete"):
        with pytest.raises(ValueError):
            _htxn(action=bad)
    for good in ("keep_now", "stock_action", "actual_host_fallback",
                 "compact", "restore", "update"):
        _htxn(action=good)
    # content digest: exactly 64 lowercase hex, isinstance-guarded
    for bad in ("AB" * 32, "ab" * 31, "ab" * 33, "zz" * 32, "", 123,
                None, b"ab" * 32):
        with pytest.raises(ValueError):
            HostTransaction(action="compact", content_digest=bad,  # type: ignore[arg-type]
                            rendered_tokens=1)
    # counts: strict int, no bool, 0..2**62 inclusive
    for bad in (True, -1, 1.5, "10", None, 1 << 62 | 1):
        with pytest.raises(ValueError):
            _htxn(rendered=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            _htxn(verified_prefix_tokens=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            _htxn(overhead_utok=bad)  # type: ignore[arg-type]
    _htxn(rendered=1 << 62, verified_prefix_tokens=1 << 62)
    # verified prefix + rebuild must fit inside rendered — no double price
    with pytest.raises(ValueError):
        _htxn(rendered=100, verified_prefix_tokens=60, rebuild_tokens=41)
    _htxn(rendered=100, verified_prefix_tokens=60, rebuild_tokens=40)


def test_host_transaction_net_cost_cache_states():
    # rendered 100, verified prefix 60, rebuild 20 -> reprocessed 20
    t = _htxn(rendered=100, verified_prefix_tokens=60, rebuild_tokens=20,
              resident_bytes=1 << 20, overhead_utok=5, avoided_work_utok=7)
    warm = t.net_cost(CLOUD_CACHED, "warm")
    # reuse 60 @ cached 0.1, reprocess 20 @ 1.0, rebuild 20 @ 1.0,
    # resident 1MiB free on cloud, +5 -7
    assert warm == 60 * 100_000 + 20 * 1_000_000 + 20 * 1_000_000 + 5 - 7
    # cold/unknown/partial-miss: no reuse credit, everything reprocessed
    for state in ("cold", "unknown", "bogus"):
        cold = t.net_cost(CLOUD_CACHED, state)
        assert cold == (100 - 20) * 1_000_000 + 20 * 1_000_000 + 5 - 7
    partial = t.net_cost(CLOUD_CACHED, "partial")
    assert partial == warm  # partial still honours verified prefix


def test_transaction_cost_treats_cold_like_unknown():
    kw = dict(profile=CLOUD_CACHED, reused_tokens=100,
              reprocessed_tokens=50, suffix_rebuilt_tokens=10)
    warm = transaction_cost(**kw, cache_state="warm")
    cold = transaction_cost(**kw, cache_state="cold")
    unknown = transaction_cost(**kw, cache_state="unknown")
    assert cold == unknown > warm


def test_select_prices_reused_uncached_when_not_warm_or_partial():
    # same transaction: warm pays cached-read for the reused prefix,
    # cold/unknown pay full uncached — the margin flips the decision
    ctx_warm = _ctx(cache_state="warm")
    ctx_cold = _ctx(cache_state="cold")
    suffix = TOTAL - 30_000
    cost_warm = (CLOUD_CACHED.suffix_cost(suffix)
                 + CLOUD_CACHED.cached_cost(REUSED))
    cost_cold = (CLOUD_CACHED.suffix_cost(suffix)
                 + CLOUD_CACHED.uncached_cost(REUSED))
    utility = cost_warm + 1  # clears warm, loses cold
    cand = CandidateAction(position=30_000, kind="extract",
                           utility_utok=utility)
    assert select([cand], ctx_warm, CLOUD_CACHED,
                  reused_tokens=REUSED).acted is True
    cold = select([cand], ctx_cold, CLOUD_CACHED, reused_tokens=REUSED)
    assert cold.acted is False and cold.net_utok < 0


def test_select_prices_suffix_at_suffix_rate_not_uncached():
    # LOCAL_CONCURRENT rebuilds suffix at 1.25x — a utility between the
    # two rates acts on cloud_cached but not on the contended profile
    ctx = _ctx(cache_state="warm")
    suffix = TOTAL - 30_000
    utility = CLOUD_CACHED.suffix_cost(suffix) + 1
    cand = CandidateAction(position=30_000, kind="extract",
                           utility_utok=utility)
    assert select([cand], ctx, CLOUD_CACHED).acted is True
    assert (select([cand], ctx, LOCAL_CONCURRENT).acted is False)


# ------------------------------------------------------------- suffix subsets


def _cand(position: int, utility_tokens: int) -> CandidateAction:
    return CandidateAction(position=position, kind="extract",
                           utility_utok=utility_tokens * 1_000_000)


def test_profitable_tail_survives_an_unprofitable_early_candidate():
    # early alone: 1_000 - 59_000 tokens; tail alone: 5_000 - 1_000;
    # bundled: 6_000 - 59_000. Only the tail edit pays for its rebuild.
    early, tail = _cand(1_000, 1_000), _cand(59_000, 5_000)
    d = select([early, tail], _ctx(), CLOUD_CACHED)
    assert d.acted is True and d.chosen == (tail,)
    assert d.rejected_count == 1
    assert d.earliest_changed_token == 59_000
    assert d.suffix_charge_tokens == 1_000
    assert d.utility_utok == 5_000_000_000
    assert d.cost_utok == 1_000_000_000
    assert d.net_utok == 4_000_000_000


def test_net_positive_bundle_still_drops_the_early_loss():
    # the bundle nets +1_000 tokens, the tail alone nets +59_000
    early, tail = _cand(0, 1_000), _cand(59_000, 60_000)
    d = select([early, tail], _ctx(), CLOUD_CACHED)
    assert d.chosen == (tail,) and d.net_utok == 59_000_000_000


def test_early_candidate_that_pays_its_marginal_rebuild_joins_the_tail():
    # moving the edit from 59_000 to 50_000 costs 9_000 more tokens
    tail = _cand(59_000, 5_000)
    joins, ties = _cand(50_000, 9_001), _cand(50_000, 9_000)
    d = select([joins, tail], _ctx(), CLOUD_CACHED)
    assert d.chosen == (joins, tail) and d.rejected_count == 0
    # a tie keeps the longer warm prefix
    assert select([ties, tail], _ctx(), CLOUD_CACHED).chosen == (tail,)


def test_individually_unprofitable_candidates_can_act_jointly():
    # each loses alone against its own suffix; sharing one rebuild pays
    pair = (_cand(50_000, 6_000), _cand(50_000, 6_000))
    assert select(pair[:1], _ctx(), CLOUD_CACHED).acted is False
    d = select(pair, _ctx(), CLOUD_CACHED)
    assert d.chosen == pair and d.net_utok == 2_000_000_000


def test_noop_reports_the_best_evaluated_subset():
    early, tail = _cand(1_000, 1_000), _cand(59_000, 900)
    d = select([early, tail], _ctx(), CLOUD_CACHED)
    assert d.acted is False and d.chosen == () and d.rejected_count == 2
    assert d.suffix_charge_tokens == 1_000 and d.net_utok == -100_000_000


@pytest.mark.parametrize("profile", PROFILES.values(), ids=PROFILES)
@pytest.mark.parametrize("cache_state", ("warm", "cold"))
def test_select_matches_exhaustive_subset_search(profile, cache_state):
    rng = random.Random(20270102)
    ctx = _ctx(cache_state=cache_state)
    for _ in range(100):
        cands = [
            _cand(rng.choice((-1, 0, TOTAL, TOTAL + 5,
                              rng.randrange(TOTAL), 45_000)),
                  rng.choice((-500, 0, rng.randrange(1, 30_000))))
            for _ in range(rng.randrange(1, 8))]
        reused = rng.choice((0, REUSED))
        fixed = (profile.cached_cost(reused) if cache_state == "warm"
                 else profile.uncached_cost(reused))
        best = max(
            sum(c.utility_utok for c in subset) - fixed
            - profile.suffix_cost(
                joint_suffix_charge([c.position for c in subset], TOTAL))
            for size in range(1, len(cands) + 1)
            for subset in itertools.combinations(cands, size))
        d = select(cands, ctx, profile, reused_tokens=reused)
        assert d.acted is (best > 0)
        if d.acted:
            assert d.net_utok == best
            assert list(d.chosen) == [c for c in cands if c in d.chosen]
            assert d.rejected_count == len(cands) - len(d.chosen)
        flipped = select(cands[::-1], ctx, profile, reused_tokens=reused)
        assert flipped.net_utok == d.net_utok
        assert flipped.chosen == d.chosen[::-1]
