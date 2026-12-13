"""WP-P0-06: planner v2 decision kernel — joint transaction vs comparator.

ADT01: acting requires a strictly positive joint ``net_utok`` over the
comparator selected by event kind and stock state; a candidate with
positive standalone utility can still lose once suffix reconstruction and
prefix re-read are charged once, jointly. A failed transaction is a
first-class no-op: nothing is chosen, ``acted`` is False, every candidate
counts as rejected, and the evaluated accounting is still reported.
"""
from __future__ import annotations

from tameru.context_planner.v2.cost import CLOUD_CACHED
from tameru.context_planner.v2.select import (
    CandidateAction, DecisionContext, comparator_for, select,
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
