"""1.10.0 plan(): pure prune/compact planner over precomputed candidates (interface layer)."""
from __future__ import annotations

import random
import re
import time
from dataclasses import replace
from pathlib import Path

import pytest

import tameru.plan as plan_mod
from tameru.compress_context import estimate_tokens
from tameru.decide import EVPolicy, Policy
from tameru.plan import (
    ACTIONS, EVENTS, CacheState, Candidate, PlanInput, PlanItem, plan,
)

EV = EVPolicy("deepseek-v4-pro", "replay-2026-11-21")
EV_POLICY = Policy(ev=EV)
# A high-V candidate: saved 50_000 at n_eff 80 clears the suffix-rewrite term comfortably.
GOOD = Candidate(compressed_chars=2000, tokens_saved=50_000, confidence=0.99, fail_open=False,
                 risk="low", fingerprints_ok=True)


def item(i, *, stock_action="cut", candidate=GOOD, fact_lines=0, chars=40_000, tokens=10_000,
         position=None, age_steps=0, protected=False, stock_kept_chars=3000,
         superseded_by=None, facts_covered_by_successor=False, stratum="default"):
    return PlanItem(id=f"i{i}", position=i if position is None else position, tokens=tokens,
                    chars=chars, age_steps=age_steps, protected=protected, stock_action=stock_action,
                    stock_kept_chars=stock_kept_chars, candidate=candidate, fact_lines=fact_lines,
                    superseded_by=superseded_by, facts_covered_by_successor=facts_covered_by_successor,
                    stratum=stratum)


def inp(items, *, event="trigger", host_mode="prune", warm=False, n_eff=80,
        steps_since_last_act=None, K=3, H=0, steps_to_trigger=None, retained_budget_chars=0,
        prompt_tokens=200_000, trigger_tokens=180_000, growth_tokens_per_step=0.0,
        margin_steps=0, replace_compaction=False, policy=EV_POLICY):
    return PlanInput(event=event, host_mode=host_mode, prompt_tokens=prompt_tokens,
                     trigger_tokens=trigger_tokens,
                     items=tuple(items), cache=CacheState(warm=warm, n_eff=n_eff), policy=policy,
                     steps_since_last_act=steps_since_last_act, K=K, H=H,
                     steps_to_trigger=steps_to_trigger, retained_budget_chars=retained_budget_chars,
                     growth_tokens_per_step=growth_tokens_per_step, margin_steps=margin_steps,
                     replace_compaction=replace_compaction)


def by_id(p):
    return {a.id: a for a in p.actions}


# --- gating -----------------------------------------------------------------

def test_broken_events_act():
    for event in ("trigger", "cache_cold", "prefix_rewritten"):
        p = plan(inp([item(0)], event=event))
        assert p.acted and p.gate == "acted"
        assert all(a.event == event for a in p.actions)


def test_warm_step_does_not_act_without_forecast():
    for kw in ({}, {"steps_to_trigger": 0}, {"H": 4}):
        p = plan(inp([item(0)], event="step", warm=True, **kw))
        assert not p.acted and p.gate == "no_forecast"
        assert all(a.action == "keep" for a in p.actions)


def test_forecast_hook_acts_inside_horizon_only():
    items = [item(0, stock_action="demote")]
    kw = dict(event="step", host_mode="compact", warm=True, H=4, steps_to_trigger=None,
              prompt_tokens=100_000, trigger_tokens=180_000, growth_tokens_per_step=1000,
              retained_budget_chars=50_000)
    assert not plan(inp(items, **{**kw, "steps_to_trigger": 5})).acted
    p = plan(inp(items, **{**kw, "steps_to_trigger": 4}))
    assert p.acted and p.gate == "acted" and all(a.event == "step" for a in p.actions)


def test_warm_step_runway_boundary():
    # after the act the plan must leave H + margin_steps of runway:
    # (trigger - projected_after) / growth >= H + margin_steps
    demote = item(0, stock_action="demote")     # extract keeps 2000 of 40_000 chars: saved ≈ 9500 tokens
    kw = dict(event="step", host_mode="compact", warm=True, H=4, margin_steps=6,
              steps_to_trigger=4, growth_tokens_per_step=1000, retained_budget_chars=50_000,
              prompt_tokens=100_000)
    p = plan(inp([demote], trigger_tokens=180_000, **kw))     # after ≈ 90_500 → runway 89.5 ≥ 10
    assert p.acted and p.actions[0].action == "extract"
    p = plan(inp([demote], trigger_tokens=95_000, **kw))      # runway 4.5 < 10
    assert not p.acted and p.gate == "no_runway"
    assert all(a.action == "keep" and a.reason == "no_runway" for a in p.actions)


def test_warm_step_never_acts_without_growth_or_in_prune_mode():
    demote = item(0, stock_action="demote")
    kw = dict(event="step", warm=True, H=4, steps_to_trigger=4, margin_steps=0,
              prompt_tokens=100_000, trigger_tokens=180_000, retained_budget_chars=50_000)
    # growth 0: no runway estimate, no act
    p = plan(inp([demote], host_mode="compact", **kw))
    assert not p.acted and p.gate == "no_runway"
    # prune mode has no stock cut set on a warm step: no act, even with growth
    p = plan(inp([item(0)], host_mode="prune", growth_tokens_per_step=1000, **kw))
    assert not p.acted and p.gate == "no_runway"


@pytest.mark.parametrize("items", [[], [item(0, stock_action="keep")],
                                    [item(0, stock_action="demote", protected=True)]])
def test_forecast_without_an_eligible_demotion_stands_down(items):
    planned = plan(inp(items, event="step", host_mode="compact", warm=True,
                       H=4, steps_to_trigger=4, growth_tokens_per_step=1000,
                       prompt_tokens=100_000, trigger_tokens=180_000))
    assert not planned.acted
    assert planned.gate == "not_trigger_step"
    assert len(planned.actions) == len(items)
    assert all(action.action == "keep" for action in planned.actions)


def test_hysteresis_blocks_non_trigger_events():
    items = [item(0)]
    for event in ("cache_cold", "prefix_rewritten"):
        assert plan(inp(items, event=event, steps_since_last_act=2)).gate == "hysteresis"
        assert plan(inp(items, event=event, steps_since_last_act=3)).acted
    # the trigger overrides hysteresis
    assert plan(inp(items, event="trigger", steps_since_last_act=0)).acted
    # the forecast step respects it too
    p = inp(items, event="step", warm=True, H=4, steps_to_trigger=1, steps_since_last_act=1)
    assert plan(p).gate == "hysteresis"


def test_event_carried_on_every_action():
    p = plan(inp([item(0), item(1, stock_action="keep")], event="cache_cold"))
    assert {a.event for a in p.actions} == {"cache_cold"}


def test_input_validation():
    with pytest.raises(ValueError):
        plan(inp([item(0)], event="bang"))
    with pytest.raises(ValueError):
        plan(inp([item(0)], host_mode="delete"))
    with pytest.raises(ValueError):
        PlanItem(id="x", position=0, tokens=1, chars=1, stock_action="explode")


def test_plan_input_rejects_duplicate_item_ids():
    demote = item(0, stock_action="demote")
    keep = replace(item(1, stock_action="keep", candidate=None), id=demote.id)
    with pytest.raises(ValueError, match="plan item IDs must be unique"):
        inp([demote, keep], host_mode="compact")


# --- prune mode -------------------------------------------------------------

def test_prune_covers_every_cut_item():
    cands = [GOOD, None,
             replace(GOOD, fail_open=True),
             replace(GOOD, compressed_chars=999_999)]
    items = [item(i, candidate=c) for i, c in enumerate(cands)]
    p = plan(inp(items))
    acts = by_id(p)
    assert acts["i0"].action == "extract"
    assert acts["i1"].action == "stub" and acts["i1"].reason == "no_candidate"
    assert acts["i2"].action == "stub" and acts["i2"].reason == "fail_open"
    assert acts["i3"].action == "stub" and acts["i3"].reason == "longer_than_stock_cut"


@pytest.mark.parametrize("compressed_chars, expected", [(50, "stub"), (10, "extract")])
def test_prune_extract_must_fit_actual_stock_remnant(compressed_chars, expected):
    row = item(0, chars=10, stock_kept_chars=100,
               candidate=replace(GOOD, compressed_chars=compressed_chars))
    planned = plan(inp([row], policy=Policy()))
    assert planned.actions[0].action == expected
    if expected == "stub":
        assert planned.actions[0].reason == "longer_than_stock_cut"
    assert planned.predicted_chars_after == planned.predicted_chars_stock == 10


def test_prune_never_touches_non_cut_items():
    items = [item(0), item(1, stock_action="keep"), item(2, stock_action="demote"),
             item(3, protected=True)]
    acts = by_id(plan(inp(items)))
    assert acts["i1"].action == "keep" and acts["i1"].reason == "not_cut"
    assert acts["i2"].action == "keep"
    assert acts["i3"].action == "keep" and acts["i3"].reason == "protected"


def test_prune_chars_after_never_exceeds_stock():
    rng = random.Random(20261121)
    for _ in range(50):
        items = [
            item(i, stock_action=rng.choice(["keep", "cut", "demote"]),
                 candidate=(None if rng.random() < 0.3 else
                            replace(GOOD, compressed_chars=rng.randrange(500, 50_000),
                                    tokens_saved=rng.randrange(0, 60_000),
                                    confidence=rng.random(), fail_open=rng.random() < 0.1)),
                 chars=rng.randrange(1_000, 80_000), tokens=rng.randrange(500, 20_000),
                 stock_kept_chars=rng.randrange(200, 8_000))
            for i in range(30)
        ]
        p = plan(inp(items))
        cut = [a for a in p.actions if next(i for i in items if i.id == a.id).stock_action == "cut"]
        assert all(a.action in ("extract", "stub") for a in cut)       # no uncovered cut item
        assert all(a.action == "keep" for a in p.actions
                   if next(i for i in items if i.id == a.id).stock_action != "cut")
        assert p.predicted_chars_after <= p.predicted_chars_stock


def test_warm_step_ev_decline_falls_back_to_brief():
    # on a warm forecast step the rewrite prices the suffix after the item: V goes negative
    weak = replace(GOOD, tokens_saved=10_000, confidence=0.99)
    items = [item(0, stock_action="demote", candidate=weak), item(1, stock_action="keep", tokens=50_000)]
    p = plan(inp(items, event="step", host_mode="compact", warm=True, H=4, steps_to_trigger=1,
                 prompt_tokens=60_000, trigger_tokens=180_000, growth_tokens_per_step=1000,
                 retained_budget_chars=50_000))
    a = p.actions[0]
    assert a.action == "brief" and a.reason == "negative_ev"
    assert a.p_hat is not None and a.V is not None and a.V < 0 and a.L is not None
    # the same item at a cache-broken event pays back: S = 0
    p = plan(inp(items, event="trigger", host_mode="compact", warm=True,
                 retained_budget_chars=50_000))
    assert p.actions[0].action == "extract" and p.actions[0].reason == "ok"


def test_plan_totals():
    # forced-event pricing: L is the marginal loss over the stub. Fact rows the stub
    # would drop give a negative marginal L (the extract preserves them).
    p = plan(inp([item(0, fact_lines=2), item(1, fact_lines=2)]))
    assert p.predicted_chars_after == 2 * GOOD.compressed_chars
    assert p.predicted_chars_stock == 2 * 3000
    assert p.predicted_V > 0 and p.predicted_L < 0


def test_prune_totals_exclude_declined_candidates():
    # Declined extract candidates fall back to stub (the forced alternative itself, marginal V=L=0).
    too_long = item(0, fact_lines=2, candidate=replace(GOOD, compressed_chars=5000))
    neg_ev = item(1, fact_lines=0, candidate=replace(GOOD, tokens_saved=100))
    accepted = item(2, fact_lines=2)

    all_declined = plan(inp([too_long, neg_ev]))
    acts = by_id(all_declined)
    assert acts["i0"].action == "stub" and acts["i0"].reason == "longer_than_stock_cut"
    assert acts["i0"].V is not None and acts["i0"].V > 0
    assert acts["i1"].action == "stub" and acts["i1"].reason == "negative_ev"
    assert acts["i1"].V is not None and acts["i1"].V < 0
    assert all_declined.predicted_V == 0.0
    assert all_declined.predicted_L == 0.0

    mixed = plan(inp([too_long, neg_ev, accepted]))
    m_acts = by_id(mixed)
    assert m_acts["i2"].action == "extract"
    assert mixed.predicted_V == pytest.approx(m_acts["i2"].V)
    assert mixed.predicted_L == pytest.approx(m_acts["i2"].L)

    # Numeric gate decline (min_tokens_saved) also excludes declined candidate from totals.
    gated = plan(inp([item(0, fact_lines=2)], policy=Policy(ev=EV, min_tokens_saved=60_000)))
    assert gated.actions[0].action == "stub" and gated.actions[0].reason == "not_enough_tokens"
    assert gated.actions[0].V is not None
    assert gated.predicted_V == 0.0 and gated.predicted_L == 0.0


def test_compact_totals_exclude_declined_brief_and_header_candidates():
    # Compact mode: over_budget and negative_ev fall back to brief; only extracts contribute to totals.
    fact_winner = item(0, stock_action="demote", fact_lines=2)
    over_budget = item(1, stock_action="demote", fact_lines=0)
    neg_ev = item(2, stock_action="demote", candidate=replace(GOOD, tokens_saved=100))

    all_declined = compact([over_budget, neg_ev], budget=1000)
    d_acts = by_id(all_declined)
    assert d_acts["i1"].action == "brief" and d_acts["i1"].reason == "over_budget"
    assert d_acts["i1"].V is not None and d_acts["i1"].V > 0
    assert d_acts["i2"].action == "brief" and d_acts["i2"].reason == "negative_ev"
    assert d_acts["i2"].V is not None and d_acts["i2"].V < 0
    assert all_declined.predicted_V == 0.0
    assert all_declined.predicted_L == 0.0

    mixed = compact([fact_winner, over_budget, neg_ev], budget=GOOD.compressed_chars)
    m_acts = by_id(mixed)
    assert m_acts["i0"].action == "extract"
    assert m_acts["i1"].action == "brief" and m_acts["i1"].reason == "over_budget"
    assert m_acts["i2"].action == "brief" and m_acts["i2"].reason == "negative_ev"
    assert mixed.predicted_V == pytest.approx(m_acts["i0"].V)
    assert mixed.predicted_L == pytest.approx(m_acts["i0"].L)

    # Warm forecast step: negative_ev decline into brief contributes 0 to totals.
    weak = replace(GOOD, tokens_saved=10_000, confidence=0.99)
    warm = plan(inp([item(0, stock_action="demote", candidate=weak),
                     item(1, stock_action="keep", tokens=50_000)],
                    event="step", host_mode="compact", warm=True, H=4, steps_to_trigger=1,
                    prompt_tokens=60_000, trigger_tokens=180_000, growth_tokens_per_step=1000,
                    retained_budget_chars=50_000))
    assert warm.acted and warm.actions[0].action == "brief" and warm.actions[0].reason == "negative_ev"
    assert warm.actions[0].V is not None and warm.actions[0].V < 0
    assert warm.predicted_V == 0.0 and warm.predicted_L == 0.0


def test_replace_compaction_totals_exclude_declined_header_candidates():
    plain = item(0, stock_action="demote", stock_kept_chars=200)
    fact = item(1, stock_action="demote", stock_kept_chars=200, fact_lines=3,
                candidate=replace(GOOD, tokens_saved=15_000))
    neg = item(2, stock_action="demote", stock_kept_chars=200,
               candidate=replace(GOOD, tokens_saved=100))
    # 3 demote rows drop floor by 3 * 9_950 = 29_850 -> floor 180_150 vs target 180_800 (slack 650).
    p = replace_inp([plain, fact, neg], prompt_tokens=210_000, trigger_tokens=190_000,
                    growth_tokens_per_step=920, margin_steps=10)
    acts = by_id(p)
    assert p.reaches_target
    assert acts["i1"].action == "extract"
    assert acts["i0"].action == "header" and acts["i0"].reason == "no_runway"
    assert acts["i0"].V is not None and acts["i0"].V > 0
    assert acts["i2"].action == "header" and acts["i2"].reason == "negative_ev"
    assert acts["i2"].V is not None and acts["i2"].V < 0
    assert p.predicted_V == pytest.approx(acts["i1"].V)
    assert p.predicted_L == pytest.approx(acts["i1"].L)


def test_plan_totals_match_accepted_extract_actions_invariant():
    items = big_items(100, seed=42)
    plans = [
        plan(inp(items, event="trigger", host_mode="prune", warm=False)),
        plan(inp(items, event="cache_cold", host_mode="prune", warm=False)),
        plan(inp(items, event="trigger", host_mode="compact", warm=True, retained_budget_chars=20_000)),
        plan(inp(items, event="trigger", host_mode="compact", warm=False, retained_budget_chars=20_000,
                 replace_compaction=True, growth_tokens_per_step=1_000, margin_steps=2)),
        plan(inp(items, event="step", host_mode="compact", warm=True, H=0)),  # stand-down
    ]
    for p in plans:
        expected_V = sum(a.V for a in p.actions if a.action == "extract" and a.V is not None)
        expected_L = sum(a.L or 0.0 for a in p.actions if a.action == "extract" and a.V is not None)
        assert p.predicted_V == pytest.approx(expected_V)
        assert p.predicted_L == pytest.approx(expected_L)


# --- P5: EV at forced events — the stock remnant is the alternative ----------

def test_prune_actions_report_the_stub_alternative():
    p = plan(inp([item(0)]))
    a = by_id(p)["i0"]
    assert a.action == "extract" and a.alternative == "stub"
    # evaluated but declined items name the alternative they lost to
    weak = replace(GOOD, tokens_saved=1, confidence=0.5)
    p = plan(inp([item(0, candidate=weak)]))
    a = by_id(p)["i0"]
    assert a.action == "stub" and a.alternative == "stub"


def test_compact_actions_report_the_header_alternative():
    p = compact([item(0, stock_action="demote")], budget=10_000)
    a = by_id(p)["i0"]
    assert a.action == "extract" and a.alternative == "header"


def test_extract_saving_less_than_the_stock_remnant_is_declined():
    # stock cut leaves 3000/40_000 chars ≈ 9_250 tokens saved; an extract saving less
    # is declined into the remnant — negative marginal V, not the old absolute rule
    poor = replace(GOOD, tokens_saved=8_000, confidence=1.0)
    p = plan(inp([item(0, candidate=poor)]))
    a = by_id(p)["i0"]
    assert a.action == "stub" and a.reason == "negative_ev" and a.V < 0


def test_extract_better_than_the_stub_is_never_declined_into_it():
    # factless item, extract saves just past the remnant: marginal V > 0, L = 0 → accept
    edge = replace(GOOD, tokens_saved=9_300, confidence=0.99)
    p = plan(inp([item(0, candidate=edge)]))
    a = by_id(p)["i0"]
    assert a.action == "extract" and a.V > 0 and a.L == 0.0


def test_fact_rows_get_a_negative_marginal_l_over_the_stub():
    # the stub drops all 3 facts; the extract keeps them → L < 0 rewards preservation
    p = plan(inp([item(0, fact_lines=3)]))
    a = by_id(p)["i0"]
    assert a.action == "extract" and a.L < 0


def test_marginal_suffix_cost_binds_on_warm_steps_not_broken_events():
    # candidate barely beats the remnant on savings: at a warm step the suffix rewrite
    # the extract alone causes turns marginal V negative; at the broken trigger both arms
    # rewrite anyway and it accepts
    edge = replace(GOOD, tokens_saved=9_300, confidence=0.99)
    demote = item(0, stock_action="demote", candidate=edge)
    follower = item(1, stock_action="keep", tokens=80_000, chars=200_000)
    warm = plan(inp([demote, follower], event="step", host_mode="compact", warm=True,
                    H=4, steps_to_trigger=1, prompt_tokens=300_000, trigger_tokens=320_000,
                    growth_tokens_per_step=1000, retained_budget_chars=50_000))
    assert by_id(warm)["i0"].action == "brief" and by_id(warm)["i0"].reason == "negative_ev"
    broken = plan(inp([demote, follower], event="trigger", host_mode="compact", warm=True,
                      retained_budget_chars=50_000))
    assert by_id(broken)["i0"].action == "extract"


# --- compact mode -----------------------------------------------------------

def compact(items, budget=10_000, **kw):
    return plan(inp(items, host_mode="compact", retained_budget_chars=budget, **kw))


def test_compact_fact_rows_win_the_budget():
    # budget fits exactly one extract; the fact row must get it even though it is older
    fact = item(0, stock_action="demote", fact_lines=3, age_steps=40)
    plain = item(1, stock_action="demote", age_steps=1)
    p = compact([plain, fact], budget=GOOD.compressed_chars)
    acts = by_id(p)
    assert acts["i0"].action == "extract" and acts["i1"].action == "brief"


def test_compact_orders_by_ev_per_char_then_recency():
    # no fact rows: the higher EV-per-char candidate wins, then the newer item
    rich = item(0, stock_action="demote", candidate=replace(GOOD, tokens_saved=55_000), age_steps=9)
    poor = item(1, stock_action="demote", candidate=replace(GOOD, tokens_saved=40_000), age_steps=1)
    p = compact([rich, poor], budget=GOOD.compressed_chars)
    assert by_id(p)["i0"].action == "extract" and by_id(p)["i1"].action == "brief"
    same = replace(GOOD, tokens_saved=50_000)
    newer = item(2, stock_action="demote", candidate=same, age_steps=1)
    older = item(3, stock_action="demote", candidate=same, age_steps=9)
    p = compact([older, newer], budget=GOOD.compressed_chars)
    assert by_id(p)["i2"].action == "extract" and by_id(p)["i3"].action == "brief"


def test_compact_supersession_needs_fact_coverage():
    covered = item(0, stock_action="demote", superseded_by="i9", facts_covered_by_successor=True,
                   fact_lines=5)
    uncovered = item(1, stock_action="demote", superseded_by="i9", facts_covered_by_successor=False)
    p = compact([covered, uncovered], budget=10_000)
    acts = by_id(p)
    assert acts["i0"].action == "superseded" and acts["i0"].reason == "superseded_by:i9"
    assert acts["i1"].action in ("extract", "brief")  # no coverage: it competes normally


def test_compact_header_when_candidate_fails_veto():
    bad = item(0, stock_action="demote", candidate=replace(GOOD, fail_open=True))
    none = item(1, stock_action="demote", candidate=None)
    p = compact([bad, none], budget=10_000)
    acts = by_id(p)
    assert acts["i0"].action == "header" and acts["i0"].reason == "fail_open"
    assert acts["i1"].action == "header" and acts["i1"].reason == "no_candidate"


def test_compact_non_demote_items_untouched():
    p = compact([item(0, stock_action="keep"), item(1, protected=True, stock_action="demote")],
                budget=10_000)
    assert all(a.action == "keep" for a in p.actions)


# --- replace_compaction: a trigger-time deep prune aimed at a runway target ----------------------


def replace_inp(items, budget=10_000, **kw):
    kw.setdefault("replace_compaction", True)
    return plan(inp(items, host_mode="compact", retained_budget_chars=budget, **kw))


def test_replace_compaction_met_target_extracts_and_flags():
    # 3 demote rows: remnant 200/40_000 → each saves ~9_950 tokens at header; floor 170_150.
    items = [item(i, stock_action="demote", stock_kept_chars=200) for i in range(3)]
    p = replace_inp(items, prompt_tokens=200_000, trigger_tokens=180_000,
                    growth_tokens_per_step=1_000, margin_steps=5)   # target 175_000
    assert p.acted and p.reaches_target
    assert all(a.action == "extract" for a in p.actions)


def test_replace_compaction_unreachable_falls_back_to_normal():
    items = [item(i, stock_action="demote", stock_kept_chars=200, tokens=2_000)
             for i in range(3)]                                    # floor ≈ 194_100
    p = replace_inp(items, prompt_tokens=200_000, trigger_tokens=180_000,
                    growth_tokens_per_step=1_000, margin_steps=10)  # target 170_000 < floor
    normal = compact(items, budget=10_000)
    assert p.acted and not p.reaches_target
    assert p.actions == normal.actions                              # the same allocation, flagged


def test_replace_compaction_fact_rows_keep_extracts_first():
    # Slack funds exactly one extract (cost ≈ 450 tokens each); the fact row wins it over the
    # higher-EV-per-char plain row, which drops to header. Under forced-event EV pricing the
    # fact candidate must beat the header remnant's ~9_950 saved tokens on marginal V.
    plain = item(0, stock_action="demote", stock_kept_chars=200)
    fact = item(1, stock_action="demote", stock_kept_chars=200, fact_lines=3,
                candidate=replace(GOOD, tokens_saved=15_000))
    p = replace_inp([plain, fact], prompt_tokens=200_000, trigger_tokens=190_000,
                    growth_tokens_per_step=920, margin_steps=10)    # target 180_800, slack 700
    acts = by_id(p)
    assert p.reaches_target
    assert acts["i1"].action == "extract"
    assert acts["i0"].action == "header" and acts["i0"].reason == "no_runway"


def test_replace_compaction_ignored_off_trigger_and_prune():
    p = plan(inp([item(0)], host_mode="prune", replace_compaction=True))
    assert p.acted and not p.reaches_target                         # prune path unchanged
    p = plan(inp([item(0, stock_action="demote")], host_mode="compact", event="cache_cold",
                 replace_compaction=True, retained_budget_chars=10_000))
    assert p.acted and not p.reaches_target                         # cold event allocates normally


def test_replace_compaction_prices_dense_extract_using_tokens_saved():
    # Retained CJK text is denser than the dropped ASCII lines: character fraction underprices
    # the extract at ~45 tokens even though it keeps 160 of 235 tokens (tokens_saved = 75).
    kept = "東京大阪京都奈良" * 20
    original = kept + "\n" + "routine background message " * 25
    orig = estimate_tokens(original)
    after = estimate_tokens(kept)
    assert orig == 235 and after == 160
    cand = Candidate(compressed_chars=len(kept), tokens_saved=orig - after,
                     confidence=1.0, fail_open=False, risk="low", fingerprints_ok=True)
    row = PlanItem(id="output", position=0, tokens=orig, chars=len(original),
                   stock_action="demote", stock_kept_chars=0, candidate=cand)

    over = replace_inp([row], budget=len(kept), prompt_tokens=orig, trigger_tokens=100, policy=Policy())
    assert over.reaches_target
    assert over.actions[0].action == "header" and over.actions[0].reason == "no_runway"

    fits = replace_inp([row], budget=len(kept), prompt_tokens=orig, trigger_tokens=after, policy=Policy())
    assert fits.reaches_target
    assert fits.actions[0].action == "extract" and fits.actions[0].reason == "ok"


def test_replace_compaction_dense_extract_shorter_than_stock_remnant():
    # Even when compressed_chars < stock_kept_chars, a denser extract saving fewer tokens than
    # the remnant must still pay the token difference against runway slack.
    cand = Candidate(compressed_chars=100, tokens_saved=150, confidence=1.0,
                     fail_open=False, risk="low", fingerprints_ok=True)
    row = PlanItem(id="dense", position=0, tokens=250, chars=1000,
                   stock_action="demote", stock_kept_chars=150, candidate=cand)
    # Remnant saves 212.5 tokens (floor 37.5); extract saves 150 (after 100, cost 62.5 > slack 42.5).
    p = replace_inp([row], budget=200, prompt_tokens=250, trigger_tokens=80, policy=Policy())
    assert p.reaches_target
    assert p.actions[0].action == "header" and p.actions[0].reason == "no_runway"


def test_warm_step_runway_respects_dense_extract_tokens_saved():
    kept = "東京大阪京都奈良" * 20
    original = kept + "\n" + "routine background message " * 25
    orig = estimate_tokens(original)
    after = estimate_tokens(kept)
    cand = Candidate(compressed_chars=len(kept), tokens_saved=orig - after,
                     confidence=1.0, fail_open=False, risk="low", fingerprints_ok=True)
    row = PlanItem(id="output", position=0, tokens=orig, chars=len(original),
                   stock_action="demote", stock_kept_chars=0, candidate=cand)
    # Needs runway >= 10 steps at 10 tok/step (after <= 100); extract leaves 160 tokens (runway 4).
    p = plan(inp([row], event="step", host_mode="compact", warm=True, H=4, margin_steps=6,
                 steps_to_trigger=4, growth_tokens_per_step=10, retained_budget_chars=len(kept),
                 prompt_tokens=orig, trigger_tokens=200, policy=Policy()))
    assert not p.acted and p.gate == "no_runway"


# --- determinism and performance --------------------------------------------

def big_items(n, seed=7):
    rng = random.Random(seed)
    return [
        item(i, stock_action=rng.choice(["keep", "cut", "demote", "demote"]),
             candidate=(None if rng.random() < 0.2 else
                        replace(GOOD, compressed_chars=rng.randrange(500, 20_000),
                                tokens_saved=rng.randrange(0, 60_000),
                                confidence=rng.random())),
             fact_lines=rng.randrange(0, 6), chars=rng.randrange(1_000, 80_000),
             tokens=rng.randrange(500, 20_000), age_steps=rng.randrange(0, 200),
             stock_kept_chars=rng.randrange(200, 4_000))
        for i in range(n)
    ]


def test_plan_is_deterministic():
    items = big_items(200)
    a = plan(inp(items, host_mode="compact", retained_budget_chars=100_000))
    b = plan(inp(items, host_mode="compact", retained_budget_chars=100_000))
    assert a == b
    assert plan(inp(items)) == plan(inp(items))


def test_plan_p95_at_1000_items():
    items = big_items(1_000)
    inps = [inp(items, host_mode="compact", retained_budget_chars=200_000), inp(items),
            inp(items, host_mode="compact", retained_budget_chars=200_000, replace_compaction=True,
                 growth_tokens_per_step=2_000, margin_steps=8)]
    times = []
    for _ in range(60):
        for x in inps:
            t0 = time.perf_counter()
            plan(x)
            times.append((time.perf_counter() - t0) * 1000)
    times.sort()
    p95 = times[int(len(times) * 0.95) - 1]
    print(f"\nplan() p95 at 1000 items: {p95:.2f} ms (median {times[len(times)//2]:.2f} ms)")
    assert p95 <= 20.0


# --- no host constants ------------------------------------------------------

def test_plan_py_holds_no_host_constants():
    src = Path(plan_mod.__file__).read_text(encoding="utf-8")
    # DeepSeek trigger formula and Hermes ladder constants must never appear in the planner
    for token in ("8000", "65536", "0.8", "8192", "0.60", "0.85", "0.15"):
        assert not re.search(rf"(?<![\d.]){re.escape(token)}(?![\d])", src), token


def test_action_and_event_vocabularies_are_closed():
    assert set(EVENTS) == {"trigger", "cache_cold", "prefix_rewritten", "step"}
    assert set(ACTIONS) == {"keep", "extract", "stub", "brief", "header", "superseded"}


# --- S6: ev_terms resolves p_hat through the shipped calibrator -------------

def _ev_result(**over):
    from types import SimpleNamespace
    base = dict(compressed_text="", fail_open=False, compression_risk="low", confidence=0.95,
                fact_lines_dropped=0, confidence_basis=None, query_specific=None)
    base.update(over)
    return SimpleNamespace(**base)


def test_ev_terms_falls_back_to_raw_confidence_without_fields():
    from tameru.decide import ev_terms
    p_hat, V, L = ev_terms(_ev_result(), EV, 50_000, n_eff=80, suffix_tokens=100, item_tokens=10_000)
    assert p_hat == 0.95
    # ...and keeps the 0.98 fact-drop cap
    p2, _, _ = ev_terms(_ev_result(confidence=1.0, fact_lines_dropped=2), EV, 50_000,
                        n_eff=80, suffix_tokens=100, item_tokens=10_000)
    assert p2 == 0.98


def test_ev_terms_uses_the_shipped_calibrator_when_fields_exist():
    from tameru.calibration import p_hat as cal_p_hat
    from tameru.decide import ev_terms
    result = _ev_result(confidence=0.95, confidence_basis="lexical", query_specific=True)
    p_hat, V, L = ev_terms(result, EV, 50_000, n_eff=80, suffix_tokens=100, item_tokens=10_000)
    assert p_hat == pytest.approx(cal_p_hat("lexical", True, 0, 0.95, quantile=EV.quantile))
    # a fact drop collapses p_hat to 0 through the calibrator path, not the 0.98 cap
    dropped = _ev_result(confidence=0.95, confidence_basis="lexical", query_specific=True,
                         fact_lines_dropped=3)
    p2, _, _ = ev_terms(dropped, EV, 50_000, n_eff=80, suffix_tokens=100, item_tokens=10_000)
    assert p2 == 0.0


def test_ev_terms_calibrator_callable_wins_over_fields():
    from tameru.decide import ev_terms
    ev = EVPolicy(EV.price_profile, EV.loss_profile, calibrator=lambda r: 0.42)
    result = _ev_result(confidence=0.95, confidence_basis="lexical", query_specific=True)
    p_hat, V, L = ev_terms(result, ev, 50_000, n_eff=80, suffix_tokens=100, item_tokens=10_000)
    assert p_hat == 0.42


def test_plan_action_p_hat_comes_from_calibration():
    """A candidate carrying the schema-4 fields is priced by ``calibration.p_hat``."""
    from tameru.calibration import p_hat as cal_p_hat
    c = Candidate(compressed_chars=2000, tokens_saved=50_000, confidence=0.99, fail_open=False,
                  risk="low", fingerprints_ok=True,
                  confidence_basis="lexical", query_specific=True)
    p = plan(inp([item(0, candidate=c)]))
    action = by_id(p)["i0"]
    assert action.p_hat == pytest.approx(
        cal_p_hat("lexical", True, 0, 0.99, quantile=EV.quantile)
    )


def test_ev_policy_quantile_one_prices_calibrated_results():
    """EVPolicy(quantile=1.0) must price calibrated results instead of failing open as low_confidence."""
    from tameru.decide import decide, ev_terms
    ev_one = EVPolicy(EV.price_profile, EV.loss_profile, quantile=1.0)
    result = _ev_result(confidence=0.95, confidence_basis="lexical", query_specific=True)
    terms = ev_terms(result, ev_one, 50_000, n_eff=80, suffix_tokens=100, item_tokens=10_000)
    assert terms is not None
    p_hat, V, L = terms
    assert p_hat == 1.0 and V > 0 and L > 0

    decision = decide(result, Policy(ev=ev_one), tokens_saved=50_000,
                      n_eff=80, suffix_tokens=100, item_tokens=10_000)
    assert decision.accept and decision.reason == "ok"

    dropped = _ev_result(confidence=0.95, confidence_basis="lexical", query_specific=True,
                         fact_lines_dropped=2)
    dropped_terms = ev_terms(dropped, ev_one, 50_000, n_eff=80, suffix_tokens=100, item_tokens=10_000)
    assert dropped_terms is not None and dropped_terms[0] == 0.0
    dropped_decision = decide(dropped, Policy(ev=ev_one), tokens_saved=50_000,
                              n_eff=80, suffix_tokens=100, item_tokens=10_000)
    assert not dropped_decision.accept and dropped_decision.reason == "negative_ev"

    c = Candidate(compressed_chars=2000, tokens_saved=50_000, confidence=0.95, fail_open=False,
                  risk="low", fingerprints_ok=True,
                  confidence_basis="lexical", query_specific=True)
    p = plan(inp([item(0, candidate=c)], policy=Policy(ev=ev_one)))
    action = by_id(p)["i0"]
    assert action.action == "extract" and action.reason == "ok" and action.p_hat == 1.0


def test_compact_forced_event_monotone_in_confidence_when_v_and_l_negative():
    """At a forced compact event with V < 0 and L < 0, higher confidence must accept, not decline."""
    ev_policy = Policy(ev=EVPolicy("anthropic-haiku-5.5-1h", "replay-2026-11-21"))
    # stock_kept_chars=200 out of 4000 => remnant saves 950 of 1000 tokens; extract saves 800
    lo_cand = Candidate(compressed_chars=800, tokens_saved=800, confidence=0.05, fail_open=False,
                        risk="low", fingerprints_ok=True, fact_lines_dropped=0)
    hi_cand = replace(lo_cand, confidence=0.99)
    base_item = dict(stock_action="demote", tokens=1000, chars=4000, stock_kept_chars=200, fact_lines=5)
    lo_plan = plan(inp([item(0, candidate=lo_cand, **base_item)],
                       host_mode="compact", policy=ev_policy, n_eff=20, retained_budget_chars=5000))
    hi_plan = plan(inp([item(0, candidate=hi_cand, **base_item)],
                       host_mode="compact", policy=ev_policy, n_eff=20, retained_budget_chars=5000))
    lo_act = by_id(lo_plan)["i0"]
    hi_act = by_id(hi_plan)["i0"]
    assert lo_act.V < 0 and lo_act.L < 0
    assert lo_act.action == "brief" and lo_act.reason == "negative_ev"
    assert hi_act.action == "extract" and hi_act.reason == "ok"


def test_compact_ev_per_char_ranks_higher_confidence_first_when_l_negative():
    """When two fact-preserving candidates have L < 0, the higher-confidence one must win budget."""
    ev_policy = Policy(ev=EVPolicy("anthropic-haiku-5.5-1h", "replay-2026-11-21"))
    lo_cand = Candidate(compressed_chars=800, tokens_saved=800, confidence=0.50, fail_open=False,
                        risk="low", fingerprints_ok=True, fact_lines_dropped=0)
    hi_cand = replace(lo_cand, confidence=0.95)
    base = dict(stock_action="demote", tokens=1000, chars=4000, stock_kept_chars=200, fact_lines=5)
    # Put lo at position 0 (tie-breaker advantage) and hi at position 1; budget fits only one
    items = [item(0, candidate=lo_cand, **base), item(1, candidate=hi_cand, **base)]
    p = plan(inp(items, host_mode="compact", policy=ev_policy, n_eff=20, retained_budget_chars=800))
    acts = by_id(p)
    assert acts["i1"].action == "extract" and acts["i0"].action == "brief"
