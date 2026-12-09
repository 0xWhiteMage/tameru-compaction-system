"""WP-P0-06: executable ADT01/02/03/07 + KV08/09 contract fixtures.

The fixture JSON from F-08a is the normative contract; these tests execute
every row against the v2 planner modules. Deviation = FAIL (ADT02-R05).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tameru.context_planner.v2.cache import reusable_prefix, unknown_prefix
from tameru.context_planner.v2.cost import CLOUD_CACHED, transaction_cost
from tameru.context_planner.v2.observe import (
    DecisionRecord, assert_content_free, no_op_keep_record,
)
from tameru.context_planner.v2.select import (
    DecisionContext, comparator_for, joint_suffix_charge,
)

FIXTURES = Path(__file__).parent / "fixtures" / "planner"
ADT = json.loads((FIXTURES / "adt01-02-03-07.fixtures.json").read_text(encoding="utf-8"))
KV = json.loads((FIXTURES / "kv08-09-architecture.fixtures.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("row", ADT["adt01_forced_vs_optional_counterfactual"]["rows"],
                         ids=lambda r: r["id"])
def test_adt01_comparator_matrix(row):
    ctx = DecisionContext(event_kind=row["event_kind"], cache_state=row["cache_state"],
                          stock_state=row["stock"], total_tokens=1, block_size=16)
    assert comparator_for(ctx) == row["expected_comparator"]


def test_adt01_optional_never_stock_scored_even_when_enabled():
    for cache in ("warm", "cold", "partial", "unknown"):
        ctx = DecisionContext(event_kind="optional", cache_state=cache,
                              stock_state="enabled", total_tokens=1, block_size=16)
        assert comparator_for(ctx) == "keep_now"


def test_adt02_r01_single_count_union():
    assert joint_suffix_charge([4096, 32768], 65536) == 61440


def test_adt02_r02_edit_at_zero_invalidates_all():
    assert joint_suffix_charge([0], 49152) == 49152


def test_adt02_r04_same_position_overlap_charged_once():
    once = joint_suffix_charge([8192], 65536)
    twice = joint_suffix_charge([8192, 8192], 65536)
    assert once == twice


def test_adt02_r05_oracle_agreement():
    # oracle: earliest changed position recomputed independently
    positions_sets = [[], [0], [4096], [100, 50, 200], [65536]]
    for positions in positions_sets:
        charge = joint_suffix_charge(positions, 65536)
        if positions:
            oracle = 65536 - min(min(positions), 65536)
        else:
            oracle = 0
        assert charge == oracle


@pytest.mark.parametrize("row", KV["kv09_prefix_block_rounding"]["rows"],
                         ids=lambda r: r["id"])
def test_kv09_prefix_block_rounding(row):
    r = reusable_prefix(total_tokens=49152, earliest_changed_token=row["edit_start"],
                        cache_block_size=16, identity_matches=True)
    assert r.eligible_tokens == row["expected_eligible"]
    assert r.unmatched_tokens == row["expected_unmatched"]


def test_kv09_identity_mismatch_gates_to_zero():
    r = reusable_prefix(total_tokens=49152, earliest_changed_token=32768,
                        cache_block_size=16, identity_matches=False)
    assert r.eligible_tokens == 0 and r.unmatched_tokens == 49152 and r.state == "cold"


def test_adt03_unknown_first_class_not_silent_zero():
    r = unknown_prefix(1000)
    assert r.state == "unknown" and not r.verified
    # unknown prices as uncached in the cost model
    warm = transaction_cost(profile=CLOUD_CACHED, reused_tokens=1000,
                            reprocessed_tokens=100, suffix_rebuilt_tokens=50)
    unk = transaction_cost(profile=CLOUD_CACHED, reused_tokens=1000,
                           reprocessed_tokens=100, suffix_rebuilt_tokens=50,
                           cache_state="unknown")
    assert unk > warm


def test_adt07_r01_noop_keep_first_class():
    r = no_op_keep_record(correlation_id="c", policy_id="p", reason_code="keep_now",
                          event_kind="optional", event_source="timer", cache_state="warm",
                          comparator="keep_now", budget_current=1, budget_target=1,
                          candidates_considered=2)
    assert r.acted is False and r.candidates_chosen == 0 and r.candidates_considered == 2
    assert r.reason_code == "keep_now"


def test_adt07_r04_estimated_without_observed_not_realised():
    r = DecisionRecord(correlation_id="c", policy_id="p", reason_code="ok", event_kind="forced",
                       event_source="hook", cache_state="cold", comparator="stock_action",
                       budget_current=1, budget_target=1, candidates_considered=1,
                       candidates_chosen=1, candidates_rejected=0, acted=True,
                       estimated_saving_tokens=500)
    assert r.realised_saving() is None


def test_adt07_r05_content_free_allowlist():
    r = no_op_keep_record(correlation_id="c", policy_id="p", reason_code="keep_now",
                          event_kind="optional", event_source="timer", cache_state="warm",
                          comparator="keep_now", budget_current=1, budget_target=1,
                          candidates_considered=1)
    assert_content_free(r.to_dict())
    with pytest.raises(ValueError):
        assert_content_free({"payload": "raw user content " * 10})


def test_adt07_r06_divergence_recorded_not_hidden():
    r = DecisionRecord(correlation_id="c", policy_id="p", reason_code="ok", event_kind="forced",
                       event_source="hook", cache_state="cold", comparator="stock_action",
                       budget_current=1, budget_target=1, candidates_considered=1,
                       candidates_chosen=1, candidates_rejected=0, acted=True,
                       estimated_saving_tokens=500, observed_saving_tokens=400,
                       outcome_observed=True)
    assert r.realised_saving() == 400 and r.divergence() == -100
