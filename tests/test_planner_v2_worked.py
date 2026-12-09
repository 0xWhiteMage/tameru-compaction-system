"""WP-P0-06 worked example: 30k stable prefix, 60k total, 10% cached-read
price, 8 remaining reads — the milestone's pinning arithmetic.

Scenario: a 60k-token rendered prompt whose first 30k tokens are a verified
reusable prefix. Over 8 remaining reads, cache-aware re-reads at 10% price
versus full recompute. The worked numbers must hold exactly: integer
arithmetic, no floats.
"""
from __future__ import annotations

from tameru.context_planner.v2.cost import CLOUD_CACHED, MICRO, transaction_cost
from tameru.context_planner.v2.cache import reusable_prefix

STABLE = 30_000
TOTAL = 60_000
READS = 8


def test_worked_30k_60k_10pct_8reads():
    # the 30k prefix is verified-reusable; edit lands at 30k, block-aligned
    reuse = reusable_prefix(total_tokens=TOTAL, earliest_changed_token=STABLE,
                            cache_block_size=16, identity_matches=True)
    assert reuse.eligible_tokens == STABLE and reuse.state == "partial"

    # one read, cache-aware: 30k cached at 10% + 30k uncached at full price
    one_read = transaction_cost(profile=CLOUD_CACHED, reused_tokens=STABLE,
                                reprocessed_tokens=TOTAL - STABLE,
                                suffix_rebuilt_tokens=0)
    expected_one = STABLE * (MICRO // 10) + (TOTAL - STABLE) * MICRO
    assert one_read == expected_one  # 3M + 30M = 33M µtok = 33 token-equivalents

    # uncached baseline: everything full price
    baseline_one = transaction_cost(profile=CLOUD_CACHED, reused_tokens=0,
                                    reprocessed_tokens=TOTAL, suffix_rebuilt_tokens=0)
    assert baseline_one == TOTAL * MICRO  # 60 token-equivalents

    # over 8 reads: cache-aware saves exactly 8 x 27 token-equivalents
    cache_total = READS * one_read
    baseline_total = READS * baseline_one
    saving = baseline_total - cache_total
    assert saving == READS * (STABLE * MICRO - STABLE * (MICRO // 10))
    assert saving == 216_000 * MICRO  # 216k token-equivalents over the session


def test_worked_example_unknown_degrades_to_baseline():
    # unknown cache state must price the entire worked example as uncached
    cost_unknown = transaction_cost(profile=CLOUD_CACHED, reused_tokens=STABLE,
                                    reprocessed_tokens=TOTAL - STABLE,
                                    suffix_rebuilt_tokens=0, cache_state="unknown")
    assert cost_unknown == TOTAL * MICRO
