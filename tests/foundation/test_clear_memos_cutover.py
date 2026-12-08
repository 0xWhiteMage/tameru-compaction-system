"""S1.9 pinning tests: _clear_memos is registry-driven and clears exactly the
sweepable census — the historical frozen set plus strangler memo additions —
while census-only entries (compiled-pattern caches) keep their contents.
"""

from tameru.compress_context import _clear_memos, _SCORED
from tameru.foundation.content_cache import _MISS
from tameru.foundation import regex_cache
from tameru.foundation.state_registry import entries


FROZEN_LIST_OWNER_MARKERS = {
    # the wrappers the pre-S1.9 _clear_memos enumerated, by registry name fragment
    "contains_secret",
    "error_fingerprints",
    "critical_lines",
    "preprocess",
    "brief_scan",
    "block_link_terms",
    "extract_entities",
    "extract_terms",
    "estimate_tokens",
    "evidence_blob",
    "profile_input",
    "search_units",
    "distinctive_query_terms",
    "source_blob",
}


def test_frozen_list_covered_by_sweepable_census():
    sweepable = {e.name for e in entries() if e.sweep}
    for marker in FROZEN_LIST_OWNER_MARKERS:
        assert any(marker in name for name in sweepable), f"{marker} missing from sweepable census"


def test_census_only_entries_do_not_sweep():
    non_sweep = {e.name for e in entries() if not e.sweep}
    assert "regex_cache.compiled_patterns" in non_sweep
    assert "compress_context.compiled_term_pattern" in non_sweep


def test_clear_memos_twice_and_compiled_patterns_survive():
    regex_cache.cached_compile("pin-test-pattern-s19")
    assert regex_cache.cached_compile.cache_info().currsize >= 1
    _clear_memos()
    _clear_memos()  # idempotent, as today
    assert regex_cache.cached_compile.cache_info().currsize >= 1


def test_scored_blocks_cache_clears():
    _SCORED.set("pin-key-s19", "value")
    assert _SCORED.get("pin-key-s19") == "value"
    _clear_memos()
    assert _SCORED.get("pin-key-s19") is _MISS


def test_clear_memos_resets_scan_cache_seeded_outside_request_scope():
    # A scan cache seeded outside a request scope (no _begin_scan_cache) must not
    # survive the sweep: after _clear_memos the contextvar is None and every
    # outside-scope scan recomputes instead of replaying the stale entry.
    from tameru.foundation.scan_cache import _SCAN_CACHE, _scan_cached

    token = _SCAN_CACHE.set({("pin", "k"): "stale"})
    calls = []

    def compute():
        calls.append(1)
        return "fresh"

    try:
        assert _scan_cached("pin", "k", compute) == "stale"
        assert calls == []
        _clear_memos()
        assert _SCAN_CACHE.get() is None
        assert _scan_cached("pin", "k", compute) == "fresh"
        assert _scan_cached("pin", "k", compute) == "fresh"
        assert calls == [1, 1]
    finally:
        _SCAN_CACHE.reset(token)
