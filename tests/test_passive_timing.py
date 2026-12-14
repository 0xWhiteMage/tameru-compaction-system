"""WP-P4-01 tests: passive runtime timing observations (C10).

``PassiveTimingStore`` groups observed durations strictly by actual
``ConfigKey`` digest — no per-model profiles — under a bounded ring and
LRU. Below ``min_samples`` the deterministic cold-start prior answers;
above it, exact integer nearest-rank percentiles do. Non-observed
provenance never pollutes the statistics and ``authoritative`` is
structurally impossible.
"""
from __future__ import annotations

import pytest

from tameru.api import (
    ConfigKey,
    PassiveTimingStore,
    TIMING_OPERATIONS,
    TimingPrior,
    TimingSample,
    TimingSummary,
)
from tameru.context_planner.v2 import assert_content_free_scan


def _key(**kw: object) -> ConfigKey:
    base: dict[str, object] = {
        "provider": "prov-a",
        "model_id": "model-a",
        "tokenizer_id": "tok-a",
        "chat_template_id": "tmpl-a",
        "engine_version": "1.0.0",
    }
    base.update(kw)
    return ConfigKey(**base)  # type: ignore[arg-type]


def _sample(
    duration_us: int,
    operation: str = "compress",
    *,
    provenance: str = "observed",
    input_bytes: int = 0,
) -> TimingSample:
    return TimingSample(
        operation=operation, duration_us=duration_us,
        input_bytes=input_bytes, provenance=provenance)


def _store(
    *,
    prior: TimingPrior | None = None,
    max_samples_per_key: int = 128,
    max_configs: int = 32,
) -> PassiveTimingStore:
    return PassiveTimingStore(
        prior=prior, max_samples_per_key=max_samples_per_key,
        max_configs=max_configs)


def _record_n(
    store: PassiveTimingStore,
    config: ConfigKey,
    durations: list[int],
    operation: str = "compress",
) -> None:
    for d in durations:
        assert store.record(config, _sample(d, operation)) is True


# ------------------------------------------------------------- vocabulary


def test_vocabularies_and_field_validation() -> None:
    assert TIMING_OPERATIONS == (
        "compress", "verify", "render", "plan", "restore",
        "worker_roundtrip")
    with pytest.raises(ValueError):
        TimingSample(operation="bogus", duration_us=1)
    with pytest.raises(ValueError):
        TimingSample(operation="compress", duration_us=-1)
    with pytest.raises(ValueError):
        TimingSample(operation="compress", duration_us=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        TimingSample(operation="compress", duration_us=1, input_bytes=-1)
    with pytest.raises(ValueError):
        TimingSample(
            operation="compress", duration_us=1, provenance="bogus")
    with pytest.raises(ValueError):
        ConfigKey(
            provider="", model_id="m", tokenizer_id="t",
            chat_template_id="c", engine_version="e")
    with pytest.raises(ValueError):
        TimingPrior(cold_start_us=-1)
    with pytest.raises(ValueError):
        TimingPrior(min_samples=0)
    with pytest.raises(ValueError):
        _store(max_samples_per_key=0)
    with pytest.raises(ValueError):
        _store(max_configs=0)


# ------------------------------------------------------------- cold start


def test_cold_start_prior_until_min_samples() -> None:
    store = _store(prior=TimingPrior(cold_start_us=5000, min_samples=3))
    key = _key()
    empty = store.summarize(key, "compress")
    assert empty.using_prior is True
    assert empty.sample_count == 0
    assert empty.p50_us == 5000 and empty.p95_us == 5000
    assert empty.max_us == 5000
    assert empty.authoritative is False

    _record_n(store, key, [100, 200])
    partial = store.summarize(key, "compress")
    assert partial.using_prior is True
    assert partial.sample_count == 2
    assert partial.p50_us == 5000 and partial.p95_us == 5000
    # observed max still surfaces even under the prior
    assert partial.max_us == 200

    _record_n(store, key, [300])
    full = store.summarize(key, "compress")
    assert full.using_prior is False
    assert full.sample_count == 3
    assert full.p50_us == 200 and full.p95_us == 300
    assert full.max_us == 300
    assert full.p50_us <= full.p95_us <= full.max_us


def test_empirical_percentiles_are_integer_exact_and_monotonic() -> None:
    store = _store(prior=TimingPrior(cold_start_us=1, min_samples=1))
    key = _key()
    durations = [900, 100, 500, 300, 700, 200, 800, 400, 600, 50]
    _record_n(store, key, durations)
    s = store.summarize(key, "verify")
    # "verify" has no samples -> prior path, not the compress data
    assert s.using_prior is True and s.sample_count == 0
    c = store.summarize(key, "compress")
    assert c.using_prior is False and c.sample_count == 10
    ordered = sorted(durations)
    # nearest-rank: p50 -> index ceil(10*50/100)-1 = 4, p95 -> index 9
    assert c.p50_us == ordered[4] == 400
    assert c.p95_us == ordered[9] == 900
    assert c.max_us == 900
    assert isinstance(c.p50_us, int) and isinstance(c.p95_us, int)
    assert c.p50_us <= c.p95_us <= c.max_us


# ------------------------------------------------- config-keyed isolation


def test_buckets_keyed_by_actual_config_digest() -> None:
    store = _store(prior=TimingPrior(cold_start_us=7, min_samples=2))
    base = _key()
    variants = [
        _key(provider="prov-b"),
        _key(model_id="model-b"),
        _key(tokenizer_id="tok-b"),
        _key(chat_template_id="tmpl-b"),
        _key(engine_version="2.0.0"),
    ]
    digests = {base.digest(), *(v.digest() for v in variants)}
    assert len(digests) == 6  # every field participates in the digest
    _record_n(store, base, [10, 20, 30])
    for i, variant in enumerate(variants):
        s = store.summarize(variant, "compress")
        assert s.using_prior is True and s.sample_count == 0
        assert s.p50_us == 7
        _record_n(store, variant, [100 + i])
    assert store.tracked_configs == 6
    # the base bucket is untouched by variant records
    assert store.summarize(base, "compress").p50_us == 20


# ------------------------------------------------------------- boundedness


def test_ring_buffer_drops_oldest_deterministically() -> None:
    store = _store(
        prior=TimingPrior(cold_start_us=0, min_samples=1),
        max_samples_per_key=4)
    key = _key()
    _record_n(store, key, [10, 20, 30, 40, 50, 60])
    s = store.summarize(key, "plan")
    # plan has no samples; compress ring kept only the last 4
    assert s.using_prior is True
    c = store.summarize(key, "compress")
    assert c.sample_count == 4
    assert c.max_us == 60 and c.p50_us == 40  # sorted [30,40,50,60]


def test_config_lru_evicts_least_recently_used() -> None:
    store = _store(max_configs=2)
    a, b, c = _key(), _key(model_id="m-b"), _key(model_id="m-c")
    store.record(a, _sample(1))
    store.record(b, _sample(2))
    store.record(a, _sample(3))  # touch a -> b is now LRU
    store.record(c, _sample(4))  # evicts b
    assert store.tracked_configs == 2
    assert store.summarize(b, "compress").sample_count == 0
    assert store.summarize(a, "compress").sample_count == 2
    assert store.summarize(c, "compress").sample_count == 1


# ------------------------------------------------------------- resets


def test_on_config_change_resets_to_cold_start_prior() -> None:
    store = _store(prior=TimingPrior(cold_start_us=42, min_samples=2))
    old, new = _key(), _key(model_id="model-b")
    _record_n(store, old, [10, 20, 30])
    _record_n(store, new, [1])
    cleared = store.on_config_change(old, new)
    assert cleared == 4  # 3 old + 1 stale new
    s_old = store.summarize(old, "compress")
    s_new = store.summarize(new, "compress")
    assert s_old.using_prior is True and s_old.sample_count == 0
    assert s_new.using_prior is True and s_new.sample_count == 0
    assert s_new.p50_us == 42 and s_new.p95_us == 42
    # old==new clears once, not twice
    _record_n(store, new, [5, 6])
    assert store.on_config_change(new, new) == 2
    assert store.summarize(new, "compress").sample_count == 0


def test_reset_config_and_reset_all_counts() -> None:
    store = _store()
    a, b = _key(), _key(model_id="m-b")
    _record_n(store, a, [1, 2], "compress")
    _record_n(store, a, [3], "verify")
    _record_n(store, b, [4])
    assert store.reset_config(a) == 3
    assert store.summarize(a, "compress").sample_count == 0
    assert store.tracked_configs == 1
    assert store.reset_config(_key(model_id="absent")) == 0
    assert store.reset_all() == 1
    assert store.tracked_configs == 0


# ------------------------------------------------- provenance discipline


def test_non_observed_samples_never_pollute_statistics() -> None:
    store = _store(prior=TimingPrior(cold_start_us=9, min_samples=1))
    key = _key()
    for provenance in ("estimated", "unknown"):
        assert store.record(
            key, _sample(1, provenance=provenance)) is False
    assert store.tracked_configs == 0
    s = store.summarize(key, "compress")
    assert s.using_prior is True and s.sample_count == 0
    assert s.p50_us == 9
    # interleaved non-observed samples are skipped, observed kept
    assert store.record(key, _sample(100)) is True
    assert store.record(key, _sample(999999, provenance="estimated")) is False
    assert store.record(key, _sample(888888, provenance="unknown")) is False
    assert store.summarize(key, "compress").max_us == 100


# ------------------------------------------------------- authority/content


def test_authoritative_is_structurally_rejected() -> None:
    with pytest.raises(ValueError, match="non-authoritative"):
        TimingSummary(
            config_digest="d" * 64, operation="compress",
            sample_count=1, using_prior=False,
            p50_us=1, p95_us=1, max_us=1, authoritative=True)
    with pytest.raises(ValueError, match="non-authoritative"):
        TimingSummary(
            config_digest="d" * 64, operation="compress",
            sample_count=1, using_prior=False,
            p50_us=1, p95_us=1, max_us=1, authoritative=1)  # type: ignore[arg-type]


def test_summary_to_dict_is_content_free() -> None:
    store = _store()
    key = _key()
    _record_n(store, key, [10, 20, 30, 40, 50])
    s = store.summarize(key, "render")
    assert s.using_prior is True
    d = s.to_dict()
    assert_content_free_scan(d)
    assert d["authoritative"] is False
    assert d["operation"] == "render"
    empirical = store.summarize(key, "compress")
    assert_content_free_scan(empirical.to_dict())


def test_summarize_validates_operation_and_config() -> None:
    store = _store()
    with pytest.raises(ValueError):
        store.summarize(_key(), "bogus")
    with pytest.raises(ValueError):
        store.summarize(object(), "compress")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.record(object(), _sample(1))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        store.record(_key(), object())  # type: ignore[arg-type]
