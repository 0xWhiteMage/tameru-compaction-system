"""WP-P0-08 / TSB-17: ObservationPort validation + forged-counter negatives."""
from __future__ import annotations

import pytest

from tameru.observation import (
    KIND_UNITS, KINDS, MONOTONIC_KINDS,
    ForgedCounterError, Observation, ObservationError, ObservationWindow,
)


def obs(kind="cache_read_tokens", value=100, trust="verified", source="provider_usage_field",
        clock=1.0, cfg="cfg", unit=None):
    if unit is None and value is not None and kind in KIND_UNITS:
        unit = KIND_UNITS[kind]
    return Observation(kind=kind, source=source, trust=trust, observed_at=clock,
                       config_digest=cfg, value=value, unit=unit)


def test_unknown_is_absence_never_zero():
    unknown = obs(value=None)
    assert not unknown.is_known and unknown.value is None


def test_untrusted_treated_as_absent():
    assert not obs(trust="untrusted").is_known


def test_unit_mismatch_is_validation_failure():
    with pytest.raises(ObservationError, match="unit mismatch"):
        obs(unit="bytes")
    for kind in KINDS:
        good = KIND_UNITS[kind]
        assert obs(kind=kind)  # correct unit always validates
        with pytest.raises(ObservationError):
            wrong = "bytes" if good != "bytes" else "tokens"
            obs(kind=kind, unit=wrong)


def test_negative_and_float_values_rejected():
    with pytest.raises(ObservationError):
        obs(value=-1)
    with pytest.raises(ObservationError):
        obs(value=1.5)  # type: ignore[arg-type]


def test_boolean_is_not_an_integer_value():
    for bad in (True, False):
        with pytest.raises(ObservationError):
            obs(value=bad)  # type: ignore[arg-type]


def test_config_digest_bounded_identifier():
    for bad in ("", None, 42, "x" * 129, "has space", "line\nbreak", "tab\there"):
        with pytest.raises(ObservationError):
            obs(cfg=bad)  # type: ignore[arg-type]
    obs(cfg="a" * 128)   # boundary length is allowed
    obs(cfg="rotated-v2.1")


def test_estimate_source_never_verified_trust():
    with pytest.raises(ObservationError):
        obs(source="estimate", trust="verified")


def test_closed_enums_enforced():
    with pytest.raises(ObservationError):
        obs(kind="invented_kind")
    with pytest.raises(ObservationError):
        obs(trust="mostly_true")  # type: ignore[arg-type]


def test_forged_counter_backwards_rejected():
    w = ObservationWindow.fresh("cfg", ttl_s=60).ingest(obs(value=100, clock=1.0))
    with pytest.raises(ForgedCounterError):
        w.ingest(obs(value=99, clock=2.0))  # same kind AND source: forged


def test_monotonic_counters_cover_all_counter_kinds():
    for kind in MONOTONIC_KINDS:
        w = ObservationWindow.fresh("cfg", ttl_s=60).ingest(obs(kind=kind, value=100, clock=1.0))
        with pytest.raises(ForgedCounterError):
            w.ingest(obs(kind=kind, value=50, clock=2.0))
        # equal is fine — counters are non-decreasing, not strictly increasing
        w.ingest(obs(kind=kind, value=100, clock=2.0))


def test_gauge_kinds_may_move_freely():
    w = ObservationWindow.fresh("cfg", ttl_s=60).ingest(
        obs(kind="occupancy_tokens", value=900, clock=1.0))
    w.ingest(obs(kind="occupancy_tokens", value=100, clock=2.0))  # no raise


def test_config_digest_reset_breaks_continuity():
    w = ObservationWindow.fresh("cfg", ttl_s=60).ingest(obs(value=1000, clock=1.0))
    w2 = w.ingest(obs(value=5, clock=2.0, cfg="rotated"))  # small value after rotation: fine
    assert w2.config_digest == "rotated"
    # but within the NEW continuity the monotonic rule is live again
    with pytest.raises(ForgedCounterError):
        w2.ingest(obs(value=4, clock=3.0, cfg="rotated"))


def test_stale_observation_does_not_extend_continuity():
    w = ObservationWindow.fresh("cfg", ttl_s=60)
    w = w.ingest(obs(value=500, clock=1000.0))
    # observation far older than TTL relative to newest clock: continuity-inert
    w2 = w.ingest(obs(value=100, clock=1000.0 - 3600))
    assert w2 is w
    assert w2.last_values[("cache_read_tokens", "provider_usage_field")] == 500
    assert w2.last_clock == 1000.0


def test_estimate_with_new_digest_cannot_reset_continuity():
    w = ObservationWindow.fresh("cfg", ttl_s=60).ingest(obs(value=100, clock=1.0))
    # a labelled estimate carrying a rotated digest must not reset the window
    w2 = w.ingest(obs(value=5, clock=2.0, cfg="rotated", trust="estimate"))
    assert w2 is w
    assert w2.config_digest == "cfg"
    assert w2.last_values[("cache_read_tokens", "provider_usage_field")] == 100
    # estimate source is equally inert even under a non-estimate trust label
    w3 = w.ingest(obs(value=7, clock=2.0, cfg="rotated", source="estimate",
                      trust="host_reported"))
    assert w3 is w
    # a real rotation still resets — but only via an authoritative reading
    w4 = w.ingest(obs(value=5, clock=2.0, cfg="rotated"))
    assert w4.config_digest == "rotated"
    assert w4.last_values[("cache_read_tokens", "provider_usage_field")] == 5


def test_estimated_counter_value_never_rewrites_baseline():
    w = ObservationWindow.fresh("cfg", ttl_s=60).ingest(obs(value=100, clock=1.0))
    # an estimate far above the baseline must not advance it — and a lower
    # estimate must not trip the forged-counter check either
    assert w.ingest(obs(value=9999, clock=2.0, trust="estimate")) is w
    assert w.ingest(obs(value=1, clock=2.0, trust="estimate")) is w
    assert w.ingest(obs(value=50, clock=2.0, source="estimate",
                        trust="host_reported")) is w
    assert w.last_values[("cache_read_tokens", "provider_usage_field")] == 100
    # the true baseline still governs: a real decrease is forged
    with pytest.raises(ForgedCounterError):
        w.ingest(obs(value=80, clock=3.0))


def test_stale_replay_then_current_decrease_still_forged():
    w = ObservationWindow.fresh("cfg", ttl_s=60)
    w = w.ingest(obs(value=500, clock=1000.0))
    # replaying an old low reading must not lower the baseline it compares to
    w2 = w.ingest(obs(value=100, clock=1000.0 - 3600))
    assert w2 is w
    with pytest.raises(ForgedCounterError):
        w2.ingest(obs(value=400, clock=1001.0))  # 400 < true baseline 500
    # and a genuine advance still commits
    w3 = w2.ingest(obs(value=600, clock=1001.0))
    assert w3.last_values[("cache_read_tokens", "provider_usage_field")] == 600


def test_untrusted_never_mutates_window():
    w = ObservationWindow.fresh("cfg", ttl_s=60).ingest(obs(value=100, clock=1.0))
    # matching digest: a would-be forged counter and an older clock are ignored
    assert w.ingest(obs(value=99, clock=0.5, trust="untrusted")) == w
    # a different digest must not reset continuity either
    assert w.ingest(obs(value=5, clock=2.0, cfg="rotated", trust="untrusted")) == w
    # an untrusted observation without a value is equally absent
    assert w.ingest(obs(value=None, clock=2.0, trust="untrusted")) == w


def test_counter_baselines_are_per_source():
    w = ObservationWindow.fresh("cfg", ttl_s=60).ingest(obs(value=100, clock=1.0))
    # a different source's first reading establishes its own baseline — not forged
    w2 = w.ingest(obs(value=10, clock=2.0, source="host_counter", trust="host_reported"))
    assert w2.last_values[("cache_read_tokens", "host_counter")] == 10
    assert w2.last_values[("cache_read_tokens", "provider_usage_field")] == 100
    # within that source the monotonic rule applies
    with pytest.raises(ForgedCounterError):
        w2.ingest(obs(value=9, clock=3.0, source="host_counter", trust="host_reported"))


def test_interleaved_sources_keep_independent_baselines():
    w = ObservationWindow.fresh("cfg", ttl_s=60)
    w = w.ingest(obs(value=100, clock=1.0))                          # provider baseline 100
    w = w.ingest(obs(value=10, clock=2.0, source="host_counter"))     # host baseline 10
    w = w.ingest(obs(value=101, clock=3.0))                           # provider 101 ok
    w = w.ingest(obs(value=11, clock=4.0, source="host_counter"))     # host 11 ok
    with pytest.raises(ForgedCounterError):
        w.ingest(obs(value=100, clock=5.0))                           # provider 100 < 101
    with pytest.raises(ForgedCounterError):
        w.ingest(obs(value=9, clock=6.0, source="host_counter"))      # host 9 < 11


def test_observed_at_must_be_finite_number():
    for bad in ("1.0", float("nan"), float("inf"), float("-inf"), None, True):
        with pytest.raises(ObservationError):
            obs(clock=bad)  # type: ignore[arg-type]


def test_ttl_s_must_be_non_negative_integer():
    for bad in (-1, 1.5, "60", None, True):
        with pytest.raises(ObservationError):
            ObservationWindow.fresh("cfg", ttl_s=bad)  # type: ignore[arg-type]
    ObservationWindow.fresh("cfg", ttl_s=0)   # zero TTL is allowed
    ObservationWindow.fresh("cfg", ttl_s=60)
