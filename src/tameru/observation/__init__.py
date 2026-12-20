"""ObservationPort (WP-P0-08): validated scalar telemetry, unknown first-class.

One observation is one scalar about cache state, tokens, timing, memory or
geometry, with explicit provenance. The core disciplines, all enforced at
construction:

* missing telemetry is ABSENCE — never a fabricated zero;
* ``untrusted`` observations cannot establish cache hits and must be
  treated as absent downstream (TSB-17);
* units are closed and required whenever a value is present — a unit
  mismatch is a validation failure, not a conversion opportunity;
* monotonic ordering is validated per (kind, source, scope): a counter that
  runs backwards is forged or broken and rejected outright;
* TTL staleness wins over timestamps on disagreement;
* any ``config_digest`` change resets monotonic continuity — counters from
  a different configuration are incomparable by definition.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import isfinite

KINDS = (
    "cache_read_tokens", "cache_write_tokens", "cache_block_size", "cache_ttl_s",
    "prompt_tokens", "completion_tokens", "latency_us", "ttft_us", "decode_tps",
    "occupancy_tokens", "resident_bytes", "logical_bytes",
    "attention_read_bytes", "recurrent_state_bytes", "prefill_us", "concurrency",
)
TRUSTS = ("verified", "host_reported", "estimate", "untrusted")
SOURCES = ("provider_usage_field", "host_counter", "backend_query", "estimate")
UNITS = ("tokens", "bytes", "us", "tps", "count", "s")

# kind -> the only legal unit. Closed table: adding a kind means extending
# this table deliberately, never inferring.
KIND_UNITS: dict[str, str] = {
    "cache_read_tokens": "tokens",
    "cache_write_tokens": "tokens",
    "cache_block_size": "tokens",
    "cache_ttl_s": "s",
    "prompt_tokens": "tokens",
    "completion_tokens": "tokens",
    "latency_us": "us",
    "ttft_us": "us",
    "decode_tps": "tps",
    "occupancy_tokens": "tokens",
    "resident_bytes": "bytes",
    "logical_bytes": "bytes",
    "attention_read_bytes": "bytes",
    "recurrent_state_bytes": "bytes",
    "prefill_us": "us",
    "concurrency": "count",
}

# Kinds whose values are cumulative counters — monotonic non-decreasing
# within one (source, config) continuity. Rates and gauges are exempt.
MONOTONIC_KINDS = frozenset({
    "cache_read_tokens", "cache_write_tokens", "prompt_tokens", "completion_tokens",
})


class ObservationError(ValueError):
    """Validation failure: unit mismatch, negative value, bad enums."""


class ForgedCounterError(ObservationError):
    """A monotonic counter ran backwards within one config continuity."""


@dataclass(frozen=True)
class Observation:
    """One validated scalar. ``value=None`` IS the unknown representation."""

    kind: str
    source: str
    trust: str
    observed_at: float  # monotonic clock, never hashed
    config_digest: str
    value: int | None = None
    unit: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ObservationError(f"unknown kind: {self.kind}")
        if self.source not in SOURCES:
            raise ObservationError(f"unknown source: {self.source}")
        if self.trust not in TRUSTS:
            raise ObservationError(f"unknown trust: {self.trust}")
        if self.value is not None:
            if (not isinstance(self.value, int)
                    or isinstance(self.value, bool)
                    or self.value < 0):
                raise ObservationError("value must be a non-negative integer")
            expected = KIND_UNITS[self.kind]
            if self.unit != expected:
                raise ObservationError(
                    f"unit mismatch for {self.kind}: need {expected}, got {self.unit}"
                )
        if self.source == "estimate" and self.trust == "verified":
            raise ObservationError("estimate source is never verified trust")
        if (not isinstance(self.observed_at, (int, float))
                or isinstance(self.observed_at, bool)
                or not isfinite(self.observed_at)):
            raise ObservationError("observed_at must be a finite number")
        if (not isinstance(self.config_digest, str)
                or not self.config_digest
                or len(self.config_digest) > 128
                or not self.config_digest.isprintable()
                or any(c.isspace() for c in self.config_digest)):
            raise ObservationError(
                "config_digest must be a non-empty bounded identifier")

    @property
    def is_known(self) -> bool:
        """First-class unknown: absent value or untrusted provenance."""
        return self.value is not None and self.trust != "untrusted"


@dataclass(frozen=True)
class ObservationWindow:
    """A continuity-scoped sequence enforcing monotonic counters and TTL.

    The window is keyed to one config_digest; feeding an observation whose
    digest differs RESETS continuity rather than comparing incomparable
    counters.
    """

    config_digest: str
    ttl_s: int
    last_values: dict[tuple[str, str], int]  # (kind, source) -> last counter value
    last_clock: float

    def __post_init__(self) -> None:
        if (not isinstance(self.ttl_s, int)
                or isinstance(self.ttl_s, bool)
                or self.ttl_s < 0):
            raise ObservationError("ttl_s must be a non-negative integer")
        if (not isinstance(self.config_digest, str)
                or not self.config_digest
                or len(self.config_digest) > 128
                or not self.config_digest.isprintable()
                or any(c.isspace() for c in self.config_digest)):
            raise ObservationError(
                "config_digest must be a non-empty bounded identifier")
        if (not isinstance(self.last_clock, (int, float))
                or isinstance(self.last_clock, bool)
                or not isfinite(self.last_clock)):
            raise ObservationError("last_clock must be a finite number")
        if not isinstance(self.last_values, dict):
            raise ObservationError("last_values must be a dict")
        for value in self.last_values.values():
            if (not isinstance(value, int)
                    or isinstance(value, bool)
                    or value < 0):
                raise ObservationError(
                    "last_values values must be non-negative integers")

    @staticmethod
    def fresh(config_digest: str, ttl_s: int) -> "ObservationWindow":
        return ObservationWindow(config_digest=config_digest, ttl_s=ttl_s,
                                 last_values={}, last_clock=0.0)

    def ingest(self, obs: Observation) -> "ObservationWindow":
        """Validate and fold one observation, returning the new window state.

        Raises ForgedCounterError when a monotonic kind decreases within
        continuity. TTL: an observation older than ttl_s relative to the
        window's newest clock is stale. ``untrusted`` telemetry is absent
        (TSB-17), and estimated or stale telemetry is continuity-inert:
        neither may create, reset or rewrite monotonic baselines nor move
        the freshness clock — only a fresh observation from an actual
        counter source establishes or advances continuity.
        """
        if obs.trust == "untrusted":
            return self
        authoritative = obs.source != "estimate" and obs.trust != "estimate"
        stale = obs.observed_at < self.last_clock - self.ttl_s
        if not authoritative or stale:
            return self
        if obs.config_digest != self.config_digest:
            # config reset: incomparable counters — new continuity, no comparison
            return ObservationWindow(
                config_digest=obs.config_digest, ttl_s=self.ttl_s,
                last_values={(obs.kind, obs.source): obs.value}
                if obs.value is not None and obs.kind in MONOTONIC_KINDS else {},
                last_clock=obs.observed_at,
            )
        new_values = dict(self.last_values)
        if obs.kind in MONOTONIC_KINDS and obs.value is not None:
            key = (obs.kind, obs.source)
            previous = self.last_values.get(key)
            if previous is not None and obs.value < previous:
                raise ForgedCounterError(
                    f"{obs.kind} counter from {obs.source} ran backwards: "
                    f"{previous} -> {obs.value}"
                )
            new_values[key] = obs.value
        return ObservationWindow(
            config_digest=self.config_digest, ttl_s=self.ttl_s,
            last_values=new_values,
            last_clock=max(self.last_clock, obs.observed_at),
        )
