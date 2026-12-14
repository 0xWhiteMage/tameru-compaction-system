"""Passive runtime timing observations (WP-P4-01, C10).

``PassiveTimingStore`` groups observed operation durations strictly by the
actual ``ConfigKey`` digest — provider, model, tokenizer, chat template and
engine version — with a bounded per-key ring buffer and a bounded LRU of
configurations. There are no per-model hand-tuned profiles: every summary
is either the deterministic cold-start ``TimingPrior`` (until
``min_samples`` observed samples arrive) or exact integer-microsecond
nearest-rank percentiles. Non-``observed`` provenance never enters the
statistics, ``authoritative`` is structurally impossible, and no clock is
read here — the host supplies ``duration_us``.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass

from ...foundation.digest import sha256_canonical

TIMING_OPERATIONS = (
    "compress",
    "verify",
    "render",
    "plan",
    "restore",
    "worker_roundtrip",
)

_SAMPLE_PROVENANCES = ("observed", "estimated", "unknown")


def _non_empty_str(value: object, name: str) -> None:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")


def _non_negative_int(value: object, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")


@dataclass(frozen=True)
class ConfigKey:
    """The actual runtime configuration a timing bucket is keyed by —
    digest-derived, never a hand-maintained per-model profile."""

    provider: str
    model_id: str
    tokenizer_id: str
    chat_template_id: str
    engine_version: str

    def __post_init__(self) -> None:
        for name in ("provider", "model_id", "tokenizer_id",
                     "chat_template_id", "engine_version"):
            _non_empty_str(getattr(self, name), name)

    def digest(self) -> str:
        return sha256_canonical({
            "provider": self.provider,
            "model_id": self.model_id,
            "tokenizer_id": self.tokenizer_id,
            "chat_template_id": self.chat_template_id,
            "engine_version": self.engine_version,
        })


@dataclass(frozen=True)
class TimingPrior:
    """The deterministic cold-start estimate used until enough observed
    samples exist — a floor, never a fabricated measurement."""

    cold_start_us: int = 5_000
    min_samples: int = 5

    def __post_init__(self) -> None:
        _non_negative_int(self.cold_start_us, "cold_start_us")
        if not isinstance(self.min_samples, int) \
                or isinstance(self.min_samples, bool) \
                or self.min_samples < 1:
            raise ValueError("min_samples must be an integer >= 1")


@dataclass(frozen=True)
class TimingSample:
    """One host-observed operation duration in integer microseconds."""

    operation: str
    duration_us: int
    input_bytes: int = 0
    provenance: str = "observed"

    def __post_init__(self) -> None:
        if self.operation not in TIMING_OPERATIONS:
            raise ValueError(f"unknown timing operation: {self.operation!r}")
        _non_negative_int(self.duration_us, "duration_us")
        _non_negative_int(self.input_bytes, "input_bytes")
        if self.provenance not in _SAMPLE_PROVENANCES:
            raise ValueError(f"unknown provenance: {self.provenance!r}")


@dataclass(frozen=True)
class TimingSummary:
    """A content-free timing rollup. ``authoritative`` can never be True:
    observations inform scheduling only and cannot establish semantic
    fidelity or override the C09/C10 hard gates."""

    config_digest: str
    operation: str
    sample_count: int
    using_prior: bool
    p50_us: int
    p95_us: int
    max_us: int
    authoritative: bool = False

    def __post_init__(self) -> None:
        _non_empty_str(self.config_digest, "config_digest")
        if self.operation not in TIMING_OPERATIONS:
            raise ValueError(f"unknown timing operation: {self.operation!r}")
        if not isinstance(self.sample_count, int) \
                or isinstance(self.sample_count, bool) \
                or self.sample_count < 0:
            raise ValueError("sample_count must be a non-negative integer")
        if not isinstance(self.using_prior, bool):
            raise ValueError("using_prior must be a bool")
        for name in ("p50_us", "p95_us", "max_us"):
            _non_negative_int(getattr(self, name), name)
        if self.authoritative is not False:
            raise ValueError(
                "timing observations are strictly non-authoritative")

    def to_dict(self) -> dict[str, object]:
        return {
            "config_digest": self.config_digest,
            "operation": self.operation,
            "sample_count": self.sample_count,
            "using_prior": self.using_prior,
            "p50_us": self.p50_us,
            "p95_us": self.p95_us,
            "max_us": self.max_us,
            "authoritative": self.authoritative,
        }


class PassiveTimingStore:
    """Bounded, config-keyed store of observed operation durations.

    Samples are grouped by ``ConfigKey.digest()``; each operation keeps a
    ring of at most ``max_samples_per_key`` durations and at most
    ``max_configs`` configurations are retained (LRU eviction). Only
    ``provenance == "observed"`` samples are recorded.
    """

    def __init__(
        self,
        *,
        prior: TimingPrior | None = None,
        max_samples_per_key: int = 128,
        max_configs: int = 32,
    ) -> None:
        for name, value in (("max_samples_per_key", max_samples_per_key),
                            ("max_configs", max_configs)):
            if not isinstance(value, int) or isinstance(value, bool) \
                    or value < 1:
                raise ValueError(f"{name} must be an integer >= 1")
        self._prior = prior if prior is not None else TimingPrior()
        self._max_samples = max_samples_per_key
        self._max_configs = max_configs
        self._buckets: "OrderedDict[str, dict[str, deque[int]]]" = OrderedDict()

    @property
    def tracked_configs(self) -> int:
        return len(self._buckets)

    def record(self, config: ConfigKey, sample: TimingSample) -> bool:
        """Store one observed sample; returns False for non-observed
        provenance so estimates never pollute real statistics."""
        if not isinstance(config, ConfigKey):
            raise ValueError("config must be a ConfigKey")
        if not isinstance(sample, TimingSample):
            raise ValueError("sample must be a TimingSample")
        if sample.provenance != "observed":
            return False
        digest = config.digest()
        bucket = self._buckets.get(digest)
        if bucket is None:
            bucket = {}
            self._buckets[digest] = bucket
        else:
            self._buckets.move_to_end(digest)
        ring = bucket.get(sample.operation)
        if ring is None:
            ring = deque(maxlen=self._max_samples)
            bucket[sample.operation] = ring
        ring.append(sample.duration_us)
        while len(self._buckets) > self._max_configs:
            self._buckets.popitem(last=False)
        return True

    def reset_config(self, config: ConfigKey) -> int:
        """Drop every stored sample for ``config``; returns the count."""
        if not isinstance(config, ConfigKey):
            raise ValueError("config must be a ConfigKey")
        bucket = self._buckets.pop(config.digest(), None)
        if bucket is None:
            return 0
        return sum(len(ring) for ring in bucket.values())

    def on_config_change(
        self, old_config: ConfigKey, new_config: ConfigKey
    ) -> int:
        """Reset on change: clears the outgoing config's samples AND any
        stale samples the incoming config may still hold, so
        ``summarize(new_config, op)`` starts from the cold-start prior.
        Returns the total number of samples cleared."""
        cleared = self.reset_config(old_config)
        if new_config.digest() != old_config.digest():
            cleared += self.reset_config(new_config)
        return cleared

    def reset_all(self) -> int:
        """Clear every stored observation; returns the sample count."""
        cleared = sum(
            len(ring) for bucket in self._buckets.values()
            for ring in bucket.values())
        self._buckets.clear()
        return cleared

    def summarize(self, config: ConfigKey, operation: str) -> TimingSummary:
        """Roll up one operation's durations for ``config``.

        Below ``prior.min_samples`` observed samples the deterministic
        cold-start prior is reported (``using_prior=True``) with the
        observed max when any samples exist. At or above the threshold,
        exact integer nearest-rank percentiles are computed — no floats,
        no interpolation, ``p50_us <= p95_us <= max_us`` always.
        """
        if not isinstance(config, ConfigKey):
            raise ValueError("config must be a ConfigKey")
        if operation not in TIMING_OPERATIONS:
            raise ValueError(f"unknown timing operation: {operation!r}")
        digest = config.digest()
        bucket = self._buckets.get(digest)
        ring = bucket.get(operation) if bucket is not None else None
        samples = sorted(ring) if ring is not None else []
        count = len(samples)
        if count < self._prior.min_samples:
            return TimingSummary(
                config_digest=digest,
                operation=operation,
                sample_count=count,
                using_prior=True,
                p50_us=self._prior.cold_start_us,
                p95_us=self._prior.cold_start_us,
                max_us=samples[-1] if samples else self._prior.cold_start_us,
                authoritative=False)
        n = count

        def _nearest_rank(pct: int) -> int:
            # ceil(n * pct / 100) - 1, clamped at 0: integer-exact.
            return max(0, (n * pct + 99) // 100 - 1)

        return TimingSummary(
            config_digest=digest,
            operation=operation,
            sample_count=count,
            using_prior=False,
            p50_us=samples[_nearest_rank(50)],
            p95_us=samples[_nearest_rank(95)],
            max_us=samples[-1],
            authoritative=False)
