"""Pure integer cost model (WP-P0-06): micro-token-equivalent accounting.

Every quantity is priced in one unit — the micro-token-equivalent (µtok) —
so cloud-cached reads, local compute streams and memory pressure compare on
a single axis. Integer arithmetic only: costs feed the C09 verifier and
must never carry floating-point nondeterminism. Profile values are
deployment calibration; the structural invariants are the contract:

* cached reads are cheaper than recompute in ``cloud_cached`` deployments
  (the entire economic premise of cache-aware planning),
* memory-constrained profiles charge for resident payload,
* unknown cache state prices as uncached (conservative degradation, ADT03).
"""
from __future__ import annotations

from dataclasses import dataclass

MICRO = 1_000_000  # one token-equivalent in micro units


@dataclass(frozen=True)
class CostProfile:
    """Per-token µtok prices for one deployment shape."""

    name: str
    uncached_token: int      # process one token with no cache reuse
    cached_read_token: int   # re-read one token from a verified cache prefix
    suffix_rebuild_token: int  # reconstruct one token of suffix after an edit
    resident_byte_per_block: int = 0  # memory-pressure price per resident byte-block
    byte_block: int = 1 << 20  # the byte granularity memory is priced at

    def __post_init__(self) -> None:
        # Integer-exact contract: prices are ints, never bools (``True`` is
        # an int) and never negative; ``byte_block`` additionally must be
        # positive — ``memory_cost`` divides by it.
        for name in ("uncached_token", "cached_read_token",
                     "suffix_rebuild_token", "resident_byte_per_block"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) \
                    or value < 0:
                raise ValueError(f"{name} must be a nonnegative int")
        if isinstance(self.byte_block, bool) \
                or not isinstance(self.byte_block, int) \
                or self.byte_block < 1:
            raise ValueError("byte_block must be a positive int")

    def uncached_cost(self, tokens: int) -> int:
        return tokens * self.uncached_token

    def cached_cost(self, tokens: int) -> int:
        return tokens * self.cached_read_token

    def suffix_cost(self, tokens: int) -> int:
        return tokens * self.suffix_rebuild_token

    def memory_cost(self, payload_bytes: int) -> int:
        if self.resident_byte_per_block == 0:
            return 0
        blocks = -(-payload_bytes // self.byte_block)  # ceiling division
        return blocks * self.resident_byte_per_block


# The four canonical shapes. Values are structural defaults — deployments
# re-calibrate through policy snapshots, never by editing this module.
CLOUD_CACHED = CostProfile(
    name="cloud_cached",
    uncached_token=MICRO,          # full price per processed token
    cached_read_token=MICRO // 10,  # cached reads ~10% of full price
    suffix_rebuild_token=MICRO,     # suffix rebuild is full processing
    resident_byte_per_block=0,      # memory not scarce in cloud shape
)
LOCAL_SINGLE_STREAM = CostProfile(
    name="local_single_stream",
    uncached_token=MICRO,
    cached_read_token=MICRO // 2,   # re-read still costs compute locally
    suffix_rebuild_token=MICRO,
)
LOCAL_CONCURRENT = CostProfile(
    name="local_concurrent",
    uncached_token=MICRO,
    cached_read_token=MICRO // 2,
    suffix_rebuild_token=MICRO + MICRO // 4,  # contention penalty on rebuild
)
MEMORY_CONSTRAINED = CostProfile(
    name="memory_constrained",
    uncached_token=MICRO,
    cached_read_token=MICRO // 2,
    suffix_rebuild_token=MICRO,
    resident_byte_per_block=MICRO // 100,  # resident payload is priced
)

PROFILES = {p.name: p for p in (
    CLOUD_CACHED, LOCAL_SINGLE_STREAM, LOCAL_CONCURRENT, MEMORY_CONSTRAINED,
)}


def transaction_cost(
    *,
    profile: CostProfile,
    reused_tokens: int,
    reprocessed_tokens: int,
    suffix_rebuilt_tokens: int,
    resident_payload_bytes: int = 0,
    cache_state: str = "warm",
) -> int:
    """One joint transaction's cost in µtok (ADT02 discipline).

    Only verified ``"warm"`` and ``"partial"`` cache states earn reuse
    credit. Every other state — including ``"unknown"``, ``"cold"``,
    unrecognized, or empty values — prices all reused tokens as uncached:
    reuse is never silently free. The suffix reconstruction charge applies
    once — callers pass the deduplicated joint suffix total, never
    per-candidate.
    """
    if cache_state not in ("warm", "partial"):
        reused = 0
        reprocessed = reprocessed_tokens + reused_tokens
    else:
        reused = reused_tokens
        reprocessed = reprocessed_tokens
    total = (
        profile.cached_cost(reused)
        + profile.uncached_cost(reprocessed)
        + profile.suffix_cost(suffix_rebuilt_tokens)
        + profile.memory_cost(resident_payload_bytes)
    )
    return total
