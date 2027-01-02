"""Architecture-aware capability profiles (WP-P0-06, KV08).

Per-(model, backend, template) cache geometry. The hard rule: conventional
KV-payload arithmetic applies ONLY to full attention (or the full-attention
layer portion of hybrid recurrent). Latent attention layout is
backend-defined — applying the generic formula there is FORBIDDEN, and
``unknown`` forces conservative full-uncached-cost accounting.
All arithmetic is integer-exact: no floats anywhere in cost geometry.
"""
from __future__ import annotations

from dataclasses import dataclass

ATTENTION_CLASSES = (
    "full_attention",
    "sliding_window",
    "hybrid_recurrent",
    "latent_attention",
    "unknown",
)


class LatentGeometryForbidden(TypeError):
    """KV08: the generic formula may not be applied to latent_attention."""


@dataclass(frozen=True)
class ArchitectureProfile:
    """Cache/resource geometry for one (model, backend, template) triple."""

    model_ref: str
    backend_ref: str
    template_ref: str
    attention_class: str  # one of ATTENTION_CLASSES
    layers_total: int
    layers_full_attention: int
    sliding_window_tokens: int
    kv_heads: int
    head_dim: int
    bits_key: int  # 4/8/16/32
    bits_value: int
    max_positions: int
    cache_block_size: int
    recurrent_state_bytes: int = 0  # fixed per sequence, hybrid_recurrent only
    config_digest: str = ""

    def __post_init__(self) -> None:
        if self.attention_class not in ATTENTION_CLASSES:
            raise ValueError(f"attention_class must be one of {ATTENTION_CLASSES}")
        # Geometry is integer-exact: counts are nonnegative ints (``bool``
        # is an int in Python but never a layer count), ``cache_block_size``
        # must be positive, and the full-attention portion cannot exceed
        # the total — a profile violating either produces nonsense or a
        # ZeroDivisionError downstream.
        for name in ("layers_total", "layers_full_attention",
                     "sliding_window_tokens", "kv_heads", "head_dim",
                     "bits_key", "bits_value", "max_positions",
                     "recurrent_state_bytes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) \
                    or value < 0:
                raise ValueError(f"{name} must be a nonnegative int")
        if isinstance(self.cache_block_size, bool) \
                or not isinstance(self.cache_block_size, int) \
                or self.cache_block_size < 1:
            raise ValueError("cache_block_size must be a positive int")
        if self.layers_full_attention > self.layers_total:
            raise ValueError(
                "layers_full_attention cannot exceed layers_total")


def full_attention_bytes_per_position(profile: ArchitectureProfile) -> int:
    """Bytes one position costs in one full-attention layer: integer-exact.

    positions x layers x kv_heads x (head_dim*bits_key + head_dim*bits_value)/8
    is the KV08 identity; this is the per-position per-layer kernel of it.
    """
    if profile.attention_class in ("latent_attention", "unknown"):
        raise LatentGeometryForbidden(
            f"generic KV formula forbidden for {profile.attention_class}"
        )
    for name in ("kv_heads", "head_dim", "bits_key", "bits_value"):
        if getattr(profile, name) <= 0:
            raise ValueError(f"incomplete full-attention geometry: {name} must be positive")
    bits = profile.head_dim * profile.bits_key + profile.head_dim * profile.bits_value
    if bits % 8 != 0:
        raise ValueError("head geometry must be byte-aligned")
    return profile.kv_heads * (bits // 8)


def kv_payload_bytes(positions: int, profile: ArchitectureProfile) -> int:
    """Cache payload in bytes for ``positions`` under KV08 discipline.

    * full_attention: positions scale every layer.
    * sliding_window: positions are capped at the window before scaling —
      the cache never holds more than the window per layer.
    * hybrid_recurrent: only the full-attention layers scale with positions;
      recurrent/conv state is a fixed per-sequence constant.
    * latent_attention: FORBIDDEN — layout is backend-defined (raises).
    * unknown: FORBIDDEN as well — callers must degrade conservatively
      upstream, never silently apply a guessed geometry.
    """
    if isinstance(positions, bool) or not isinstance(positions, int) or positions < 0:
        raise ValueError("positions must be a non-negative int")
    if profile.attention_class in ("latent_attention", "unknown"):
        raise LatentGeometryForbidden(
            f"generic KV formula forbidden for {profile.attention_class}"
        )
    if profile.attention_class == "full_attention":
        if profile.layers_full_attention <= 0:
            raise ValueError(
                "incomplete full-attention geometry: layers_full_attention must be positive"
            )
        per_pos = full_attention_bytes_per_position(profile)
        return positions * profile.layers_full_attention * per_pos
    if profile.attention_class == "sliding_window":
        if profile.layers_full_attention <= 0:
            raise ValueError(
                "incomplete sliding-window geometry: layers_full_attention must be positive"
            )
        if profile.sliding_window_tokens <= 0:
            raise ValueError(
                "incomplete sliding-window geometry: sliding_window_tokens must be positive"
            )
        per_pos = full_attention_bytes_per_position(profile)
        cap = min(positions, profile.sliding_window_tokens)
        return cap * profile.layers_full_attention * per_pos
    # hybrid_recurrent: full-attention portion scales, recurrent state fixed
    if profile.layers_full_attention < 0:
        raise ValueError(
            "incomplete hybrid_recurrent geometry: layers_full_attention must be nonnegative"
        )
    if profile.layers_full_attention == 0:
        if profile.recurrent_state_bytes <= 0:
            raise ValueError(
                "incomplete hybrid_recurrent geometry: recurrent_state_bytes must be positive"
            )
        return profile.recurrent_state_bytes
    per_pos = full_attention_bytes_per_position(profile)
    scaled = positions * profile.layers_full_attention * per_pos
    return scaled + profile.recurrent_state_bytes
