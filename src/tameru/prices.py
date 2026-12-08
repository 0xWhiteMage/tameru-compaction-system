"""Compatibility shim — the implementation lives in ``tameru.context_planner.v1.prices`` (strangler S2b).

Pure re-export preserving the pre-v2 flat import surface byte-for-byte.
"""

from .context_planner.v1.prices import (
    Any as Any,
    Path as Path,
    PriceProfile as PriceProfile,
    Tier as Tier,
    _PATH as _PATH,
    _build as _build,
    _cache as _cache,
    annotations as annotations,
    dataclass as dataclass,
    field as field,
    implied_later_requests as implied_later_requests,
    isfinite as isfinite,
    json as json,
    load_profiles as load_profiles,
    profile as profile,
    profile_names as profile_names,
    required_share as required_share,
)
