"""Compatibility shim — the implementation lives in ``tameru.context_planner.v1.loss`` (strangler S2b).

Pure re-export preserving the pre-v2 flat import surface byte-for-byte.
"""

from .context_planner.v1.loss import (
    Any as Any,
    LossProfile as LossProfile,
    Path as Path,
    _PATH as _PATH,
    _VALUE_FIELDS as _VALUE_FIELDS,
    _build as _build,
    _cache as _cache,
    _number as _number,
    annotations as annotations,
    dataclass as dataclass,
    field as field,
    isfinite as isfinite,
    json as json,
    load_profiles as load_profiles,
    profile as profile,
    profile_names as profile_names,
)
