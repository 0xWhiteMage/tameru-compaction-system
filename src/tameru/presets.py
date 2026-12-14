"""Compatibility shim — the implementation lives in ``tameru.context_planner.v1.presets`` (strangler S2b).

Pure re-export preserving the pre-v2 flat import surface byte-for-byte.
"""

from .context_planner.v1.presets import (
    ALLOWED_OPTIONS as ALLOWED_OPTIONS,
    Any as Any,
    Mapping as Mapping,
    Path as Path,
    _PATH as _PATH,
    _cache as _cache,
    _load as _load,
    annotations as annotations,
    deepcopy as deepcopy,
    json as json,
    preset_names as preset_names,
    resolve_preset as resolve_preset,
)
