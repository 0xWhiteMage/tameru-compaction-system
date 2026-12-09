"""Compatibility shim — the implementation lives in ``tameru.context_planner.v1.calibration`` (strangler S2b).

Pure re-export preserving the pre-v2 flat import surface byte-for-byte.
"""

from .context_planner.v1.calibration import (
    Any as Any,
    Calibration as Calibration,
    Mapping as Mapping,
    Path as Path,
    STYLES as STYLES,
    Stratum as Stratum,
    _PATH as _PATH,
    _betacf as _betacf,
    _cache as _cache,
    _parse as _parse,
    annotations as annotations,
    beta_cdf as beta_cdf,
    beta_ppf as beta_ppf,
    bisect as bisect,
    dataclass as dataclass,
    json as json,
    load as load,
    math as math,
    p_hat as p_hat,
    stratum_key as stratum_key,
)
