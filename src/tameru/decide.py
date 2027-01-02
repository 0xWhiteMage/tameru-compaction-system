"""Compatibility shim — the implementation lives in ``tameru.context_planner.v1.decide`` (strangler S2b).

Pure re-export preserving the pre-v2 flat import surface byte-for-byte.
"""

from .context_planner.v1.decide import (
    Any as Any,
    DSH_POLICY as DSH_POLICY,
    Decision as Decision,
    EVPolicy as EVPolicy,
    ForcedAlternative as ForcedAlternative,
    HERMES_POLICY as HERMES_POLICY,
    Mapping as Mapping,
    Policy as Policy,
    REASONS as REASONS,
    _EV_STRENGTHS as _EV_STRENGTHS,
    _RISK_ORDER as _RISK_ORDER,
    _ev_basis as _ev_basis,
    _original_fingerprints as _original_fingerprints,
    annotations as annotations,
    dataclass as dataclass,
    decide as decide,
    ev_terms as ev_terms,
    expected_value as expected_value,
    isfinite as isfinite,
    surviving_fingerprints as surviving_fingerprints,
)
