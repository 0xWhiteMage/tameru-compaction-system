"""Compatibility shim — implementation lives in ``tameru.formats.junit_reports`` (strangler S4a).

Pure re-export preserving the pre-v2 flat import surface byte-for-byte.
"""

from .formats.junit_reports import (
    Callable as Callable,
    ReportSelection as ReportSelection,
    _Case as _Case,
    _Frame as _Frame,
    _HINT as _HINT,
    _NotJUnit as _NotJUnit,
    _QUIET_ATTRS as _QUIET_ATTRS,
    _cases as _cases,
    _drop_span as _drop_span,
    _tag_end as _tag_end,
    annotations as annotations,
    call_gap_marker as call_gap_marker,
    dataclass as dataclass,
    expat as expat,
    re as re,
    select_junit as select_junit,
)
