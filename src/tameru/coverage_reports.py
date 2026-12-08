"""Compatibility shim — implementation lives in ``tameru.formats.coverage_reports`` (strangler S4a).

Pure re-export preserving the pre-v2 flat import surface byte-for-byte.
"""

from .formats.coverage_reports import (
    ReportSelection as ReportSelection,
    _fully_covered as _fully_covered,
    _positive as _positive,
    _records as _records,
    _uint as _uint,
    annotations as annotations,
    call_gap_marker as call_gap_marker,
    select_lcov as select_lcov,
)
