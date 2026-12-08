"""Compatibility shim: gap-marker helpers moved to tameru.foundation.gap_kind.

Incidental module attributes are part of the importable surface the strangler
contract freezes; the shim keeps them until the compat layer is retired at S1.9.
"""

import functools as functools  # noqa: F401 — surface re-export
import inspect as inspect  # noqa: F401 — surface re-export

from .foundation.gap_kind import (
    _accepts_kind_cached as _accepts_kind_cached,
    call_gap_marker as call_gap_marker,
    gap_accepts_kind as gap_accepts_kind,
)
