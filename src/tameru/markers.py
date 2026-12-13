"""Compatibility shim — the marker catalogue moved to ``tameru.trust.markers``
in the strangler decomposition (S2). This module re-exports the exact
pre-move surface, including the incidental ``re`` module attribute."""
import re as re  # noqa: F401 — surface re-export

from .trust.markers import (
    ENGINE_MARKERS as ENGINE_MARKERS,
    GAP_KINDS as GAP_KINDS,
    JSON_CRUSH_FRAGMENTS as JSON_CRUSH_FRAGMENTS,
    PREFIX_MARKERS as PREFIX_MARKERS,
    REDACTED_MARKER as REDACTED_MARKER,
    marker_name as marker_name,
)
