"""Canonical domain model (C06) — schemas, dataclasses, lattice, strict JSON.

The versioned contract surfaces every layer agrees on: checkpoints, state
deltas, receipts, evidence references, manifests, policy snapshots, auth
contexts, commit requests, deployment/vendor manifests. Everything here is
frozen data plus pure validation — no I/O, no clock, no host contact.
"""
from __future__ import annotations

from .authority import Authority as Authority, WIRE_NAMES as WIRE_NAMES
from .canonical import (
    CanonicalJSONError as CanonicalJSONError,
    reject_floats as reject_floats,
    strict_loads as strict_loads,
    validate_hashed_integers as validate_hashed_integers,
)
