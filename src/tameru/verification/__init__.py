"""Deterministic verifier kernel (C09) — prepare, verify, to_commit.

The transaction pipeline every state mutation must clear: a proposal is
prepared into canonical form, verified gate by gate (V0–V4 functional, V6+
security), and only then becomes a commit request. Pure computation — no
I/O, no clock, no randomness; identical inputs always yield identical
verdicts.
"""
from __future__ import annotations

from .kernel import (
    GateResult as GateResult,
    PreparedTransaction as PreparedTransaction,
    VerificationOutcome as VerificationOutcome,
    prepare as prepare,
    to_commit as to_commit,
    verify as verify,
)
