"""Deterministic verifier kernel (C09) — prepare, verify, to_commit.

The transaction pipeline every state mutation must clear: a proposal is
prepared into canonical form, verified gate by gate (V0–V4 functional, V5
bounded-semantic hook, V6–V10 service-held security), and only then becomes
a commit request. Verdicts are pure and deterministic — identical inputs
yield identical outcomes. The V5 hook alone is wall-clock bounded through
a daemon-thread runner (see ``gates._call_hook``): timing affects when a
verdict arrives, never what the verdict is.
"""
from __future__ import annotations

from .gates import (
    GATE_CLASSIFICATION as GATE_CLASSIFICATION,
    DisclosureCheck as DisclosureCheck,
    GateSpec as GateSpec,
    ProvenanceCheck as ProvenanceCheck,
    ResourceBudget as ResourceBudget,
    ResourceUsage as ResourceUsage,
    V5Budget as V5Budget,
    V5Hook as V5Hook,
    V5Response as V5Response,
    is_security_gate as is_security_gate,
    service_held_gates as service_held_gates,
)
from .kernel import (
    GateResult as GateResult,
    PreparedTransaction as PreparedTransaction,
    VerificationOutcome as VerificationOutcome,
    build_receipt as build_receipt,
    prepare as prepare,
    to_commit as to_commit,
    verify as verify,
)
