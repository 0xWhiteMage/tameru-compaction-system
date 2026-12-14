"""Intent ledger (C08) — canonical state model + deterministic reducer."""
from __future__ import annotations

from .reducer import (
    EVIDENCE_GUARD_KINDS as EVIDENCE_GUARD_KINDS,
    MAX_CONFLICTS as MAX_CONFLICTS,
    MAX_OPS_PER_DELTA as MAX_OPS_PER_DELTA,
    OPS as OPS,
    Rejection as Rejection,
    TrustedContext as TrustedContext,
    apply as apply,
    fork as fork,
    materialise_handoff as materialise_handoff,
    merge as merge,
    record_conflict as record_conflict,
)
from .state import (
    STATE_KINDS as STATE_KINDS,
    STATUSES as STATUSES,
    TERMINAL_STATUSES as TERMINAL_STATUSES,
    Conflict as Conflict,
    HandoffCheckpoint as HandoffCheckpoint,
    IntentRecord as IntentRecord,
    IntentState as IntentState,
)
