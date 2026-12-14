"""Typed evidence layer (C07, WP-P0-03): classification, references, closure.

Ships behind the opt-in ``TAMERU_TYPED_EVIDENCE`` flag until the WP-P0-09
ablation passes — the machinery is pure and additive regardless, but
pipeline integration must check the flag rather than import-time behaviour.
"""
from __future__ import annotations

import os

from .classify import CLASSES as CLASSES
from .classify import PRECEDENCE as PRECEDENCE
from .classify import LineDetectors as LineDetectors
from .classify import annotate_lines as annotate_lines
from .classify import classify_line as classify_line
from .closure import DEFAULT_BOUND as DEFAULT_BOUND
from .closure import DEFAULT_WORK_BOUND as DEFAULT_WORK_BOUND
from .closure import Overflow as Overflow
from .closure import closure as closure
from .references import AUTHORITIES as AUTHORITIES
from .references import EvidenceRef as EvidenceRef
from .references import ReferenceError as ReferenceError
from .references import digest_payload as digest_payload
from .references import make_ref as make_ref
from .reactivation import (
    EVENT_KINDS as EVENT_KINDS,
    MAX_FLIP_COUNT as MAX_FLIP_COUNT,
    MAX_REPAIR_WORK as MAX_REPAIR_WORK,
    CheckpointView as CheckpointView,
    ConflictProposal as ConflictProposal,
    ReactivationEvent as ReactivationEvent,
    RecordView as RecordView,
    RecoveryReadRequest as RecoveryReadRequest,
    RepairPlan as RepairPlan,
    evaluate as evaluate,
)

FLAG_ENV = "TAMERU_TYPED_EVIDENCE"


def typed_evidence_enabled(env: "object | None" = None) -> bool:
    """Opt-in gate: typed retention is inert unless explicitly enabled.

    Reads the process environment by default; tests pass a mapping. The
    flag is presence-of-truthy-value, matching the engine's other opt-ins.
    """
    source = env if env is not None else os.environ
    value = getattr(source, "get", lambda *_: None)(FLAG_ENV)
    return value not in (None, "", "0", "false", "False")
