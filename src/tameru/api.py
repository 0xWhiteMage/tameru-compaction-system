"""Public v2 API facade (C14, WP-P1-05).

The in-process trust assumption, stated plainly: ``AuthContext`` and
``PolicySnapshot`` are constructed by the TRUSTED HOST from its own
metadata and passed into ``ContextSession``. There is no signed assertion
in-process — a client-supplied ``AuthContext`` is never accepted anywhere
in this surface (``IngestEvent.client_auth_context`` is refused outright).

Everything exported here is the stable public contract; internals live in
the layered packages and are not part of this surface.
"""
from __future__ import annotations

from .context_planner.v2 import (
    ConfigKey as ConfigKey,
    DIAGNOSTIC_ACTIONS as DIAGNOSTIC_ACTIONS,
    DiagnosticRule as DiagnosticRule,
    derive_diagnostics as derive_diagnostics,
    HeldOutValidationReport as HeldOutValidationReport,
    HostTransaction as HostTransaction,
    PassiveTimingStore as PassiveTimingStore,
    RegressionCandidate as RegressionCandidate,
    RemainingTurns as RemainingTurns,
    SPLIT_ROLES as SPLIT_ROLES,
    SplitProvenance as SplitProvenance,
    TIMING_OPERATIONS as TIMING_OPERATIONS,
    TimingPrior as TimingPrior,
    TimingSample as TimingSample,
    TimingSummary as TimingSummary,
    validate_on_held_out as validate_on_held_out,
)
from .core.tokenizer import DEFAULT_TOKENIZER as DEFAULT_TOKENIZER
from .core.tokenizer import TokenizerPort as TokenizerPort
from .foundation.state_registry import clear_all as _clear_all_state
from .model.authority import Authority as Authority
from .model.records import AuthContext as AuthContext
from .evidence.recall import (
    RecallRanking as RecallRanking,
    RecallSpan as RecallSpan,
    rank_spans as rank_spans,
)
from .runtime import (
    ContextSession as ContextSession,
    ContextToolHandler as ContextToolHandler,
    EffectReceipt as EffectReceipt,
    HandoffDecision as HandoffDecision,
    HandoffPolicy as HandoffPolicy,
    HostAdoptionReport as HostAdoptionReport,
    HostCapabilities as HostCapabilities,
    IngestEvent as IngestEvent,
    LIFECYCLE_EVENTS as LIFECYCLE_EVENTS,
    LifecycleAdapter as LifecycleAdapter,
    LifecycleEvent as LifecycleEvent,
    LifecycleGeneration as LifecycleGeneration,
    LifecycleOutcome as LifecycleOutcome,
    OBSERVATION_PROVENANCES as OBSERVATION_PROVENANCES,
    PendingEffect as PendingEffect,
    PinRequest as PinRequest,
    PolicySnapshot as PolicySnapshot,
    RecallHit as RecallHit,
    RecallOutcome as RecallOutcome,
    RuntimeTriple as RuntimeTriple,
    SessionDecision as SessionDecision,
    ToolBudget as ToolBudget,
    ToolRequest as ToolRequest,
    ToolResponse as ToolResponse,
    TrustedIngestMeta as TrustedIngestMeta,
    export_handoff_bundle as export_handoff_bundle,
    import_handoff_bundle as import_handoff_bundle,
    merge_handoff_lineage as merge_handoff_lineage,
)
from .runtime.fitter import (
    Fit as Fit,
    FitPolicy as FitPolicy,
    FitSession as FitSession,
    ToolResult as ToolResult,
)
from .storage.memory import MemoryStore as MemoryStore
from .storage.port import (
    BlobPolicy as BlobPolicy,
    BlobRef as BlobRef,
    Rejected as Rejected,
    ScopeKey as ScopeKey,
    StoragePort as StoragePort,
)

__all__ = [
    "AuthContext",
    "Authority",
    "BlobPolicy",
    "BlobRef",
    "ConfigKey",
    "ContextSession",
    "DIAGNOSTIC_ACTIONS",
    "DiagnosticRule",
    "ContextToolHandler",
    "DEFAULT_TOKENIZER",
    "EffectReceipt",
    "Fit",
    "FitPolicy",
    "FitSession",
    "HandoffDecision",
    "HandoffPolicy",
    "HeldOutValidationReport",
    "HostAdoptionReport",
    "HostCapabilities",
    "HostTransaction",
    "IngestEvent",
    "LIFECYCLE_EVENTS",
    "LifecycleAdapter",
    "LifecycleEvent",
    "LifecycleGeneration",
    "LifecycleOutcome",
    "MemoryStore",
    "OBSERVATION_PROVENANCES",
    "PassiveTimingStore",
    "PendingEffect",
    "PinRequest",
    "PolicySnapshot",
    "RecallHit",
    "RecallOutcome",
    "RecallRanking",
    "RecallSpan",
    "RegressionCandidate",
    "Rejected",
    "RemainingTurns",
    "RuntimeTriple",
    "SPLIT_ROLES",
    "ScopeKey",
    "SessionDecision",
    "SplitProvenance",
    "StoragePort",
    "TokenizerPort",
    "TIMING_OPERATIONS",
    "TimingPrior",
    "TimingSample",
    "TimingSummary",
    "ToolBudget",
    "ToolRequest",
    "ToolResponse",
    "ToolResult",
    "TrustedIngestMeta",
    "derive_diagnostics",
    "export_handoff_bundle",
    "import_handoff_bundle",
    "merge_handoff_lineage",
    "rank_spans",
    "reset_process_state",
    "validate_on_held_out",
]


def reset_process_state() -> int:
    """Clear every registered piece of engine process state (caches,
    memos). Returns the number of entries cleared."""
    return _clear_all_state()
