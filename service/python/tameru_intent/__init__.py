"""C17 optional intent extractor — candidate ``StateDelta`` proposals.

Pure stdlib, disabled by default, bounded I/O. Output is always
``authority: "assistant"`` wire deltas — the engine maps that to
``model_proposal`` provenance — so extracted intents are *candidates*
the host may submit through the normal ingest path; they are never
auto-applied and never carry host authority.
"""
from .extract import extract_candidates, enabled

__all__ = ["enabled", "extract_candidates"]
