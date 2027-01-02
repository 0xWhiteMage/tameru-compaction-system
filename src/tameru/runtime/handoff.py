"""Structured hand-off checkpoint, pending-effect revalidation and
receiver-continuation parity (C13, WP-P3-02).

``export_handoff_bundle`` wraps the WP-P1-05 manifest with pending-effect
and workspace-ref declarations bound by ``handoff_digest``.
``import_handoff_bundle`` re-validates integrity, workspace fan-out,
host capabilities, hysteresis and pending-effect receipts BEFORE the
five-check manifest import — an unknown pending effect blocks the whole
hand-off (never replayed, never imported). ``merge_handoff_lineage``
exposes the C08 deterministic lineage-union merge for cross-harness
continuation.
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Any

from ..foundation.digest import sha256_canonical
from ..intent.reducer import Rejection as _ReducerRejection
from ..intent.reducer import merge as _merge_states
from ..intent.state import IntentState
from ..model.records import AuthContext
from ..storage.port import Rejected
from .session import ContextSession, SessionDecision

EFFECT_STATUSES = ("completed", "aborted", "unknown")
RECEIPT_STATUSES = ("completed", "aborted")


@dataclass(frozen=True)
class PendingEffect:
    """One side effect the source harness may have performed but not yet
    confirmed — carried across the hand-off for receiver revalidation."""

    effect_id: str
    kind: str
    status: str = "unknown"
    target_record_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.effect_id, str) or not self.effect_id:
            raise ValueError("effect_id must be a non-empty string")
        if not isinstance(self.kind, str) or not self.kind:
            raise ValueError("kind must be a non-empty string")
        if self.status not in EFFECT_STATUSES:
            raise ValueError(f"unknown effect status: {self.status!r}")
        if self.target_record_id is not None \
                and not isinstance(self.target_record_id, str):
            raise ValueError("target_record_id must be a string or None")


@dataclass(frozen=True)
class EffectReceipt:
    """Host-minted confirmation that a pending effect reached a terminal
    observed state — a receipt NEVER reports ``unknown``."""

    effect_id: str
    observed_status: str
    host_confirmation_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.effect_id, str) or not self.effect_id:
            raise ValueError("effect_id must be a non-empty string")
        if not isinstance(self.host_confirmation_id, str) \
                or not self.host_confirmation_id:
            raise ValueError("host_confirmation_id must be a non-empty string")
        if self.observed_status not in RECEIPT_STATUSES:
            raise ValueError(
                f"unknown observed status: {self.observed_status!r}")


@dataclass(frozen=True)
class HandoffPolicy:
    """Receiver-side hand-off limits."""

    max_workspace_refs: int = 128
    min_handoff_interval_turns: int = 2

    def __post_init__(self) -> None:
        if self.max_workspace_refs < 1:
            raise ValueError("max_workspace_refs must be >= 1")
        if self.min_handoff_interval_turns < 0:
            raise ValueError("min_handoff_interval_turns must be >= 0")


@dataclass(frozen=True)
class HandoffDecision:
    """The total outcome of one hand-off attempt."""

    accepted: bool
    blocked_effects: tuple[str, ...]
    needs_clarification: bool
    reason: str
    session_decision: SessionDecision | None
    merged_lineage: tuple[str, ...]
    resolved_effects: tuple[tuple[str, str], ...] = ()


def export_handoff_bundle(
    session: ContextSession,
    auth_context: AuthContext,
    *,
    pending_effects: tuple[PendingEffect, ...] = (),
    workspace_refs: tuple[str, ...] = (),
) -> dict[str, Any] | Rejected:
    """Manifest bundle + pending effects + workspace refs, digest-bound.

    Storage-level ``Rejected`` passes through unchanged; caller errors
    (duplicate effect ids, non-string refs) raise ``ValueError``.
    """
    bundle = session.export_manifest(auth_context)
    if isinstance(bundle, Rejected):
        return bundle
    if not all(isinstance(ref, str) for ref in workspace_refs):
        raise ValueError("workspace_refs must be strings")
    seen: set[str] = set()
    for effect in pending_effects:
        if effect.effect_id in seen:
            raise ValueError(
                f"duplicate pending effect_id: {effect.effect_id!r}")
        seen.add(effect.effect_id)
    effects_list = [
        dataclasses.asdict(effect)
        for effect in sorted(pending_effects, key=lambda e: e.effect_id)
    ]
    refs_list = list(workspace_refs)
    digest = sha256_canonical({
        "manifest_integrity": bundle["integrity_digest"],
        "pending_effects": effects_list,
        "workspace_refs": refs_list,
    })
    return {
        **bundle,
        "pending_effects": effects_list,
        "workspace_refs": refs_list,
        "handoff_digest": digest,
    }


def _valid_effect_dicts(raw: list[Any]) -> bool:
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            return False
        effect_id = item.get("effect_id")
        if not isinstance(effect_id, str) or not effect_id:
            return False
        if effect_id in seen:
            return False
        seen.add(effect_id)
        if not isinstance(item.get("kind"), str) or not item["kind"]:
            return False
        if item.get("status") not in EFFECT_STATUSES:
            return False
        target = item.get("target_record_id")
        if target is not None and not isinstance(target, str):
            return False
    return True


def import_handoff_bundle(
    receiver: ContextSession,
    auth_context: AuthContext,
    bundle: dict[str, Any],
    *,
    host_capabilities: frozenset[str] = frozenset(),
    required_capabilities: frozenset[str] = frozenset(),
    effect_receipts: tuple[EffectReceipt, ...] = (),
    policy: HandoffPolicy | None = None,
    turns_since_last_handoff: int | None = None,
) -> HandoffDecision:
    """Fail-closed hand-off intake: integrity → fan-out → capabilities →
    hysteresis → pending-effect reconciliation → five-check import."""
    eff_policy = policy if policy is not None else HandoffPolicy()

    def fail(
        reason: str,
        *,
        decision: SessionDecision | None = None,
        blocked: tuple[str, ...] = (),
        needs_clarification: bool = False,
    ) -> HandoffDecision:
        return HandoffDecision(
            accepted=False, blocked_effects=blocked,
            needs_clarification=needs_clarification, reason=reason,
            session_decision=decision,
            merged_lineage=receiver.state().lineage)

    # 1. Integrity: digest-bound manifest + declared effects/refs.
    integrity = bundle.get("integrity_digest") if isinstance(bundle, dict) \
        else None
    effects_raw = bundle.get("pending_effects") \
        if isinstance(bundle, dict) else None
    refs_raw = bundle.get("workspace_refs") \
        if isinstance(bundle, dict) else None
    handoff_digest = bundle.get("handoff_digest") \
        if isinstance(bundle, dict) else None
    valid = (
        isinstance(integrity, str)
        and isinstance(handoff_digest, str)
        and isinstance(effects_raw, list)
        and _valid_effect_dicts(effects_raw)
        and isinstance(refs_raw, list)
        and all(isinstance(ref, str) for ref in refs_raw)
    )
    if valid:
        recomputed = sha256_canonical({
            "manifest_integrity": integrity,
            "pending_effects": effects_raw,
            "workspace_refs": refs_raw,
        })
        valid = recomputed == handoff_digest
    if not valid:
        return fail("handoff_integrity_failed")
    assert isinstance(effects_raw, list)
    assert isinstance(refs_raw, list)

    # 2. Bounded workspace-ref fan-out.
    if len(refs_raw) > eff_policy.max_workspace_refs:
        return fail("workspace_ref_fanout_exceeded")

    # 3. Host capability revalidation.
    if not required_capabilities <= host_capabilities:
        return fail("missing_host_capabilities")

    # 4. C10 hysteresis on hand-off frequency.
    if turns_since_last_handoff is not None \
            and turns_since_last_handoff < eff_policy.min_handoff_interval_turns:
        return fail("handoff_hysteresis_active")

    # 5. Pending-effect reconciliation — unknown effects, contradicting
    # duplicate receipts, and receipts contradicting claimed terminal
    # status block the whole hand-off; side effects are NEVER replayed.
    receipts: dict[str, EffectReceipt] = {}
    conflicting_receipts: set[str] = set()
    for receipt in effect_receipts:
        if not isinstance(receipt, EffectReceipt):
            continue
        prev = receipts.get(receipt.effect_id)
        if prev is not None and prev.observed_status != receipt.observed_status:
            conflicting_receipts.add(receipt.effect_id)
        else:
            receipts[receipt.effect_id] = receipt
    blocked: list[str] = []
    resolved: list[tuple[str, str]] = []
    for effect in effects_raw:
        effect_id = str(effect["effect_id"])
        status = str(effect["status"])
        if effect_id in conflicting_receipts:
            blocked.append(effect_id)
            continue
        eff_receipt = receipts.get(effect_id)
        if status in ("completed", "aborted"):
            if eff_receipt is not None and eff_receipt.observed_status != status:
                blocked.append(effect_id)
            else:
                resolved.append((effect_id, status))
            continue
        if eff_receipt is not None:
            resolved.append((effect_id, eff_receipt.observed_status))
        else:
            blocked.append(effect_id)
    if blocked:
        return fail(
            "unknown_pending_effect",
            blocked=tuple(blocked), needs_clarification=True)

    # 6. WP-P1-05 five-check manifest import — the workspace check is
    # receiver-bound inside import_manifest; no caller expectation exists.
    decision = receiver.import_manifest(auth_context, bundle)
    if not decision.committed:
        return fail("manifest_import_rejected", decision=decision)

    # 7. permission_ref never crosses: export strips it and the downgrade
    # marks imports observation_untrusted/derived — anything matching
    # that triple could only have arrived through this import.
    leaked = any(
        r.kind == "permission_ref" and r.current
        and r.authority == "observation_untrusted"
        and r.provenance == "derived"
        for r in receiver.state().records
    )
    if leaked:
        return fail("handoff_integrity_failed", decision=decision)

    # 8. Accepted.
    return HandoffDecision(
        accepted=True, blocked_effects=(), needs_clarification=False,
        reason="handoff_accepted", session_decision=decision,
        merged_lineage=receiver.state().lineage,
        resolved_effects=tuple(resolved))


def merge_handoff_lineage(
    left: IntentState,
    right: IntentState,
    *,
    branch: str = "main",
) -> IntentState:
    """Deterministic cross-harness lineage merge via C08 ``reducer.merge``.

    ``reducer.merge`` anchors on the TARGET state's branch and refuses
    same-branch merges; ``branch`` selects which operand is the target —
    the operand already on ``branch`` wins record conflicts, the other
    becomes the source whose lineage/delta-ids union in.
    """
    if left.branch == branch:
        target, source = left, right
    elif right.branch == branch:
        target, source = right, left
    else:
        raise ValueError(
            f"merge branch {branch!r} is neither operand's branch")
    result = _merge_states(target, source)
    if isinstance(result, _ReducerRejection):
        raise ValueError(f"{result.reason}: {result.detail}")
    return result
