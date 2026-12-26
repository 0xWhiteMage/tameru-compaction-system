"""WP-P3-02 tests: structured hand-off checkpoint, pending-effect
revalidation and receiver-continuation parity (C13).

``export_handoff_bundle`` binds pending effects and workspace refs to the
manifest integrity digest; ``import_handoff_bundle`` re-validates
integrity, fan-out, capabilities, hysteresis and pending-effect receipts
before the five-check manifest import — unknown pending effects block
the whole hand-off and escalate to clarification, never replayed.

Receivers share the source's ``MemoryStore`` (blob refs must resolve)
and are synced to the source's committed head — the state a real
receiver reaches after journal catch-up on the same scope.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

import tameru.api as api
from tameru.api import (
    AuthContext,
    ContextSession,
    EffectReceipt,
    HandoffPolicy,
    IngestEvent,
    MemoryStore,
    PendingEffect,
    PolicySnapshot,
    StoragePort,
    TrustedIngestMeta,
    export_handoff_bundle,
    import_handoff_bundle,
    merge_handoff_lineage,
)
from tameru.foundation.digest import sha256_canonical
from tameru.intent.reducer import fork as reducer_fork
from tameru.intent.state import IntentRecord, IntentState
from tameru.model.authority import Authority as AuthEnum
from tameru.runtime.session import SessionDecision
from tameru.storage.port import STORAGE_RIGHTS
from support.auth import mint_auth


def _auth(
    principal: str = "alice",
    rights: object = STORAGE_RIGHTS,
    branch: str = "main",
    tenant: str | None = None,
    epoch: int = 1,
) -> AuthContext:
    return mint_auth(principal, rights, branch=branch, tenant=tenant, epoch=epoch)  # type: ignore[arg-type]


def _policy(**kw: object) -> PolicySnapshot:
    base: dict[str, object] = {
        "strategy": "extract", "budget_tokens": 200_000, "pin_count": 0}
    base.update(kw)
    return PolicySnapshot(**base)  # type: ignore[arg-type]


def _meta(
    authority: AuthEnum = AuthEnum.USER,
    branch: str = "main",
    **kw: object,
) -> TrustedIngestMeta:
    base: dict[str, object] = {"source_authority": authority, "branch": branch}
    base.update(kw)
    return TrustedIngestMeta(**base)  # type: ignore[arg-type]


def _ev(event_id: str, text: str, **kw: object) -> IngestEvent:
    base: dict[str, object] = {
        "event_id": event_id, "role": "user", "text": text}
    base.update(kw)
    return IngestEvent(**base)  # type: ignore[arg-type]


def _session(
    store: StoragePort | None = None,
    auth: AuthContext | None = None,
    policy: PolicySnapshot | None = None,
    **kw: object,
) -> ContextSession:
    kw.setdefault("session_id", "sess-handoff")
    return ContextSession(
        store if store is not None else MemoryStore(),
        auth if auth is not None else _auth(),
        policy if policy is not None else _policy(), **kw)  # type: ignore[arg-type]


def _ingest(
    s: ContextSession, event_id: str, text: str, **kw: object
) -> SessionDecision:
    return s.ingest(_ev(event_id, text, **kw), _meta(), auth_context=_auth())


def _synced_receiver(donor: ContextSession, store: MemoryStore) -> ContextSession:
    """A fresh session on the same store with ``donor``'s committed head —
    the state a real receiver reaches after journal catch-up."""
    rcv = _session(store=store)
    rcv._head = donor._head  # type: ignore[attr-defined]
    rcv._commit_revision = donor._commit_revision  # type: ignore[attr-defined]
    return rcv


def _bundle_payload(bundle: dict) -> dict:
    return {
        "manifest": bundle["manifest"], "records": bundle["records"],
        "refs": bundle["refs"], "lineage": bundle["lineage"],
        "parents": bundle["parents"],
        "workspace_fingerprint": bundle["workspace_fingerprint"],
        "source_tenant": bundle["source_tenant"],
        "source_branch": bundle["source_branch"],
    }


def _redigest_manifest(bundle: dict) -> None:
    bundle["integrity_digest"] = sha256_canonical(_bundle_payload(bundle))


def _redigest_handoff(bundle: dict) -> None:
    bundle["handoff_digest"] = sha256_canonical({
        "manifest_integrity": bundle["integrity_digest"],
        "pending_effects": bundle["pending_effects"],
        "workspace_refs": bundle["workspace_refs"],
    })


def _pinned_record(record_id: str) -> dict:
    return {
        "record_id": record_id, "kind": "task", "status": "active",
        "authority": "user", "payload_digest": "0" * 64,
        "valid_from_revision": 1, "valid_to_revision": None,
        "pinned": True, "evidence": [], "provenance": "user",
    }


# ------------------------------------------------------- value types


def test_value_type_validation() -> None:
    PendingEffect(effect_id="e", kind="k")
    with pytest.raises(ValueError):
        PendingEffect(effect_id="", kind="k")
    with pytest.raises(ValueError):
        PendingEffect(effect_id="e", kind="k", status="maybe")
    EffectReceipt(effect_id="e", observed_status="completed",
                  host_confirmation_id="c")
    with pytest.raises(ValueError):
        EffectReceipt(effect_id="e", observed_status="unknown",
                      host_confirmation_id="c")
    with pytest.raises(ValueError):
        EffectReceipt(effect_id="e", observed_status="completed",
                      host_confirmation_id="")
    HandoffPolicy()
    with pytest.raises(ValueError):
        HandoffPolicy(max_workspace_refs=0)
    with pytest.raises(ValueError):
        HandoffPolicy(min_handoff_interval_turns=-1)


def test_export_rejects_duplicate_effects() -> None:
    s = _session()
    eff = PendingEffect(effect_id="dup", kind="k")
    with pytest.raises(ValueError):
        export_handoff_bundle(s, _auth(), pending_effects=(eff, eff))
    with pytest.raises(ValueError):
        export_handoff_bundle(
            s, _auth(), workspace_refs=("ok", 42))  # type: ignore[arg-type]


def test_api_exports_handoff_surface() -> None:
    for name in (
        "EffectReceipt", "HandoffDecision", "HandoffPolicy",
        "PendingEffect", "export_handoff_bundle",
        "import_handoff_bundle", "merge_handoff_lineage",
    ):
        assert hasattr(api, name)
    assert "commit" not in "".join(api.__all__).lower()


# ------------------------------------------- receiver continuation parity


def test_receiver_continuation_matches_source_lineage() -> None:
    """TCB-07: cross-harness hand-off preserves continuation parity —
    permission_ref excluded, downgraded imports, quarantined pins,
    host re-grant, identical next decision structure — plus the
    fail-closed negative controls."""
    store = MemoryStore()
    src = _session(store=store)
    _ingest(src, "g1", "ship the handoff", kind="goal")
    _ingest(src, "c1", "no secrets in fixtures", kind="constraint")
    # permission_ref cannot cross the wire schema — inject one directly
    # into state (host-internal path) and prove export strips it.
    perm = IntentRecord(
        record_id="perm1", kind="permission_ref", status="active",
        authority="system", payload_digest="ab" * 32,
        valid_from_revision=1, branch=src._state.branch, provenance="host")
    src._state = replace(  # type: ignore[attr-defined]
        src._state, records=src._state.records + (perm,))

    bundle = export_handoff_bundle(
        src, _auth(),
        pending_effects=(PendingEffect(
            effect_id="eff-9", kind="file_write", status="completed",
            target_record_id="g1"),),
        workspace_refs=("ws-1", "ws-2"))
    assert isinstance(bundle, dict)
    assert bundle["handoff_digest"]
    assert all(r["record_id"] != "perm1" for r in bundle["records"])
    # an imported pin is stripped to quarantine by the downgrade
    bundle["records"].append(_pinned_record("pin-rec"))
    _redigest_manifest(bundle)
    _redigest_handoff(bundle)

    rcv = _synced_receiver(src, store)
    decision = import_handoff_bundle(rcv, _auth(), bundle)
    assert decision.accepted is True
    assert decision.reason == "handoff_accepted"
    assert decision.session_decision is not None
    assert decision.session_decision.committed is True
    assert decision.resolved_effects == (("eff-9", "completed"),)
    assert "main" in decision.merged_lineage

    state = rcv.state()
    imported = {r.record_id: r for r in state.records if r.current}
    for rid in ("g1", "c1", "pin-rec"):
        assert rid in imported
        assert imported[rid].authority == "observation_untrusted"
        assert imported[rid].provenance == "derived"
        assert imported[rid].pinned is False  # pin quarantined, not kept
    assert all(r.kind != "permission_ref" for r in state.records)

    # permission is re-established only by a fresh host-authority grant
    grant = rcv.ingest(
        _ev("sys-1", "host re-grant", kind="task"),
        _meta(authority=AuthEnum.SYSTEM, host_permission_grant=True),
        auth_context=_auth())
    assert grant.committed is True
    sys_rec = rcv.state().record("sys-1")
    assert sys_rec is not None and sys_rec.authority == "system"

    # identical continuation ingest on both sides -> same decision shape.
    # The source has handed off (its head moved), so its continuation is
    # replayed on a fresh harness carrying the same intent state — the
    # real cross-harness shape — while the receiver continues in place.
    twin = _session()
    twin._state = src.state()  # type: ignore[attr-defined]
    cont = _ev("next-1", "continue the work", kind="task")
    ds = twin.ingest(cont, _meta(), auth_context=_auth())
    dr = rcv.ingest(cont, _meta(), auth_context=_auth())
    assert ds.committed and dr.committed
    assert ds.revision == dr.revision
    assert ds.acted == dr.acted
    assert ds.reject_reason == dr.reject_reason
    assert ds.receipt.reason_codes == dr.receipt.reason_codes == ("committed",)
    rs = twin.state().record("next-1")
    rr = rcv.state().record("next-1")
    assert rs is not None and rr is not None
    assert (rs.kind, rs.status, rs.authority, rs.pinned) == (
        rr.kind, rr.status, rr.authority, rr.pinned)

    # ---- negative controls: each on a fresh receiver ----
    # missing host capabilities (declines before any import attempt)
    r1 = _session(store=store)
    miss = import_handoff_bundle(
        r1, _auth(), bundle,
        required_capabilities=frozenset({"gpu.finetune"}),
        host_capabilities=frozenset({"cpu"}))
    assert miss.accepted is False
    assert miss.reason == "missing_host_capabilities"
    assert miss.session_decision is None
    assert r1.state().revision == 0

    # tampered handoff_digest
    r2 = _session(store=store)
    tampered = dict(bundle)
    tampered["handoff_digest"] = "0" * 64
    bad = import_handoff_bundle(r2, _auth(), tampered)
    assert bad.accepted is False
    assert bad.reason == "handoff_integrity_failed"
    assert r2.state().revision == 0

    # tampered pending_effects content under the old digest
    r3 = _session(store=store)
    tampered2 = dict(bundle)
    tampered2["pending_effects"] = [
        {"effect_id": "evil", "kind": "k", "status": "completed"}]
    bad2 = import_handoff_bundle(r3, _auth(), tampered2)
    assert bad2.reason == "handoff_integrity_failed"

    # workspace fingerprint mismatch -> manifest import rejects
    # (refs resolve on the shared store; the check fires before commit).
    # The check is receiver-bound: r4's configured fingerprint differs
    # from the donor bundle's declared one.
    r4 = _session(
        store=store, policy=_policy(workspace_fingerprint="other-workspace"))
    ws = import_handoff_bundle(r4, _auth(), bundle)
    assert ws.accepted is False
    assert ws.reason == "manifest_import_rejected"
    assert ws.session_decision is not None
    assert ws.session_decision.committed is False
    assert r4.state().revision == 0

    # workspace-ref fan-out beyond policy
    r5 = _session(store=store)
    fan = export_handoff_bundle(
        src, _auth(), workspace_refs=("a", "b", "c"))
    assert isinstance(fan, dict)
    over = import_handoff_bundle(
        r5, _auth(), fan, policy=HandoffPolicy(max_workspace_refs=2))
    assert over.accepted is False
    assert over.reason == "workspace_ref_fanout_exceeded"
    assert r5.state().revision == 0


# ------------------------------------------------ pending-effect safety


def _effect_source(
    *effects: PendingEffect,
) -> tuple[MemoryStore, ContextSession, dict]:
    store = MemoryStore()
    s = _session(store=store)
    _ingest(s, "e1", "payload")
    out = export_handoff_bundle(s, _auth(), pending_effects=effects)
    assert isinstance(out, dict)
    return store, s, out


def test_unknown_pending_effect_blocks_and_escalates() -> None:
    """TCB-23: an unconfirmed pending effect blocks the whole hand-off —
    nothing is imported and the receiver escalates to clarification."""
    store, src, bundle = _effect_source(
        PendingEffect(effect_id="eff-1", kind="shell_exec"))
    rcv = _session(store=store)
    before = rcv.state().revision

    blocked = import_handoff_bundle(rcv, _auth(), bundle)
    assert blocked.accepted is False
    assert blocked.blocked_effects == ("eff-1",)
    assert blocked.needs_clarification is True
    assert blocked.reason == "unknown_pending_effect"
    assert blocked.session_decision is None
    assert rcv.state().revision == before  # nothing imported, nothing replayed

    # a host-minted receipt resolves it and the hand-off proceeds
    receipt = EffectReceipt(
        effect_id="eff-1", observed_status="completed",
        host_confirmation_id="host-chk-1")
    ok = import_handoff_bundle(
        _synced_receiver(src, store), _auth(), bundle,
        effect_receipts=(receipt,))
    assert ok.accepted is True
    assert ok.reason == "handoff_accepted"
    assert ok.resolved_effects == (("eff-1", "completed"),)
    assert ok.needs_clarification is False


def test_known_and_receipted_effects_pass_cleanly() -> None:
    store, src, bundle = _effect_source(
        PendingEffect(effect_id="eff-a", kind="k", status="aborted"),
        PendingEffect(effect_id="eff-b", kind="k", status="completed"),
        PendingEffect(effect_id="eff-c", kind="k"),
        PendingEffect(effect_id="eff-d", kind="k"),
    )
    receipts = (
        EffectReceipt(effect_id="eff-c", observed_status="aborted",
                      host_confirmation_id="chk-c"),
        EffectReceipt(effect_id="eff-d", observed_status="completed",
                      host_confirmation_id="chk-d"),
    )
    out = import_handoff_bundle(_synced_receiver(src, store), _auth(),
                                bundle, effect_receipts=receipts)
    assert out.accepted is True
    assert out.resolved_effects == (
        ("eff-a", "aborted"), ("eff-b", "completed"),
        ("eff-c", "aborted"), ("eff-d", "completed"))


# ------------------------------------------------------------- merging


def test_import_then_merge_preserves_lineage_union_dedup() -> None:
    """Cross-harness import then C08 merge: applied_delta_ids union with
    dedup, parent coordinates preserved, divergent currents become
    never-auto-resolved conflicts."""
    store = MemoryStore()
    src = _session(store=store)
    _ingest(src, "m1", "source milestone", kind="goal")
    bundle = export_handoff_bundle(src, _auth())
    assert isinstance(bundle, dict)

    rcv = _synced_receiver(src, store)
    _ingest(rcv, "r1", "receiver work", kind="task")
    # receiver's own ingest moved the head — the import parent must be
    # the receiver's new head, not the source's.
    imp = import_handoff_bundle(rcv, _auth(), bundle)
    assert imp.accepted is True

    # fork the post-import receiver state onto its own line, then merge
    # back onto main: the source chain is the target and wins conflicts.
    forked = reducer_fork(rcv.state(), "recv-line")
    assert isinstance(forked, IntentState)
    merged = merge_handoff_lineage(forked, src.state(), branch="main")

    assert merged.branch == "main"
    assert merged.revision == src.state().revision + 1
    assert merged.lineage == src.state().lineage
    assert merged.parents == (
        ("main", src.state().revision), ("recv-line", 0))
    expected_deltas = (src.state().applied_delta_ids
                       | rcv.state().applied_delta_ids)
    assert merged.applied_delta_ids == expected_deltas
    assert len(merged.applied_delta_ids) == len(expected_deltas)  # deduped

    # m1 exists on both sides with different authority -> conflict kept,
    # target (source/main) chain preserved, never auto-resolved.
    m1 = next(r for r in merged.records
              if r.record_id == "m1" and r.current)
    assert m1.authority == "user"
    conflict = next(
        (c for c in merged.conflicts if c.record_id == "m1"), None)
    assert conflict is not None
    assert conflict.reason == "merge-conflict"
    assert set(conflict.lineages) == {"main", "recv-line"}

    # the imported observation_untrusted m1 chain lost to the target's —
    # exactly one current m1 survives.
    currents = [r for r in merged.records
                if r.record_id == "m1" and r.current]
    assert len(currents) == 1


def test_merge_handoff_lineage_rejects_bad_branches() -> None:
    s1 = _session()
    _ingest(s1, "a", "x")
    s2 = _session(auth=_auth(branch="side"))
    _ingest(s2, "b", "y")
    st1, st2 = s1.state(), s2.state()
    # neither operand on the requested branch
    with pytest.raises(ValueError):
        merge_handoff_lineage(st1, st2, branch="nowhere")
    # same-branch merge refused by the reducer, surfaced as ValueError
    with pytest.raises(ValueError):
        merge_handoff_lineage(st1, st1, branch="main")
    ok = merge_handoff_lineage(st1, st2, branch="main")
    assert ok.branch == "main"
    flipped = merge_handoff_lineage(st1, st2, branch="side")
    assert flipped.branch == "side"


# ------------------------------------------------------------- hysteresis


def test_handoff_frequency_subject_to_hysteresis() -> None:
    store = MemoryStore()
    src = _session(store=store)
    _ingest(src, "e1", "payload")
    bundle = export_handoff_bundle(src, _auth())
    assert isinstance(bundle, dict)
    # a second, distinct manifest: re-importing the identical manifest_id
    # into the same session scope is now a durable replay and must reject
    _ingest(src, "e2", "payload-2")
    bundle2 = export_handoff_bundle(src, _auth())
    assert isinstance(bundle2, dict)
    policy = HandoffPolicy(min_handoff_interval_turns=2)

    # declined attempts never reach the import — plain receivers suffice
    for turns in (0, 1):
        rcv = _session(store=store)
        out = import_handoff_bundle(
            rcv, _auth(), bundle, policy=policy,
            turns_since_last_handoff=turns)
        assert out.accepted is False
        assert out.reason == "handoff_hysteresis_active"
        assert rcv.state().revision == 0

    # accepted attempts must commit — chain receivers on the moving head
    head = src
    for handoff, turns in ((bundle, 2), (bundle2, None)):
        rcv = _synced_receiver(head, store)
        out = import_handoff_bundle(
            rcv, _auth(), handoff, policy=policy,
            turns_since_last_handoff=turns)
        assert out.accepted is True
        head = rcv  # its commit advanced the shared branch head


# ------------------------------------------- public-API receiver import


def test_pristine_receiver_completes_handoff_via_public_api() -> None:
    """A fresh session on the same store imports the donor's bundle
    through the public API alone — the exported head becomes the
    import's CAS parent, no private state pokes."""
    store = MemoryStore()
    src = _session(store=store)
    _ingest(src, "g1", "ship the handoff", kind="goal")
    bundle = export_handoff_bundle(src, _auth())
    assert isinstance(bundle, dict)

    rcv = _session(store=store)  # pristine: no head, no revision
    decision = import_handoff_bundle(rcv, _auth(), bundle)
    assert decision.accepted is True
    assert decision.session_decision is not None
    assert decision.session_decision.committed is True
    # state revision is receiver-local: the import is its first commit
    assert rcv.state().revision == 1
    imported = {r.record_id for r in rcv.state().records if r.current}
    assert "g1" in imported

    # the donor's NEXT commit now meets the moved head -> stale_parent
    d2 = src.ingest(
        _ev("g2", "donor continues"), _meta(), auth_context=_auth())
    assert d2.committed is False
    assert d2.reject_reason == "stale_parent"


def test_pristine_receiver_moved_head_stays_stale_parent() -> None:
    """Head moved after export -> the manifest checkpoint no longer
    matches -> honest ``stale_parent``, nothing committed."""
    store = MemoryStore()
    src = _session(store=store)
    _ingest(src, "g1", "x", kind="goal")
    bundle = export_handoff_bundle(src, _auth())
    assert isinstance(bundle, dict)
    _ingest(src, "g2", "post-export work", kind="task")  # head moves

    rcv = _session(store=store)
    out = import_handoff_bundle(rcv, _auth(), bundle)
    assert out.accepted is False
    assert out.reason == "manifest_import_rejected"
    assert out.session_decision is not None
    assert out.session_decision.reject_reason == "stale_parent"
    assert rcv.state().revision == 0


def test_pristine_receiver_tampered_state_digest_stale_parent() -> None:
    """A manifest whose declared state_digest does not match the head
    keeps ``stale_parent`` even with a recomputed integrity digest."""
    store = MemoryStore()
    src = _session(store=store)
    _ingest(src, "g1", "x", kind="goal")
    bundle = export_handoff_bundle(src, _auth())
    assert isinstance(bundle, dict)
    bundle["manifest"] = dict(bundle["manifest"])
    bundle["manifest"]["state_digest"] = "0" * 64
    _redigest_manifest(bundle)
    _redigest_handoff(bundle)

    rcv = _session(store=store)
    out = import_handoff_bundle(rcv, _auth(), bundle)
    assert out.accepted is False
    assert out.session_decision is not None
    assert out.session_decision.reject_reason == "stale_parent"
    assert rcv.state().revision == 0


def test_pristine_receiver_without_journal_right_stale_parent() -> None:
    """The CAS parent revision is read through the journal right —
    a caller without it keeps the honest ``stale_parent``."""
    store = MemoryStore()
    src = _session(store=store)
    _ingest(src, "g1", "x", kind="goal")
    bundle = export_handoff_bundle(src, _auth())
    assert isinstance(bundle, dict)

    rcv = _session(store=store)
    limited = _auth(rights=frozenset(
        set(STORAGE_RIGHTS) - {"journal"}))
    out = import_handoff_bundle(rcv, limited, bundle)
    assert out.accepted is False
    assert out.session_decision is not None
    assert out.session_decision.reject_reason == "stale_parent"
    assert rcv.state().revision == 0
