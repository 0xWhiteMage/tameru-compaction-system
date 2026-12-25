"""WP-P2-10 tests: shared adaptive observation & adoption contract (C13).

``LifecycleAdapter`` routes host lifecycle telemetry through the shared
optional/forced step contract under a single commit authority and one
provider/model generation. Missing telemetry degrades to the deterministic
``cache_state="unknown"`` path; every accepted event emits a content-free
``DecisionRecord`` stamped ``adoption_unknown`` and registers a
``proposal_digest``. Only a same-generation ``HostAdoptionReport`` with a
known digest reconciles through the C10 AD-10 funnel.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict

import pytest

from tameru.api import (
    ContextSession,
    HostAdoptionReport,
    HostCapabilities,
    HostTransaction,
    IngestEvent,
    LIFECYCLE_EVENTS,
    LifecycleAdapter,
    LifecycleEvent,
    LifecycleGeneration,
    LifecycleOutcome,
    MemoryStore,
    OBSERVATION_PROVENANCES,
    PolicySnapshot,
    StoragePort,
    TrustedIngestMeta,
)
from tameru.context_planner.v2 import (
    CandidateOutcome,
    RemainingTurns,
    assert_content_free,
    degenerate,
)
from tameru.foundation.digest import sha256_canonical
from tameru.model.authority import Authority as AuthEnum
from tameru.storage.port import STORAGE_RIGHTS
from support.auth import mint_auth

_STEP_EVENTS = tuple(
    e for e in LIFECYCLE_EVENTS if e not in ("session_end", "model_switch"))


def _auth(branch: str = "main", tenant: str | None = None):
    return mint_auth("alice", STORAGE_RIGHTS, branch=branch, tenant=tenant)  # type: ignore[arg-type]


def _policy() -> PolicySnapshot:
    return PolicySnapshot(
        strategy="extract", budget_tokens=200_000, pin_count=0)


def _meta() -> TrustedIngestMeta:
    return TrustedIngestMeta(source_authority=AuthEnum.USER, branch="main")


def _ev(event_id: str, text: str) -> IngestEvent:
    return IngestEvent(event_id=event_id, role="user", text=text)


def _session(store: StoragePort | None = None) -> ContextSession:
    return ContextSession(
        store if store is not None else MemoryStore(),
        _auth(), _policy(), session_id="sess-lifecycle")


def _generation(**kw: object) -> LifecycleGeneration:
    base: dict[str, object] = {
        "generation_id": 1,
        "provider": "prov-a",
        "model": "model-a",
        "chat_template_id": "tmpl-a",
        "tokenizer_id": "tok-a",
    }
    base.update(kw)
    return LifecycleGeneration(**base)  # type: ignore[arg-type]


def _adapter(
    session: ContextSession | None = None,
    *,
    generation: LifecycleGeneration | None = None,
    capabilities: HostCapabilities | None = None,
    commit_authority_id: str = "host-primary",
) -> LifecycleAdapter:
    return LifecycleAdapter(
        session if session is not None else _session(),
        generation=generation if generation is not None else _generation(),
        capabilities=capabilities,
        commit_authority_id=commit_authority_id)


def _event(
    event_type: str,
    event_id: str = "ev-1",
    *,
    generation_id: int = 1,
    provenance: str = "observed",
    cache_state: str = "unknown",
    **kw: object,
) -> LifecycleEvent:
    base: dict[str, object] = {
        "event_id": event_id,
        "event_type": event_type,
        "generation_id": generation_id,
        "provenance": provenance,
        "committed_revision": 0,
        "cache_state": cache_state,
    }
    base.update(kw)
    return LifecycleEvent(**base)  # type: ignore[arg-type]


def _prime(session: ContextSession) -> None:
    """Two ingests so a step has sparse notes it can consolidate."""
    session.ingest(_ev("e1", "task one " * 10), _meta())
    session.ingest(_ev("e2", "task two " * 10), _meta())


# ------------------------------------------------------------- vocabulary


def test_event_and_provenance_vocabularies() -> None:
    assert len(LIFECYCLE_EVENTS) == 9
    assert set(LIFECYCLE_EVENTS) == {
        "request_preparation", "tool_result_consumed",
        "goal_revision_change", "cache_cold_or_prefix_invalidated",
        "capacity_pressure_change", "host_forced_action",
        "restore_keep_request", "model_switch", "session_end"}
    assert OBSERVATION_PROVENANCES == ("observed", "estimated", "unknown")
    for bad in ("bogus", "", "REQUEST_PREPARATION"):
        with pytest.raises(ValueError):
            _event(bad)
        with pytest.raises(ValueError):
            LifecycleEvent(
                event_id="e", event_type="request_preparation",
                generation_id=1, provenance="bogus", committed_revision=0)


def test_event_field_validation() -> None:
    with pytest.raises(ValueError):
        _event("request_preparation", event_id="")
    with pytest.raises(ValueError):
        _event("request_preparation", generation_id=0)
    with pytest.raises(ValueError):
        _event("request_preparation", committed_revision=-1)
    with pytest.raises(ValueError):
        _event("request_preparation", cache_state="boiling")
    with pytest.raises(ValueError):
        _event("request_preparation", budget_current=-5)
    with pytest.raises(ValueError):
        _event("request_preparation", new_model="")
    with pytest.raises(ValueError):
        LifecycleGeneration(
            generation_id=0, provider="p", model="m",
            chat_template_id="t", tokenizer_id="k")
    with pytest.raises(ValueError):
        _generation(provider="")


# ------------------------------------------------- shared step contract


@pytest.mark.parametrize("event_type", _STEP_EVENTS)
def test_every_step_event_maps_onto_shared_decision_contract(
    event_type: str,
) -> None:
    session = _session()
    _prime(session)
    adapter = _adapter(session)
    outcome = adapter.handle_event(_event(event_type, f"ev-{event_type}"))
    assert isinstance(outcome, LifecycleOutcome)
    assert outcome.accepted is True
    assert outcome.reason == "ok"
    assert outcome.generation_id == 1
    assert outcome.session_decision is not None
    assert outcome.proposal_digest is not None
    assert outcome.proposal_digest in adapter.pending_proposals
    record = outcome.decision_record
    assert record is not None
    assert record.adoption_status == "adoption_unknown"
    assert record.event_kind == (
        "forced" if event_type == "host_forced_action" else "optional")
    assert record.event_source == event_type
    assert record.acted == outcome.session_decision.acted
    assert_content_free(record.to_dict())


def test_forced_action_maps_to_forced_step_kind() -> None:
    session = _session()
    _prime(session)
    outcome = _adapter(session).handle_event(_event("host_forced_action"))
    assert outcome.decision_record is not None
    assert outcome.decision_record.event_kind == "forced"


def test_acteds_step_is_reflected_in_record_and_digest() -> None:
    session = _session()
    _prime(session)
    adapter = _adapter(session)
    outcome = adapter.handle_event(_event("request_preparation"))
    decision = outcome.session_decision
    assert decision is not None and decision.acted is True
    record = outcome.decision_record
    assert record is not None
    assert record.acted is True and record.candidates_chosen == 1
    assert record.reason_code == "planner_act"
    # a second identical event is a distinct proposal, not a replay
    again = adapter.handle_event(_event("request_preparation", "ev-2"))
    assert again.proposal_digest != outcome.proposal_digest
    assert len(adapter.pending_proposals) == 2


def test_content_free_record_survives_hostile_event_id() -> None:
    session = _session()
    adapter = _adapter(session)
    outcome = adapter.handle_event(
        _event("request_preparation", "x" * 500 + " "))
    record = outcome.decision_record
    assert record is not None
    assert len(record.correlation_id) <= 64
    assert_content_free(record.to_dict())


# ------------------------------------------------------ authority/generation


def test_foreign_authority_rejected_before_generation_check() -> None:
    adapter = _adapter()
    outcome = adapter.handle_event(
        _event("request_preparation", authority_id="other-host"))
    assert outcome.accepted is False
    assert outcome.reason == "foreign_authority"
    assert outcome.session_decision is None
    assert adapter.pending_proposals == frozenset()
    # matching authority id passes the guard
    ok = adapter.handle_event(
        _event("request_preparation", "ev-2", authority_id="host-primary"))
    assert ok.accepted is True and ok.reason == "ok"
    # empty authority id skips the optional guard
    ok2 = adapter.handle_event(_event("request_preparation", "ev-3"))
    assert ok2.accepted is True


def test_stale_generation_rejected() -> None:
    adapter = _adapter()
    outcome = adapter.handle_event(
        _event("request_preparation", generation_id=99))
    assert outcome.accepted is False
    assert outcome.reason == "stale_generation"
    assert adapter.pending_proposals == frozenset()


def test_model_switch_advances_generation_and_invalidates() -> None:
    session = _session()
    _prime(session)
    adapter = _adapter(session)
    first = adapter.handle_event(_event("request_preparation", "ev-1"))
    adapter.handle_event(_event("tool_result_consumed", "ev-2"))
    assert len(adapter.pending_proposals) == 2

    switch = adapter.handle_event(_event(
        "model_switch", "ev-3",
        new_provider="prov-b", new_model="model-b",
        new_template_id="tmpl-b", new_tokenizer_id="tok-b"))
    assert switch.accepted is True
    assert switch.reason == "generation_advanced"
    assert switch.invalidated_proposals == 2
    assert switch.session_decision is None
    assert switch.proposal_digest is None
    gen = adapter.generation
    assert gen.generation_id == 2
    assert (gen.provider, gen.model, gen.chat_template_id,
            gen.tokenizer_id) == ("prov-b", "model-b", "tmpl-b", "tok-b")
    assert adapter.pending_proposals == frozenset()
    # old-generation events and reports are now stale
    stale = adapter.handle_event(_event("request_preparation", "ev-4"))
    assert stale.accepted is False and stale.reason == "stale_generation"
    with pytest.raises(ValueError, match="stale generation"):
        adapter.reconcile_adoption(HostAdoptionReport(
            proposal_digest=first.proposal_digest or "",
            committed_revision=0, generation_id=1,
            candidate_outcomes=()))
    # partial switch falls back to current values for None fields
    adapter2 = _adapter(_session())
    adapter2.handle_event(_event("request_preparation", "ev-a"))
    partial = adapter2.handle_event(_event("model_switch", "ev-b",
                                           new_model="model-c"))
    assert partial.accepted is True
    assert adapter2.generation.model == "model-c"
    assert adapter2.generation.provider == "prov-a"
    assert adapter2.generation.tokenizer_id == "tok-a"


# ------------------------------------------------------- telemetry degradation


def test_unknown_provenance_degrades_to_deterministic_path() -> None:
    session = _session()
    _prime(session)
    adapter = _adapter(session, capabilities=HostCapabilities(
        supported_observations=frozenset({"cache_state"})))
    outcome = adapter.handle_event(_event(
        "request_preparation", "ev-1",
        provenance="unknown", cache_state="warm"))
    assert outcome.accepted is True
    assert outcome.reason == "telemetry_absent_deterministic"
    record = outcome.decision_record
    assert record is not None and record.cache_state == "unknown"


def test_unsupported_cache_observation_degrades_without_fabrication() -> None:
    session = _session()
    _prime(session)
    adapter = _adapter(session)  # default capabilities: observes nothing
    outcome = adapter.handle_event(_event(
        "cache_cold_or_prefix_invalidated", "ev-1",
        provenance="observed", cache_state="warm"))
    assert outcome.accepted is True
    assert outcome.reason == "ok"
    record = outcome.decision_record
    # the host claimed warm but cannot observe cache state — the record
    # must show unknown, never a fabricated hit
    assert record is not None and record.cache_state == "unknown"


def test_supported_cache_observation_is_preserved() -> None:
    session = _session()
    _prime(session)
    adapter = _adapter(session, capabilities=HostCapabilities(
        supported_observations=frozenset({"cache_state"})))
    outcome = adapter.handle_event(_event(
        "request_preparation", "ev-1",
        provenance="estimated", cache_state="warm"))
    assert outcome.reason == "ok"
    record = outcome.decision_record
    assert record is not None and record.cache_state == "warm"


# ------------------------------------------------------------- AD-10 adoption


def _report(
    outcome_digest: str,
    generation_id: int,
    outcomes: tuple[CandidateOutcome, ...],
    committed_revision: int = 2,
) -> HostAdoptionReport:
    return HostAdoptionReport(
        proposal_digest=outcome_digest,
        committed_revision=committed_revision,
        generation_id=generation_id,
        candidate_outcomes=outcomes,
        cache_state_at_apply="warm")


def test_adoption_unknown_until_host_confirms_then_applied() -> None:
    session = _session()
    _prime(session)
    adapter = _adapter(session)
    outcome = adapter.handle_event(_event("request_preparation", "ev-1"))
    digest = outcome.proposal_digest
    assert digest is not None
    record = outcome.decision_record
    assert record is not None
    assert record.adoption_status == "adoption_unknown"
    assert record.adoption_status != "applied"

    receipt = adapter.reconcile_adoption(_report(
        digest, 1, (CandidateOutcome(
            candidate_id="cand-1", furthest_stage="host_applied",
            reason_code="applied", host_confirmed=True),)))
    assert receipt.realised_count() == 1
    assert receipt.reconciliation == "applied"
    assert receipt.proposal_digest == digest
    assert receipt.config_digest == adapter.generation.config_digest()
    assert digest not in adapter.pending_proposals
    # a reconciled digest cannot be reconciled twice
    with pytest.raises(ValueError, match="unknown or invalidated"):
        adapter.reconcile_adoption(_report(
            digest, 1, (CandidateOutcome(
                candidate_id="cand-1", furthest_stage="rejected",
                reason_code="denied"),)))


def test_host_applied_without_confirmation_raises() -> None:
    session = _session()
    adapter = _adapter(session)
    outcome = adapter.handle_event(_event("request_preparation", "ev-1"))
    digest = outcome.proposal_digest or ""
    with pytest.raises(ValueError, match="host_confirmed"):
        adapter.reconcile_adoption(_report(
            digest, 1, (CandidateOutcome(
                candidate_id="cand-1", furthest_stage="host_applied",
                reason_code="applied", host_confirmed=False),)))
    # the failed reconciliation did not consume the pending proposal
    assert digest in adapter.pending_proposals


def test_rejected_fallback_and_partial_outcomes_reconcile() -> None:
    session = _session()
    adapter = _adapter(session)
    first = adapter.handle_event(_event("request_preparation", "ev-1"))
    receipt = adapter.reconcile_adoption(_report(
        first.proposal_digest or "", 1, (
            CandidateOutcome("c1", "rejected", "denied"),
            CandidateOutcome("c2", "fallback", "unsupported"),
        )))
    assert receipt.realised_count() == 0
    assert receipt.reconciliation == "none"

    second = adapter.handle_event(_event("request_preparation", "ev-2"))
    partial = adapter.reconcile_adoption(_report(
        second.proposal_digest or "", 1, (
            CandidateOutcome("c1", "host_applied", "applied",
                             host_confirmed=True),
            CandidateOutcome("c2", "committed", "prepared"),
        )))
    assert partial.realised_count() == 1
    assert partial.reconciliation == "partial"


def test_reconcile_rejects_unknown_digest() -> None:
    adapter = _adapter(_session())
    with pytest.raises(ValueError, match="unknown or invalidated"):
        adapter.reconcile_adoption(_report("0" * 64, 1, ()))


# ------------------------------------------------------------- session end


def test_session_end_closes_adapter_and_clears_pending() -> None:
    session = _session()
    _prime(session)
    adapter = _adapter(session)
    adapter.handle_event(_event("request_preparation", "ev-1"))
    adapter.handle_event(_event("tool_result_consumed", "ev-2"))
    end = adapter.handle_event(_event("session_end", "ev-3"))
    assert end.accepted is True
    assert end.reason == "session_closed"
    assert end.invalidated_proposals == 2
    assert adapter.closed is True
    assert adapter.pending_proposals == frozenset()
    # every later event is refused, including another session_end
    for event_type in LIFECYCLE_EVENTS:
        late = adapter.handle_event(_event(event_type, "ev-late"))
        assert late.accepted is False
        assert late.reason == "session_closed"


# ------------------------------------------------------------- construction


def test_adapter_and_report_construction_validation() -> None:
    with pytest.raises(ValueError):
        LifecycleAdapter(_session(), generation=object())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        _adapter(commit_authority_id="")
    with pytest.raises(ValueError):
        HostAdoptionReport(
            proposal_digest="", committed_revision=0, generation_id=1,
            candidate_outcomes=())
    with pytest.raises(ValueError):
        HostAdoptionReport(
            proposal_digest="d", committed_revision=-1, generation_id=1,
            candidate_outcomes=())
    with pytest.raises(ValueError):
        HostAdoptionReport(
            proposal_digest="d", committed_revision=0, generation_id=0,
            candidate_outcomes=())
    with pytest.raises(ValueError):
        HostAdoptionReport(
            proposal_digest="d", committed_revision=0, generation_id=1,
            candidate_outcomes=(object(),))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        HostAdoptionReport(
            proposal_digest="d", committed_revision=0, generation_id=1,
            candidate_outcomes=(), cache_state_at_apply="bogus")
    # capabilities helpers
    caps = HostCapabilities(
        supported_observations=frozenset({"cache_state"}),
        supported_operations=frozenset({"compact"}))
    assert caps.supports_observation("cache_state")
    assert not caps.supports_observation("tokens")
    assert caps.supports_operation("compact")
    assert not caps.supports_operation("cache_state")
    # generation digest is deterministic and generation-scoped
    assert _generation().config_digest() == _generation().config_digest()
    assert _generation().config_digest() != _generation(
        generation_id=2).config_digest()
    assert _generation().config_digest() != _generation(
        model="model-b").config_digest()


# ------------------------------------------- host transaction planning (opt-in)


def _digest(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _txn(
    action: str,
    rendered: int,
    *,
    verified: int = 0,
    rebuild: int = 0,
    resident: int = 0,
    overhead: int = 0,
    avoided: int = 0,
    seed: str | None = None,
) -> HostTransaction:
    return HostTransaction(
        action=action,
        content_digest=_digest(seed if seed is not None else action),
        rendered_tokens=rendered,
        verified_prefix_tokens=verified,
        rebuild_tokens=rebuild,
        resident_bytes=resident,
        overhead_utok=overhead,
        avoided_work_utok=avoided)


def _plan_adapter(
    session: ContextSession | None = None,
    *,
    capabilities: HostCapabilities | None = None,
) -> LifecycleAdapter:
    caps = capabilities if capabilities is not None else HostCapabilities(
        supported_observations=frozenset({"cache_state"}))
    return _adapter(session, capabilities=caps)


def _cache_caps() -> HostCapabilities:
    return HostCapabilities(supported_observations=frozenset({"cache_state"}))


def _stock_caps() -> HostCapabilities:
    return HostCapabilities(
        supported_observations=frozenset({"cache_state"}),
        supported_operations=frozenset({"stock_action"}))


def _rev(session: ContextSession) -> int:
    return session.state().revision


def _warm_pair() -> tuple[HostTransaction, HostTransaction]:
    # keep_now baseline: 100 rendered tokens, all verified-prefix warm —
    # cloud_cached reads them at 10% so keeping costs 10M utok; the
    # 40-token compact re-renders uncached at 40M utok and loses.
    return (
        _txn("keep_now", 100, verified=100),
        _txn("compact", 40),
    )


def test_optional_warm_keep_beats_compact_on_cloud() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _warm_pair()
    before_rev, before_receipts = _rev(session), len(session.receipts())
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact))
    assert outcome.accepted is True and outcome.reason == "ok"
    assert outcome.session_decision is None
    assert outcome.transaction is baseline
    assert outcome.proposal_digest is None
    assert adapter.pending_proposals == frozenset()
    record = outcome.decision_record
    assert record is not None
    assert record.comparator == "keep_now"
    assert record.reason_code == "keep_now"
    assert record.cache_state == "warm"
    assert record.budget_current == 100
    assert record.budget_target == 200_000
    assert (record.candidates_considered, record.candidates_chosen,
            record.candidates_rejected) == (1, 0, 1)
    assert record.acted is False
    assert record.adoption_status == "applied"
    assert_content_free(record.to_dict())
    # pure proposal: no state, receipt or pending mutation
    assert _rev(session) == before_rev
    assert len(session.receipts()) == before_receipts


def test_cold_cache_chooses_compact_and_registers_proposal() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _warm_pair()
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="cold", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact))
    assert outcome.accepted is True and outcome.reason == "ok"
    assert outcome.transaction is compact
    assert outcome.proposal_digest is not None
    assert outcome.proposal_digest in adapter.pending_proposals
    record = outcome.decision_record
    assert record is not None
    assert record.comparator == "keep_now"
    assert record.reason_code == "compact"
    assert record.cache_state == "cold"
    assert (record.candidates_considered, record.candidates_chosen,
            record.candidates_rejected) == (1, 1, 0)
    assert record.acted is True
    assert record.adoption_status == "adoption_unknown"
    assert record.budget_target == 200_000
    # the host plan binds revision+action for reconcile
    receipt = adapter.reconcile_adoption(_report(
        outcome.proposal_digest, 1, (CandidateOutcome(
            candidate_id="compact", furthest_stage="host_applied",
            reason_code="applied", host_confirmed=True),),
        committed_revision=_rev(session)))
    assert receipt.realised_count() == 1
    assert receipt.reconciliation == "applied"
    assert outcome.proposal_digest not in adapter.pending_proposals


def test_unsupported_cache_observation_gets_no_credit() -> None:
    session = _session()
    _prime(session)
    # no cache_state capability: a claimed warm is degraded to unknown,
    # so the verified prefix earns nothing and compact wins
    adapter = _adapter(session)
    baseline, compact = _warm_pair()
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact))
    assert outcome.transaction is compact
    assert outcome.decision_record is not None
    assert outcome.decision_record.cache_state == "unknown"
    assert outcome.decision_record.reason_code == "compact"


def test_estimated_provenance_gets_no_cache_credit() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _warm_pair()
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="estimated",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact))
    assert outcome.transaction is compact
    assert outcome.decision_record is not None
    assert outcome.decision_record.cache_state == "unknown"


def test_invalidation_event_forces_cold_over_claimed_warm() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _warm_pair()
    outcome = adapter.handle_event(
        _event("cache_cold_or_prefix_invalidated", "ev-1",
               provenance="observed", cache_state="warm",
               committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact))
    assert outcome.transaction is compact
    assert outcome.decision_record is not None
    assert outcome.decision_record.cache_state == "cold"


def test_local_single_stream_warm_still_chooses_compact() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _warm_pair()
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact),
        cost_profile="local_single_stream")
    # local cached reads cost half price — 50M keep vs 40M compact
    assert outcome.transaction is compact
    assert outcome.decision_record is not None
    assert outcome.decision_record.reason_code == "compact"


def test_overhead_tie_stays_keep() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    # compact rendered=10 -> 10M utok == baseline's 10M warm keep: the
    # winner must be strictly cheaper, so the tie keeps the baseline
    baseline = _txn("keep_now", 100, verified=100)
    compact = _txn("compact", 10)
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact))
    assert outcome.transaction is baseline
    assert outcome.proposal_digest is None


def test_negative_net_candidate_wins_via_avoided_work() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline = _txn("keep_now", 100, verified=100)
    compact = _txn("compact", 40, avoided=50_000_000)
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact))
    # 40M cost - 50M avoided = -10M net, strictly below the 10M keep
    assert outcome.transaction is compact
    assert outcome.proposal_digest is not None
    assert outcome.decision_record is not None
    assert outcome.decision_record.reason_code == "compact"


def test_restore_requires_restore_right() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline = _txn("keep_now", 100, verified=100)
    restore = _txn("restore", 40, avoided=50_000_000, seed="restore-1")
    no_restore = mint_auth(
        "alice",
        [r for r in STORAGE_RIGHTS if r != "restore"],
        branch="main")
    denied = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=no_restore, transactions=(baseline, restore))
    # the restore candidate is never priced: keep wins, nothing pending
    assert denied.transaction is baseline
    assert denied.proposal_digest is None
    assert denied.decision_record is not None
    assert (denied.decision_record.candidates_considered,
            denied.decision_record.candidates_chosen,
            denied.decision_record.candidates_rejected) == (1, 0, 1)
    # with the right the same transaction wins
    granted = adapter.handle_event(
        _event("request_preparation", "ev-2", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, restore))
    assert granted.transaction is restore
    assert granted.proposal_digest is not None


def test_update_requires_commit_right() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline = _txn("keep_now", 100, verified=100)
    update = _txn("update", 40, avoided=50_000_000, seed="update-1")
    no_commit = mint_auth(
        "alice",
        [r for r in STORAGE_RIGHTS if r != "commit"],
        branch="main")
    denied = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=no_commit, transactions=(baseline, update))
    assert denied.transaction is baseline
    assert denied.proposal_digest is None
    granted = adapter.handle_event(
        _event("request_preparation", "ev-2", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, update))
    assert granted.transaction is update
    assert granted.proposal_digest is not None


def test_over_limit_candidate_is_never_selected() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline = _txn("keep_now", 100, verified=100)
    # cheaper than keep on every axis but rendered beyond the 200k policy
    # budget: no score justifies a prompt the budget cannot carry
    oversized = _txn("compact", 200_001, avoided=500_000_000, seed="big-1")
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, oversized))
    assert outcome.transaction is baseline
    assert outcome.proposal_digest is None
    record = outcome.decision_record
    assert record is not None
    assert (record.candidates_considered, record.candidates_chosen,
            record.candidates_rejected) == (1, 0, 1)


def test_capacity_and_reserve_bound_the_limit() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _warm_pair()
    # capacity 150 - reserve 100 = 50 < baseline rendered 100 -> infeasible
    tight = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact),
        capacity_tokens=150, output_reserve=100)
    assert tight.accepted is False
    assert tight.reason == "infeasible_comparator"
    assert tight.transaction is None
    # capacity 150 alone still fits the 100-token baseline
    fits = adapter.handle_event(
        _event("request_preparation", "ev-2", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact),
        capacity_tokens=150)
    assert fits.accepted is True
    # policy budget itself is the ceiling: a session capped at 50 tokens
    # cannot host a 100-token baseline even with huge capacity
    small = ContextSession(
        MemoryStore(), _auth(),
        PolicySnapshot(strategy="extract", budget_tokens=50, pin_count=0),
        session_id="sess-small")
    small_adapter = _plan_adapter(small)
    over_policy = small_adapter.handle_event(
        _event("request_preparation", "ev-3", provenance="observed",
               cache_state="warm", committed_revision=_rev(small)),
        auth_context=_auth(), transactions=(baseline, compact),
        capacity_tokens=1_000_000)
    assert over_policy.accepted is False
    assert over_policy.reason == "infeasible_comparator"


def test_budget_target_is_preferred_never_a_hard_cap() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _warm_pair()
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="cold", committed_revision=_rev(session),
               budget_target=1),
        auth_context=_auth(), transactions=(baseline, compact))
    assert outcome.accepted is True
    assert outcome.transaction is compact
    record = outcome.decision_record
    assert record is not None and record.budget_target == 1


def test_forced_baseline_follows_stock_capability() -> None:
    session = _session()
    _prime(session)
    # stock disabled: the feasible forced baseline is actual_host_fallback
    adapter = _plan_adapter(session)
    fallback = _txn("actual_host_fallback", 100, verified=100)
    compact = _txn("compact", 40)
    cold = dict(provenance="observed", cache_state="cold",
                committed_revision=_rev(session))
    ok = adapter.handle_event(
        _event("host_forced_action", "ev-1", **cold),
        auth_context=_auth(), transactions=(fallback, compact))
    assert ok.accepted is True
    assert ok.decision_record is not None
    assert ok.decision_record.comparator == "actual_host_fallback"
    assert ok.decision_record.event_kind == "forced"
    # stock enabled: comparator is stock_action, so the fallback-labelled
    # baseline no longer matches and the plan is infeasible
    stocked = _plan_adapter(session, capabilities=_stock_caps())
    mismatched = stocked.handle_event(
        _event("host_forced_action", "ev-2", **{**cold,
               "committed_revision": _rev(session)}),
        auth_context=_auth(), transactions=(fallback, compact))
    assert mismatched.accepted is False
    assert mismatched.reason == "infeasible_comparator"
    stock_base = _txn("stock_action", 100, verified=100, seed="stock")
    matched = stocked.handle_event(
        _event("host_forced_action", "ev-3", **{**cold,
               "committed_revision": _rev(session)}),
        auth_context=_auth(), transactions=(stock_base, compact))
    assert matched.accepted is True
    assert matched.transaction is compact
    assert matched.decision_record is not None
    assert matched.decision_record.comparator == "stock_action"


def test_optional_baseline_must_be_keep_now() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(),
        transactions=(_txn("compact", 40), _txn("restore", 30, seed="r")))
    assert outcome.accepted is False
    assert outcome.reason == "infeasible_comparator"


def test_plan_refusals_security_and_stale_revision() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _warm_pair()
    kw = dict(provenance="observed", cache_state="warm")
    # no auth at all -> argument error before any state check
    with pytest.raises(ValueError, match="auth_context"):
        adapter.handle_event(
            _event("request_preparation", "ev-1",
                   committed_revision=_rev(session), **kw),
            transactions=(baseline, compact))
    # auth without the read right -> security_rejected outcome
    no_read = mint_auth(
        "alice", [r for r in STORAGE_RIGHTS if r != "read"],
        branch="main")
    denied = adapter.handle_event(
        _event("request_preparation", "ev-2",
               committed_revision=_rev(session), **kw),
        auth_context=no_read, transactions=(baseline, compact))
    assert denied.accepted is False
    assert denied.reason == "security_rejected"
    assert denied.transaction is None
    # revision the host never saw -> stale_revision
    stale = adapter.handle_event(
        _event("request_preparation", "ev-3",
               committed_revision=_rev(session) + 7, **kw),
        auth_context=_auth(), transactions=(baseline, compact))
    assert stale.accepted is False
    assert stale.reason == "stale_revision"
    assert adapter.pending_proposals == frozenset()


def test_plan_argument_validation() -> None:
    adapter = _plan_adapter(_session())
    baseline, compact = _warm_pair()
    ev = _event("request_preparation", committed_revision=0)
    auth = _auth()
    with pytest.raises(ValueError, match="cost_profile"):
        adapter.handle_event(ev, auth_context=auth,
                             transactions=(baseline, compact),
                             cost_profile="bogus")
    with pytest.raises(ValueError, match="transactions"):
        adapter.handle_event(ev, auth_context=auth,
                             transactions=[baseline, compact])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="transactions"):
        adapter.handle_event(
            ev, auth_context=auth,
            transactions=tuple(_txn("compact", 40, seed=f"c{i}")
                               for i in range(65)))
    with pytest.raises(ValueError, match="transactions"):
        adapter.handle_event(
            ev, auth_context=auth,
            transactions=(baseline, object()))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="duplicate"):
        adapter.handle_event(
            ev, auth_context=auth,
            transactions=(baseline, _txn("compact", 40),
                          _txn("compact", 40)))
    with pytest.raises(ValueError, match="comparator action"):
        adapter.handle_event(
            ev, auth_context=auth,
            transactions=(baseline, _txn("keep_now", 40, seed="k2")))
    with pytest.raises(ValueError, match="session_end"):
        adapter.handle_event(
            _event("session_end", "ev-end", committed_revision=0),
            auth_context=auth, transactions=(baseline, compact))
    with pytest.raises(ValueError, match="model_switch"):
        adapter.handle_event(
            _event("model_switch", "ev-sw", committed_revision=0),
            auth_context=auth, transactions=(baseline, compact))
    with pytest.raises(ValueError, match="capacity_tokens"):
        adapter.handle_event(ev, transactions=(baseline, compact),
                             capacity_tokens=-1, auth_context=auth)
    with pytest.raises(ValueError, match="output_reserve"):
        adapter.handle_event(ev, transactions=(baseline, compact),
                             output_reserve=-1, auth_context=auth)
    with pytest.raises(ValueError, match="require transactions"):
        adapter.handle_event(ev, auth_context=auth, capacity_tokens=10)
    with pytest.raises(ValueError, match="require transactions"):
        adapter.handle_event(ev, auth_context=auth, output_reserve=10)


def test_plan_digest_scoped_and_order_stable() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline = _txn("keep_now", 100, verified=100)
    first = _txn("compact", 40, seed="c1")
    second = _txn("restore", 30, avoided=60_000_000, seed="r1")
    kw = dict(provenance="observed", cache_state="cold",
              committed_revision=_rev(session))
    # restore (30M-60M=-30M) beats compact (40M): order of the tail does
    # not change the deterministic winner or the digest
    o1 = adapter.handle_event(
        _event("request_preparation", "ev-1", **kw),
        auth_context=_auth(), transactions=(baseline, first, second))
    o2 = adapter.handle_event(
        _event("request_preparation", "ev-2", **{**kw,
               "committed_revision": _rev(session)}),
        auth_context=_auth(), transactions=(baseline, second, first))
    # restore (30M-60M=-30M) beats compact (40M): tail order does not
    # change the deterministic winner; a different event id binds a
    # different digest
    assert o1.transaction is second and o2.transaction is second
    assert o1.proposal_digest != o2.proposal_digest
    # the same event with reordered tail reproduces the identical digest
    o1b = adapter.handle_event(
        _event("request_preparation", "ev-1", **{**kw,
               "committed_revision": _rev(session)}),
        auth_context=_auth(), transactions=(baseline, second, first))
    assert o1b.proposal_digest == o1.proposal_digest
    # same event content under a different session scope -> different
    # digest (scope.session is bound into the payload)
    other = ContextSession(
        MemoryStore(), _auth(), _policy(), session_id="sess-other")
    _prime(other)
    other_adapter = _plan_adapter(other)
    o3 = other_adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="cold", committed_revision=_rev(other)),
        auth_context=_auth(), transactions=(baseline, first, second))
    assert o3.proposal_digest is not None
    assert o3.proposal_digest != o1.proposal_digest


def test_host_plan_reconcile_guards() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline = _txn("keep_now", 100, verified=100)
    compact = _txn("compact", 40)
    kw = dict(provenance="observed", cache_state="cold",
              committed_revision=_rev(session))
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", **kw),
        auth_context=_auth(), transactions=(baseline, compact))
    digest = outcome.proposal_digest or ""
    rev = _rev(session)

    def report(**over: object) -> HostAdoptionReport:
        base: dict[str, object] = {
            "proposal_digest": digest,
            "committed_revision": rev,
            "generation_id": 1,
            "candidate_outcomes": (CandidateOutcome(
                candidate_id="compact", furthest_stage="host_applied",
                reason_code="applied", host_confirmed=True),),
        }
        base.update(over)
        return HostAdoptionReport(**base)  # type: ignore[arg-type]

    # wrong report revision -> rejected before consuming
    with pytest.raises(ValueError, match="does not match"):
        adapter.reconcile_adoption(report(committed_revision=rev + 1))
    assert digest in adapter.pending_proposals
    # != 1 candidate -> malformed host input, rejected before consuming
    with pytest.raises(ValueError, match="malformed"):
        adapter.reconcile_adoption(report(candidate_outcomes=()))
    with pytest.raises(ValueError, match="malformed"):
        adapter.reconcile_adoption(report(candidate_outcomes=(
            CandidateOutcome("compact", "host_applied", "applied",
                             host_confirmed=True),
            CandidateOutcome("compact", "rejected", "denied"),)))
    # mismatched candidate id -> malformed
    with pytest.raises(ValueError, match="malformed"):
        adapter.reconcile_adoption(report(candidate_outcomes=(
            CandidateOutcome("restore", "host_applied", "applied",
                             host_confirmed=True),)))
    # int host_confirmed is not a real bool -> malformed (no host_applied
    # from an int)
    with pytest.raises(ValueError, match="malformed"):
        adapter.reconcile_adoption(report(candidate_outcomes=(
            CandidateOutcome("compact", "host_applied", "applied",
                             host_confirmed=1),)))  # type: ignore[arg-type]
    # a session revision that moved since the proposal -> rejected
    session.ingest(_ev("late", "later note"), _meta())
    with pytest.raises(ValueError, match="does not match"):
        adapter.reconcile_adoption(report(committed_revision=rev))
    # the failed reconciles never consumed the proposal; roll the session
    # back is impossible, so a fresh plan at the new revision proves the
    # old digest is still pending but bound to the stale revision
    assert digest in adapter.pending_proposals
    # a correct report at the ORIGINAL revision still fails the session
    # check; the proposal stays pending until session_end clears it
    end = adapter.handle_event(_event("session_end", "ev-end",
                                      committed_revision=_rev(session)))
    assert end.accepted is True
    assert adapter.pending_proposals == frozenset()


def test_host_plan_reconcile_success_and_replay() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline = _txn("keep_now", 100, verified=100)
    compact = _txn("compact", 40)
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="cold", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact))
    digest = outcome.proposal_digest or ""
    report = HostAdoptionReport(
        proposal_digest=digest,
        committed_revision=_rev(session),
        generation_id=1,
        candidate_outcomes=(CandidateOutcome(
            candidate_id="compact", furthest_stage="host_applied",
            reason_code="applied", host_confirmed=True),))
    receipt = adapter.reconcile_adoption(report)
    assert receipt.realised_count() == 1
    assert receipt.reconciliation == "applied"
    # replayed adoption of the consumed digest is rejected
    with pytest.raises(ValueError, match="unknown or invalidated"):
        adapter.reconcile_adoption(report)


def test_single_baseline_transaction_records_keep() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline = _txn("keep_now", 100, verified=100)
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="warm", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline,))
    assert outcome.accepted is True
    assert outcome.transaction is baseline
    assert outcome.proposal_digest is None
    record = outcome.decision_record
    assert record is not None
    assert (record.candidates_considered, record.candidates_chosen,
            record.candidates_rejected) == (0, 0, 0)
    assert record.reason_code == "keep_now"


def test_plan_mutates_no_session_state_or_receipts() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline = _txn("keep_now", 100, verified=100)
    compact = _txn("compact", 40)
    rev, receipts = _rev(session), len(session.receipts())
    adapter.handle_event(
        _event("request_preparation", "ev-1", provenance="observed",
               cache_state="cold", committed_revision=rev),
        auth_context=_auth(), transactions=(baseline, compact))
    assert _rev(session) == rev
    assert len(session.receipts()) == receipts
    assert session.state().branch == "main"


# ------------------------------------------------- horizon-priced planning


def _horizon_pair() -> tuple[HostTransaction, HostTransaction]:
    # keep_now: 90_000 rendered tokens, all verified-prefix; compact:
    # 60_000 rendered, fully rebuilt. cloud_cached/warm prices a future
    # read at the cached-read rate (100_000 utok/token), so per read the
    # baseline costs 9e9 and the compact 6e9 on top of one-time costs of
    # 9e9 (warm keep) and 6e10 (full rebuild) — the delta closes at
    # exactly 17 reads and flips at 18.
    return (
        _txn("keep_now", 90_000, verified=90_000),
        _txn("compact", 60_000, rebuild=60_000),
    )


def _horizon_event(session: ContextSession, event_id: str) -> LifecycleEvent:
    return _event("request_preparation", event_id, provenance="observed",
                  cache_state="warm", committed_revision=_rev(session))


def test_horizon_requires_transactions() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    with pytest.raises(ValueError, match="horizon requires transactions"):
        adapter.handle_event(
            _horizon_event(session, "ev-hz"), auth_context=_auth(),
            horizon=degenerate(3))
    with pytest.raises(ValueError, match="RemainingTurns"):
        adapter.handle_event(
            _horizon_event(session, "ev-hz"), auth_context=_auth(),
            transactions=(_txn("keep_now", 10, verified=10),),
            horizon="soon")  # type: ignore[arg-type]


def test_horizon_zero_and_seventeen_reads_keep_baseline() -> None:
    for reads in (0, 17):
        session = _session()
        _prime(session)
        adapter = _plan_adapter(session)
        baseline, compact = _horizon_pair()
        outcome = adapter.handle_event(
            _horizon_event(session, f"ev-h{reads}"),
            auth_context=_auth(), transactions=(baseline, compact),
            horizon=degenerate(reads))
        assert outcome.accepted is True
        # 0 reads: unchanged single-request pricing; 17 reads: the
        # amortised costs tie exactly and only a strictly cheaper
        # candidate may win
        assert outcome.transaction is baseline
        assert outcome.proposal_digest is None


def test_horizon_eighteen_reads_chooses_compact() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _horizon_pair()
    outcome = adapter.handle_event(
        _horizon_event(session, "ev-h18"),
        auth_context=_auth(), transactions=(baseline, compact),
        horizon=degenerate(18))
    assert outcome.transaction is compact
    assert outcome.proposal_digest is not None
    assert outcome.proposal_digest in adapter.pending_proposals


def test_horizon_uses_conservative_quantile_not_mean() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _horizon_pair()
    # mean is 250 reads but the 25% quantile is 0: no amortisation is
    # justified, so the warm keep still wins
    skewed = RemainingTurns(outcomes=((0, 750), (1000, 250)))
    assert skewed.expected_milli() == 250_000
    assert skewed.conservative_reads() == 0
    outcome = adapter.handle_event(
        _horizon_event(session, "ev-hq"),
        auth_context=_auth(), transactions=(baseline, compact),
        horizon=skewed)
    assert outcome.transaction is baseline
    # the same mass shifted so the quantile clears the threshold flips it
    session2 = _session()
    _prime(session2)
    adapter2 = _plan_adapter(session2)
    outcome2 = adapter2.handle_event(
        _horizon_event(session2, "ev-hq2"),
        auth_context=_auth(), transactions=_horizon_pair(),
        horizon=RemainingTurns(outcomes=((20, 750), (1000, 250))))
    assert outcome2.transaction is not None
    assert outcome2.transaction.action == "compact"


def _digest_fields(
    session: ContextSession,
    adapter: LifecycleAdapter,
    *,
    event_id: str,
    cache_state: str,
    winner: HostTransaction,
    limit: int = 200_000,
    future_reads: int | None = None,
) -> dict[str, object]:
    scope = session.scope
    fields: dict[str, object] = {
        "event_id": event_id,
        "scope": {
            "session": scope.session,
            "tenant": scope.tenant,
            "branch": scope.branch,
        },
        "generation": adapter.generation.config_digest(),
        "profile": "cloud_cached",
        "policy": session.policy.digest(),
        "committed_revision": _rev(session),
        "comparator": "keep_now",
        "cache_state": cache_state,
        "action": winner.action,
        "content_digest": winner.content_digest,
        "limit": limit,
        "economics": asdict(winner),
    }
    if future_reads is not None:
        fields["future_reads"] = future_reads
    return fields


def test_proposal_digest_gains_future_reads_only_with_horizon() -> None:
    session = _session()
    _prime(session)
    adapter = _plan_adapter(session)
    baseline, compact = _warm_pair()
    outcome = adapter.handle_event(
        _event("request_preparation", "ev-dg", provenance="observed",
               cache_state="cold", committed_revision=_rev(session)),
        auth_context=_auth(), transactions=(baseline, compact))
    assert outcome.proposal_digest is not None
    # the no-horizon digest is byte-identical to the pre-horizon field
    # set: no future_reads key may leak into it
    assert outcome.proposal_digest == sha256_canonical(_digest_fields(
        session, adapter, event_id="ev-dg", cache_state="cold",
        winner=compact))

    session2 = _session()
    _prime(session2)
    adapter2 = _plan_adapter(session2)
    baseline2, compact2 = _warm_pair()
    outcome2 = adapter2.handle_event(
        _event("request_preparation", "ev-dg", provenance="observed",
               cache_state="cold", committed_revision=_rev(session2)),
        auth_context=_auth(), transactions=(baseline2, compact2),
        horizon=degenerate(3))
    assert outcome2.proposal_digest is not None
    assert outcome2.proposal_digest == sha256_canonical(_digest_fields(
        session2, adapter2, event_id="ev-dg", cache_state="cold",
        winner=compact2, future_reads=3))
    assert outcome2.proposal_digest != outcome.proposal_digest
