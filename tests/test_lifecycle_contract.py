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

import pytest

from tameru.api import (
    ContextSession,
    HostAdoptionReport,
    HostCapabilities,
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
    assert_content_free,
)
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
