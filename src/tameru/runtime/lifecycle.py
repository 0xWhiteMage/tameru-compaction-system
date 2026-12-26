"""Shared adaptive observation & adoption contract (C13, WP-P2-10).

``LifecycleAdapter`` is the single funnel through which host lifecycle
telemetry (request preparation, tool results, goal revisions, cache and
capacity changes, forced actions, restores, model switches, session end)
reaches the session runtime. Every event is authority-checked, generation-
checked and mapped onto the shared ``optional``/``forced`` step contract;
missing telemetry degrades to ``cache_state="unknown"`` — the deterministic
path — and never fabricates a cache hit.

A handled event yields a content-free ``DecisionRecord`` stamped
``adoption_status="adoption_unknown"`` plus a ``proposal_digest`` tracked
in ``pending_proposals``. Only a matching ``HostAdoptionReport`` — same
generation, known digest — reconciles through the C10 AD-10 funnel, where
``host_applied`` requires explicit ``host_confirmed=True``. Proposal is
never reported as applied.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from ..context_planner import v2 as _v2
from ..context_planner.v2 import adoption as _adoption
from ..foundation.digest import sha256_canonical, sha256_text
from ..model.records import AuthContext
from .session import ContextSession, SessionDecision

LIFECYCLE_EVENTS = (
    "request_preparation",
    "tool_result_consumed",
    "goal_revision_change",
    "cache_cold_or_prefix_invalidated",
    "capacity_pressure_change",
    "host_forced_action",
    "restore_keep_request",
    "model_switch",
    "session_end",
)

OBSERVATION_PROVENANCES = ("observed", "estimated", "unknown")

OUTCOME_REASONS = (
    "ok",
    "stale_generation",
    "foreign_authority",
    "generation_advanced",
    "telemetry_absent_deterministic",
    "session_closed",
    "security_rejected",
    "step_rejected",
    "stale_revision",
    "infeasible_comparator",
)


def _non_empty_str(value: object, name: str) -> None:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")


def _non_negative_int(value: object, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")


@dataclass(frozen=True)
class HostCapabilities:
    """What the host can actually observe and do — the degradation
    contract: unsupported telemetry falls back to the deterministic path
    instead of being invented."""

    supported_observations: frozenset[str] = frozenset()
    supported_operations: frozenset[str] = frozenset()

    def supports_observation(self, name: str) -> bool:
        return name in self.supported_observations

    def supports_operation(self, name: str) -> bool:
        return name in self.supported_operations


@dataclass(frozen=True)
class LifecycleGeneration:
    """One provider/model/template/tokenizer configuration epoch."""

    generation_id: int
    provider: str
    model: str
    chat_template_id: str
    tokenizer_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.generation_id, int) \
                or isinstance(self.generation_id, bool) \
                or self.generation_id < 1:
            raise ValueError("generation_id must be an integer >= 1")
        for name in ("provider", "model", "chat_template_id", "tokenizer_id"):
            _non_empty_str(getattr(self, name), name)

    def config_digest(self) -> str:
        return sha256_canonical({
            "generation_id": self.generation_id,
            "provider": self.provider,
            "model": self.model,
            "chat_template_id": self.chat_template_id,
            "tokenizer_id": self.tokenizer_id,
        })


@dataclass(frozen=True)
class LifecycleEvent:
    """One host lifecycle signal. ``authority_id`` is the optional
    single-commit-authority guard; ``committed_revision`` records the
    revision the host observed when emitting the event."""

    event_id: str
    event_type: str
    generation_id: int
    provenance: str
    committed_revision: int
    cache_state: str = "unknown"
    budget_current: int | None = None
    budget_target: int | None = None
    new_provider: str | None = None
    new_model: str | None = None
    new_template_id: str | None = None
    new_tokenizer_id: str | None = None
    authority_id: str = ""

    def __post_init__(self) -> None:
        _non_empty_str(self.event_id, "event_id")
        if self.event_type not in LIFECYCLE_EVENTS:
            raise ValueError(f"unknown lifecycle event_type: {self.event_type!r}")
        if not isinstance(self.generation_id, int) \
                or isinstance(self.generation_id, bool) \
                or self.generation_id < 1:
            raise ValueError("generation_id must be an integer >= 1")
        if self.provenance not in OBSERVATION_PROVENANCES:
            raise ValueError(f"unknown provenance: {self.provenance!r}")
        _non_negative_int(self.committed_revision, "committed_revision")
        if self.cache_state not in _v2.CACHE_STATES:
            raise ValueError(f"unknown cache_state: {self.cache_state!r}")
        for name in ("budget_current", "budget_target"):
            value = getattr(self, name)
            if value is not None:
                _non_negative_int(value, name)
        for name in ("new_provider", "new_model", "new_template_id",
                     "new_tokenizer_id"):
            value = getattr(self, name)
            if value is not None:
                _non_empty_str(value, name)
        if not isinstance(self.authority_id, str):
            raise ValueError("authority_id must be a string")


@dataclass(frozen=True)
class HostAdoptionReport:
    """The host's post-hoc account of what it actually did with a pending
    proposal — the only path from ``adoption_unknown`` to ``applied``."""

    proposal_digest: str
    committed_revision: int
    generation_id: int
    candidate_outcomes: tuple[_adoption.CandidateOutcome, ...]
    cache_state_at_apply: str = "unknown"

    def __post_init__(self) -> None:
        _non_empty_str(self.proposal_digest, "proposal_digest")
        _non_negative_int(self.committed_revision, "committed_revision")
        if not isinstance(self.generation_id, int) \
                or isinstance(self.generation_id, bool) \
                or self.generation_id < 1:
            raise ValueError("generation_id must be an integer >= 1")
        if not isinstance(self.candidate_outcomes, (tuple, list)) \
                or not all(
                    isinstance(o, _adoption.CandidateOutcome)
                    for o in self.candidate_outcomes):
            raise ValueError(
                "candidate_outcomes must be CandidateOutcome instances")
        object.__setattr__(
            self, "candidate_outcomes", tuple(self.candidate_outcomes))
        if self.cache_state_at_apply not in _v2.CACHE_STATES:
            raise ValueError(
                f"unknown cache_state_at_apply: {self.cache_state_at_apply!r}")


@dataclass(frozen=True)
class LifecycleOutcome:
    """The result of one ``handle_event`` call — every field total."""

    accepted: bool
    reason: str
    generation_id: int
    proposal_digest: str | None
    decision_record: _v2.DecisionRecord | None
    session_decision: SessionDecision | None
    invalidated_proposals: int = 0
    transaction: _v2.HostTransaction | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.accepted, bool):
            raise ValueError("accepted must be a bool")
        if self.reason not in OUTCOME_REASONS:
            raise ValueError(f"unknown outcome reason: {self.reason!r}")
        if not isinstance(self.generation_id, int) \
                or isinstance(self.generation_id, bool) \
                or self.generation_id < 1:
            raise ValueError("generation_id must be an integer >= 1")
        if self.proposal_digest is not None:
            _non_empty_str(self.proposal_digest, "proposal_digest")
        _non_negative_int(self.invalidated_proposals, "invalidated_proposals")
        if self.transaction is not None \
                and not isinstance(self.transaction, _v2.HostTransaction):
            raise ValueError("transaction must be a HostTransaction")


class LifecycleAdapter:
    """Binds one ``ContextSession`` to one ``LifecycleGeneration`` under a
    single commit authority. Telemetry the host cannot supply degrades to
    the deterministic path; proposals stay ``adoption_unknown`` until a
    matching host report reconciles them."""

    def __init__(
        self,
        session: ContextSession,
        *,
        generation: LifecycleGeneration,
        capabilities: HostCapabilities | None = None,
        commit_authority_id: str = "host-primary",
    ) -> None:
        if not isinstance(generation, LifecycleGeneration):
            raise ValueError("generation must be a LifecycleGeneration")
        _non_empty_str(commit_authority_id, "commit_authority_id")
        self._session = session
        self._generation = generation
        self._capabilities = (
            capabilities if capabilities is not None else HostCapabilities())
        self._commit_authority_id = commit_authority_id
        self._closed = False
        # digest -> None for legacy step proposals, or
        # (committed_revision, winner.action) for host transaction plans
        self._pending_proposals: dict[str, tuple[int, str] | None] = {}

    @property
    def generation(self) -> LifecycleGeneration:
        return self._generation

    @property
    def capabilities(self) -> HostCapabilities:
        return self._capabilities

    @property
    def commit_authority_id(self) -> str:
        return self._commit_authority_id

    @property
    def pending_proposals(self) -> frozenset[str]:
        return frozenset(self._pending_proposals)

    @property
    def closed(self) -> bool:
        return self._closed

    def handle_event(
        self,
        event: LifecycleEvent,
        *,
        auth_context: AuthContext | None = None,
        transactions: tuple[_v2.HostTransaction, ...] = (),
        cost_profile: str = "cloud_cached",
        capacity_tokens: int | None = None,
        output_reserve: int = 0,
        horizon: _v2.RemainingTurns | None = None,
    ) -> LifecycleOutcome:
        """Route one lifecycle event through the shared decision contract.

        Fail-closed order: argument validation → closed session → foreign
        authority → stale generation → session_end/model_switch
        short-circuits → telemetry degradation → optional/forced step →
        security gate → proposal registration → content-free decision
        record. ``transactions`` is the opt-in host-planning branch: the
        host supplies whole pre-screened rendered transactions and gets a
        proposal back — the engine never executes them. ``horizon`` is a
        ``RemainingTurns`` distribution over the turns still to come; it
        is only meaningful on the transaction-planning branch and prices
        every candidate over ``conservative_reads()`` future reads.
        """
        profile = _v2.PROFILES.get(cost_profile)
        if profile is None:
            raise ValueError(f"unknown cost_profile: {cost_profile!r}")
        if not isinstance(transactions, tuple) or len(transactions) > 64 \
                or not all(
                    isinstance(t, _v2.HostTransaction)
                    for t in transactions):
            raise ValueError(
                "transactions must be a tuple of at most 64 "
                "HostTransaction values")
        if capacity_tokens is not None:
            _non_negative_int(capacity_tokens, "capacity_tokens")
        _non_negative_int(output_reserve, "output_reserve")
        if not transactions \
                and (capacity_tokens is not None or output_reserve):
            raise ValueError(
                "capacity_tokens/output_reserve require transactions")
        if horizon is not None:
            if not isinstance(horizon, _v2.RemainingTurns):
                raise ValueError("horizon must be a RemainingTurns")
            if not transactions:
                raise ValueError("horizon requires transactions")
        if transactions:
            if auth_context is None:
                raise ValueError(
                    "transactions require an explicit auth_context")
            if event.event_type in ("session_end", "model_switch"):
                raise ValueError(
                    "transactions are not valid on "
                    "session_end/model_switch")
            if len({(t.action, t.content_digest)
                    for t in transactions}) != len(transactions):
                raise ValueError(
                    "duplicate (action, content_digest) in transactions")
            if any(t.action not in ("compact", "restore", "update")
                   for t in transactions[1:]):
                raise ValueError(
                    "only transactions[0] may carry a comparator action")
        if self._closed:
            return self._outcome(False, "session_closed")
        if event.authority_id and event.authority_id != self._commit_authority_id:
            return self._outcome(False, "foreign_authority")
        if event.generation_id != self._generation.generation_id:
            return self._outcome(False, "stale_generation")
        if event.event_type == "session_end":
            cleared = len(self._pending_proposals)
            self._pending_proposals.clear()
            self._closed = True
            return self._outcome(
                True, "session_closed", invalidated_proposals=cleared)
        if event.event_type == "model_switch":
            self._generation = LifecycleGeneration(
                generation_id=self._generation.generation_id + 1,
                provider=event.new_provider or self._generation.provider,
                model=event.new_model or self._generation.model,
                chat_template_id=(
                    event.new_template_id or self._generation.chat_template_id),
                tokenizer_id=(
                    event.new_tokenizer_id or self._generation.tokenizer_id))
            cleared = len(self._pending_proposals)
            self._pending_proposals.clear()
            return self._outcome(
                True, "generation_advanced",
                invalidated_proposals=cleared)

        effective_cache_state = event.cache_state
        if event.provenance == "unknown" or (
            effective_cache_state != "unknown"
            and not self._capabilities.supports_observation("cache_state")
        ):
            effective_cache_state = "unknown"
        step_event_kind = (
            "forced" if event.event_type == "host_forced_action" else "optional")

        if transactions:
            return self._plan_transactions(
                event, auth_context, transactions, profile,
                effective_cache_state, step_event_kind,
                capacity_tokens, output_reserve, horizon)

        decision = self._session.step(
            event_kind=step_event_kind,
            cache_state=effective_cache_state,
            auth_context=auth_context,
            cost_profile=profile)
        if decision.security_reject:
            return LifecycleOutcome(
                accepted=False, reason="security_rejected",
                generation_id=self._generation.generation_id,
                proposal_digest=None, decision_record=None,
                session_decision=decision)
        if decision.projection is None:
            # a refused step (budget, wire fit, fail-open lossy) earns no
            # adoptable digest — report the rejection, keep the decision
            return LifecycleOutcome(
                accepted=False, reason="step_rejected",
                generation_id=self._generation.generation_id,
                proposal_digest=None, decision_record=None,
                session_decision=decision)

        policy_id = self._session.policy.digest()[:16]
        plan = decision.planner
        chosen = len(plan.chosen) if plan is not None else 0
        rejected = plan.rejected_count if plan is not None else 0
        considered = chosen + rejected
        comparator = (
            plan.comparator if plan is not None
            else ("keep_now" if step_event_kind == "optional"
                  else "actual_host_fallback"))
        proposal_digest = _adoption.proposal_digest_for(
            (_adoption.ProposalCandidate(
                candidate_id=event.event_id,
                action="planner-act" if decision.acted else "keep",
                position=decision.revision,
                content_digest=decision.receipt.output_digest,
                provenance=(
                    f"lifecycle:{event.event_type}:{event.provenance}"
                    f":profile={profile.name}"),
            ),),
            policy_id=policy_id,
            parent_revision=decision.revision)
        self._pending_proposals[proposal_digest] = None

        record = _v2.DecisionRecord(
            correlation_id=sha256_text(event.event_id),
            policy_id=policy_id,
            reason_code=(
                decision.receipt.reason_codes[0].replace("-", "_")
                if decision.receipt.reason_codes else "ok"),
            event_kind=step_event_kind,
            event_source=event.event_type,
            cache_state=effective_cache_state,
            comparator=comparator,
            budget_current=(
                event.budget_current
                if event.budget_current is not None else 0),
            budget_target=(
                event.budget_target
                if event.budget_target is not None
                else self._session.policy.budget_tokens),
            candidates_considered=considered,
            candidates_chosen=chosen,
            candidates_rejected=rejected,
            acted=decision.acted,
            adoption_status="adoption_unknown",
        )
        _v2.assert_content_free(record.to_dict())
        return LifecycleOutcome(
            accepted=True,
            reason=(
                "telemetry_absent_deterministic"
                if event.provenance == "unknown" else "ok"),
            generation_id=self._generation.generation_id,
            proposal_digest=proposal_digest,
            decision_record=record,
            session_decision=decision)

    def reconcile_adoption(
        self, report: HostAdoptionReport
    ) -> _adoption.AdoptionReceipt:
        """Reconcile one host adoption report against the pending proposal.

        Stale generations and unknown/invalidated digests are rejected
        before delegating to the C10 AD-10 funnel — ``host_applied``
        without ``host_confirmed=True`` raises ``ValueError`` there.
        """
        if report.generation_id != self._generation.generation_id:
            raise ValueError("stale generation")
        if report.proposal_digest not in self._pending_proposals:
            raise ValueError("unknown or invalidated proposal_digest")
        plan_meta = self._pending_proposals[report.proposal_digest]
        if plan_meta is not None:
            # host transaction plans bind (revision, action): the report
            # must name exactly that action at the proposal's revision,
            # against an unchanged session, with a real bool confirmation
            expected_revision, expected_action = plan_meta
            sole = (report.candidate_outcomes[0]
                    if len(report.candidate_outcomes) == 1 else None)
            if (report.committed_revision != expected_revision
                    or self._session.state().revision != expected_revision):
                raise ValueError(
                    "host plan report does not match the proposal")
            if (sole is None
                    or sole.candidate_id != expected_action
                    or type(sole.host_confirmed) is not bool):
                raise ValueError(
                    "host plan report is malformed")
        scope = self._session.scope
        receipt = _adoption.reconcile(
            report.candidate_outcomes,
            session_scope=f"{scope.tenant or 'default'}:{scope.branch}",
            branch=self._session.state().branch,
            parent_revision=report.committed_revision,
            proposal_digest=report.proposal_digest,
            cache_state_at_apply=report.cache_state_at_apply,
            config_digest=self._generation.config_digest())
        self._pending_proposals.pop(report.proposal_digest)
        return receipt

    def _plan_transactions(
        self,
        event: LifecycleEvent,
        auth_context: AuthContext | None,
        transactions: tuple[_v2.HostTransaction, ...],
        profile: _v2.CostProfile,
        effective_cache_state: str,
        step_event_kind: str,
        capacity_tokens: int | None,
        output_reserve: int,
        horizon: _v2.RemainingTurns | None,
    ) -> LifecycleOutcome:
        """Opt-in host transaction planning — a proposal, never execution.

        Pure read path: no ``session.step``, no restore, no blob access,
        no state mutation beyond registering a pending proposal digest.
        The host re-verifies eligibility, rights and feasibility before
        acting; this branch only prices whole transactions against the
        event's comparator and reports the cheapest feasible one.
        """
        if auth_context is None \
                or self._session.check_read_auth(auth_context, "read") \
                is not None:
            return self._outcome(False, "security_rejected")
        if event.committed_revision != self._session.state().revision:
            return self._outcome(False, "stale_revision")

        # cache credit only for host-observed telemetry on observed
        # events; an invalidation event forces cold, anything else is
        # priced as unknown — estimated cache earns no reuse
        if event.event_type == "cache_cold_or_prefix_invalidated":
            cache = "cold"
        elif event.provenance != "observed":
            cache = "unknown"
        else:
            cache = effective_cache_state

        baseline = transactions[0]
        comparator = _v2.comparator_for(_v2.DecisionContext(
            step_event_kind, cache,
            "enabled" if self._capabilities.supports_operation(
                "stock_action") else "disabled",
            baseline.rendered_tokens, 1))
        if baseline.action != comparator:
            return self._outcome(False, "infeasible_comparator")

        policy = self._session.policy
        if capacity_tokens is not None:
            limit = min(policy.budget_tokens,
                        capacity_tokens - output_reserve)
        else:
            limit = policy.budget_tokens - output_reserve
        if baseline.rendered_tokens > limit:
            # the host must supply a feasible forced baseline — never
            # silently authorise a loss-making comparator
            return self._outcome(False, "infeasible_comparator")

        # turns still to come after this request, priced identically
        # for the baseline and every candidate
        future_reads = (
            horizon.conservative_reads() if horizon is not None else 0)
        winner = baseline
        best = baseline.net_cost(profile, cache, future_reads=future_reads)
        for candidate in sorted(
                transactions[1:],
                key=lambda c: (c.action, c.content_digest)):
            if candidate.rendered_tokens > limit:
                # an unservable transaction is never priced or selected —
                # no score justifies a prompt the budget cannot carry
                continue
            if candidate.action == "restore" \
                    and not auth_context.permits("restore"):
                continue
            if candidate.action == "update" \
                    and not auth_context.permits("commit"):
                continue
            cost = candidate.net_cost(
                profile, cache, future_reads=future_reads)
            if cost < best:
                winner, best = candidate, cost

        considered = len(transactions) - 1
        policy_id = policy.digest()[:16]
        if winner is baseline:
            chosen, rejected = 0, considered
            reason_code = (
                "keep_now" if comparator == "keep_now" else "host_fallback")
            proposal_digest = None
            acted = False
            adoption_status = "applied"
        else:
            chosen, rejected = 1, considered - 1
            reason_code = winner.action
            scope = self._session.scope
            digest_fields: dict[str, object] = {
                "event_id": event.event_id,
                "scope": {
                    "session": scope.session,
                    "tenant": scope.tenant,
                    "branch": scope.branch,
                },
                "generation": self._generation.config_digest(),
                "profile": profile.name,
                "policy": policy.digest(),
                "committed_revision": event.committed_revision,
                "comparator": comparator,
                "cache_state": cache,
                "action": winner.action,
                "content_digest": winner.content_digest,
                "limit": limit,
                "economics": asdict(winner),
            }
            if horizon is not None:
                # horizon-priced plans name their read count so two
                # horizons can never alias one proposal digest; without
                # a horizon the digest stays byte-identical to before
                digest_fields["future_reads"] = future_reads
            proposal_digest = sha256_canonical(digest_fields)
            self._pending_proposals[proposal_digest] = (
                event.committed_revision, winner.action)
            acted = True
            adoption_status = "adoption_unknown"

        record = _v2.DecisionRecord(
            correlation_id=sha256_text(event.event_id),
            policy_id=policy_id,
            reason_code=reason_code,
            event_kind=step_event_kind,
            event_source=event.event_type,
            cache_state=cache,
            comparator=comparator,
            budget_current=baseline.rendered_tokens,
            budget_target=(
                event.budget_target
                if event.budget_target is not None else limit),
            candidates_considered=considered,
            candidates_chosen=chosen,
            candidates_rejected=rejected,
            acted=acted,
            adoption_status=adoption_status,
        )
        _v2.assert_content_free(record.to_dict())
        return LifecycleOutcome(
            accepted=True, reason="ok",
            generation_id=self._generation.generation_id,
            proposal_digest=proposal_digest,
            decision_record=record,
            session_decision=None,
            transaction=winner)

    def _outcome(
        self,
        accepted: bool,
        reason: str,
        *,
        invalidated_proposals: int = 0,
    ) -> LifecycleOutcome:
        return LifecycleOutcome(
            accepted=accepted, reason=reason,
            generation_id=self._generation.generation_id,
            proposal_digest=None, decision_record=None,
            session_decision=None,
            invalidated_proposals=invalidated_proposals)
