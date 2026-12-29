"""Model-facing context tools (C13, WP-P2-09).

``ContextToolHandler`` is the ONLY path by which model output can reach
canonical intent state: every call is scope-checked, revision-checked,
quota-limited and coalesced, and ``context.update_intent`` hard-codes
``Authority.ASSISTANT`` + ``pinned=False`` + no host grants so tool
output can never exceed ``model_proposal`` authority. ``context.pin``
never mutates state — it queues a ``PinRequest`` that only a
user-authority ingest can adopt.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..evidence.recall import MAX_CONTEXT_LINES, MAX_QUERY_CHARS
from ..foundation.digest import sha256_canonical
from ..intent.state import STATE_KINDS
from ..model.authority import Authority
from ..model.records import AuthContext
from ..storage.port import Rejected
from .session import ContextSession, IngestEvent, TrustedIngestMeta

TOOL_NAMES = (
    "context.inspect",
    "context.propose",
    "context.restore",
    "context.recall",
    "context.search",
    "context.pin",
    "context.update_intent",
)

TOOL_STATUSES = ("accepted", "rejected", "deferred")

TOOL_REASONS = (
    "ok",
    "stale_revision",
    "foreign_scope",
    "unknown_tool",
    "malformed_arguments",
    "quota_exceeded",
    "cooldown_active",
    "coalesced",
    "authority_insufficient",
    "revoked_or_blocked",
    "unauthorised",
    "pin_request_queued",
    "proposal_deferred",
    "verification_rejected",
)

_UPDATE_OPS = (
    "add", "update", "invalidate", "reopen", "block", "supersede",
    "retract", "complete",
)

_PROPOSE_ACTIONS = ("compact", "keep")

# Session reject reasons are hyphenated on the wire; normalise to the
# underscored tool vocabulary before matching the authority class.
_AUTHORITY_REJECT_REASONS = frozenset({
    "authority_insufficient",
    "unauthorised",
    "permission_requires_host_authority",
})

_ALLOWED_ARGS: dict[str, frozenset[str]] = {
    "context.inspect": frozenset(),
    "context.propose": frozenset({"action"}),
    "context.restore": frozenset({"ref_id", "start", "end"}),
    "context.recall": frozenset({"query", "limit"}),
    "context.search": frozenset({
        "ref_id", "pattern", "regex", "case_sensitive",
        "start_line", "end_line", "context_lines", "limit",
    }),
    "context.pin": frozenset({"target_id", "reason"}),
    "context.update_intent": frozenset(
        {"op", "target_id", "kind", "content", "evidence_refs"}),
}


@dataclass(frozen=True)
class ToolBudget:
    """Per-revision tool-loop limits."""

    max_calls_per_revision: int = 8
    cooldown_turns: int = 2
    max_restore_bytes: int = 16_384
    max_payload_chars: int = 8_192

    def __post_init__(self) -> None:
        if self.max_calls_per_revision < 1:
            raise ValueError("max_calls_per_revision must be >= 1")
        if self.cooldown_turns < 0:
            raise ValueError("cooldown_turns must be >= 0")
        if self.max_restore_bytes < 1:
            raise ValueError("max_restore_bytes must be >= 1")
        if self.max_payload_chars < 1:
            raise ValueError("max_payload_chars must be >= 1")


@dataclass(frozen=True)
class ToolRequest:
    """One model-issued tool call, bound to an expected scope+revision."""

    tool: str
    expected_revision: int
    scope_tenant: str
    scope_branch: str
    arguments: dict[str, Any]
    coalesce_key: str | None = None
    tokens_used: int = 0


@dataclass(frozen=True)
class ToolResponse:
    """The total outcome of one tool call — counters are cumulative."""

    status: str
    tool: str
    reason: str
    revision: int
    data: dict[str, Any]
    turns_counted: int
    tokens_counted: int


@dataclass(frozen=True)
class PinRequest:
    """A model-proposed pin awaiting user authority — never self-applied."""

    target_id: str
    revision: int
    reason: str
    authority: str = "model_proposal"


class ContextToolHandler:
    """Scope/revision/quota/coalescing gate in front of ``ContextSession``.

    One damping clock (``_last_damped_turn``) is shared with C10
    hysteresis via :meth:`record_planner_action`, so tool cooldown and
    planner damping cannot double-throttle or be bypassed independently.
    """

    def __init__(
        self,
        session: ContextSession,
        *,
        budget: ToolBudget | None = None,
        blocked_refs: frozenset[str] = frozenset(),
    ) -> None:
        self._session = session
        self._budget = budget if budget is not None else ToolBudget()
        self._blocked_refs = set(blocked_refs)
        self.turns_counted = 0
        self.tokens_counted = 0
        self._turn = 0
        self._last_damped_turn: int | None = None
        self._calls_by_revision: dict[int, int] = {}
        self._coalesced_keys: set[tuple[int, str, str]] = set()
        self._pending_pin_requests: list[PinRequest] = []

    # ------------------------------------------------------------ surface

    @property
    def pending_pin_requests(self) -> tuple[PinRequest, ...]:
        return tuple(self._pending_pin_requests)

    def advance_turn(self, n: int = 1) -> int:
        """Advance the damping clock by ``n`` conversation turns."""
        if n < 0:
            raise ValueError("n must be >= 0")
        self._turn += n
        return self._turn

    def record_planner_action(self) -> None:
        """Record a C10 planner damping action on the shared clock."""
        self._last_damped_turn = self._turn

    def block_ref(self, ref_id: str) -> None:
        """Mark a blob ref revoked/poisoned/superseded for restore."""
        self._blocked_refs.add(ref_id)

    # ------------------------------------------------------------- handle

    def handle(
        self,
        request: ToolRequest,
        *,
        auth_context: AuthContext | None = None,
    ) -> ToolResponse:
        tokens = request.tokens_used
        if not isinstance(tokens, int):
            tokens = 0
        self.turns_counted += 1
        self.tokens_counted += max(0, tokens)

        if request.tool not in TOOL_NAMES:
            return self._respond("rejected", request.tool, "unknown_tool")
        if (
            not isinstance(request.arguments, dict)
            or not isinstance(tokens, int)
            or tokens < 0
            or (
                request.coalesce_key is not None
                and not isinstance(request.coalesce_key, str)
            )
        ):
            return self._respond(
                "rejected", request.tool, "malformed_arguments")

        scope = self._session.scope
        request_tenant = request.scope_tenant or None
        if (
            request_tenant != scope.tenant
            or request.scope_branch != scope.branch
            or (
                auth_context is not None
                and (
                    auth_context.branch != scope.branch
                    or auth_context.tenant != scope.tenant
                )
            )
        ):
            return self._respond("rejected", request.tool, "foreign_scope")

        revision = self._session.state().revision
        if request.expected_revision != revision:
            return self._respond("rejected", request.tool, "stale_revision")

        calls = self._calls_by_revision.get(revision, 0)
        if calls >= self._budget.max_calls_per_revision:
            return self._respond("deferred", request.tool, "quota_exceeded")
        self._calls_by_revision[revision] = calls + 1

        if request.coalesce_key is not None:
            key = (revision, request.tool, request.coalesce_key)
            if key in self._coalesced_keys:
                return self._respond("deferred", request.tool, "coalesced")
            self._coalesced_keys.add(key)

        return self._dispatch(request, auth_context=auth_context)

    # ------------------------------------------------------------ dispatch

    def _dispatch(
        self,
        request: ToolRequest,
        *,
        auth_context: AuthContext | None,
    ) -> ToolResponse:
        tool = request.tool
        args = request.arguments
        assert isinstance(args, dict)  # validated in handle()
        if not set(args) <= _ALLOWED_ARGS[tool]:
            return self._respond(
                "rejected", tool, "malformed_arguments")
        if tool == "context.inspect":
            return self._inspect()
        if tool == "context.propose":
            return self._propose(args, auth_context=auth_context)
        if tool == "context.restore":
            return self._restore(args, auth_context=auth_context)
        if tool == "context.recall":
            return self._recall(args, auth_context=auth_context)
        if tool == "context.search":
            return self._search(args, auth_context=auth_context)
        if tool == "context.pin":
            return self._pin(args)
        return self._update_intent(args, auth_context=auth_context)

    def _inspect(self) -> ToolResponse:
        state = self._session.state()
        cooldown_remaining = 0
        if self._last_damped_turn is not None:
            cooldown_remaining = max(
                0,
                self._budget.cooldown_turns
                - (self._turn - self._last_damped_turn),
            )
        records = [
            {
                "record_id": r.record_id,
                "kind": r.kind,
                "status": r.status,
                "authority": r.authority,
                "pinned": r.pinned,
            }
            for r in state.records
            if r.current
        ]
        return self._respond(
            "accepted",
            "context.inspect",
            "ok",
            data={
                "branch": state.branch,
                "revision": state.revision,
                "records": records,
                "pending_pin_requests": len(self._pending_pin_requests),
                "cooldown_remaining": cooldown_remaining,
            },
        )

    def _propose(
        self,
        args: dict[str, Any],
        *,
        auth_context: AuthContext | None,
    ) -> ToolResponse:
        action = args.get("action")
        if not isinstance(action, str) or action not in _PROPOSE_ACTIONS:
            return self._respond(
                "rejected", "context.propose", "malformed_arguments")
        if (
            self._last_damped_turn is not None
            and (self._turn - self._last_damped_turn)
            < self._budget.cooldown_turns
        ):
            return self._respond(
                "deferred", "context.propose", "cooldown_active")
        decision = self._session.step(
            event_kind="optional", auth_context=auth_context)
        if decision.security_reject:
            return self._respond(
                "rejected", "context.propose", "unauthorised")
        if decision.acted:
            self._last_damped_turn = self._turn
            return self._respond(
                "accepted",
                "context.propose",
                "ok",
                data={"acted": True, "revision": decision.revision},
            )
        if action == "compact":
            self._last_damped_turn = self._turn
        return self._respond(
            "deferred",
            "context.propose",
            "proposal_deferred",
            data={"acted": False, "revision": decision.revision},
        )

    def _restore(
        self,
        args: dict[str, Any],
        *,
        auth_context: AuthContext | None,
    ) -> ToolResponse:
        ref_id = args.get("ref_id")
        start = args.get("start", 0)
        end = args.get("end")
        if (
            not isinstance(ref_id, str)
            or not ref_id
            or not _is_nonneg_int(start)
            or (end is not None and not _is_nonneg_int(end))
            or (isinstance(end, int) and end < start)
            or (
                isinstance(end, int)
                and end - start > self._budget.max_restore_bytes
            )
        ):
            return self._respond(
                "rejected", "context.restore", "malformed_arguments")
        effective_end = (
            end if end is not None else start + self._budget.max_restore_bytes
        )
        if ref_id in self._blocked_refs:
            return self._respond(
                "rejected", "context.restore", "revoked_or_blocked")
        # Dead payloads stay unrestorable through the model-facing door:
        # the session's local dead refs unioned with scope-level tombstones
        # cover refs tied by digest to a dead record version (retracted or
        # replaced instructions) and refs cited only by dead current records,
        # even from a sibling session in the same scope. The host-level
        # ``ContextSession.restore`` stays exact.
        effective_auth = (
            auth_context if auth_context is not None else self._session._auth)
        if not effective_auth.permits("restore"):
            return self._respond(
                "rejected", "context.restore", "unauthorised")
        dead_refs = self._session._effective_dead_payload_refs(effective_auth)
        if isinstance(dead_refs, Rejected):
            reason = (
                "unauthorised" if dead_refs.reason == "unauthorised"
                else "storage_unavailable")
            return self._respond("rejected", "context.restore", reason)
        if ref_id in dead_refs:
            return self._respond(
                "rejected", "context.restore", "revoked_or_blocked")
        if ref_id not in self._session._session_owned_refs():
            return self._respond(
                "rejected", "context.restore", "unauthorised")
        result = self._session.restore(
            ref_id, start, effective_end, auth_context=auth_context,
            allow_dead=False)
        if (
            isinstance(result, Rejected)
            and result.detail == "bad_range"
            and end is None
        ):
            # Blob shorter than the default window: the remainder is
            # still below max_restore_bytes, so read it open-ended.
            result = self._session.restore(
                ref_id, start, None, auth_context=auth_context,
                allow_dead=False)
        if isinstance(result, Rejected):
            return self._respond(
                "rejected", "context.restore", "unauthorised")
        raw, labelled = result
        return self._respond(
            "accepted",
            "context.restore",
            "ok",
            data={
                "ref_id": ref_id,
                "byte_length": len(raw),
                "quarantined_lines": sum(
                    1 for line in labelled if line.quarantined),
                "lines": [line.text for line in labelled],
            },
        )

    def _recall(
        self,
        args: dict[str, Any],
        *,
        auth_context: AuthContext | None,
    ) -> ToolResponse:
        query = args.get("query")
        limit = args.get("limit", 5)
        if (
            not isinstance(query, str)
            or not query
            or len(query) > self._budget.max_payload_chars
            or len(query) > MAX_QUERY_CHARS
            or isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 20
        ):
            return self._respond(
                "rejected", "context.recall", "malformed_arguments")
        outcome = self._session.recall(
            query,
            limit=limit,
            max_bytes=self._budget.max_restore_bytes,
            exclude_refs=frozenset(self._blocked_refs),
            auth_context=auth_context)
        if isinstance(outcome, Rejected):
            return self._respond(
                "rejected", "context.recall", "unauthorised")
        return self._respond(
            "accepted",
            "context.recall",
            "ok",
            data={
                "hits": [
                    {
                        "ref_id": hit.ref_id,
                        "start": hit.start,
                        "end": hit.end,
                        "lines": [line.text for line in hit.lines],
                        "quarantined_lines": sum(
                            1 for line in hit.lines if line.quarantined),
                    }
                    for hit in outcome.hits
                ],
                "truncated": outcome.truncated,
                "unmatched_terms": list(outcome.unmatched_terms),
            },
        )

    def _search(
        self,
        args: dict[str, Any],
        *,
        auth_context: AuthContext | None,
    ) -> ToolResponse:
        ref_id = args.get("ref_id")
        pattern = args.get("pattern")
        regex = args.get("regex", False)
        case_sensitive = args.get("case_sensitive", False)
        start_line = args.get("start_line", 1)
        end_line = args.get("end_line")
        context_lines = args.get("context_lines", 0)
        limit = args.get("limit", 20)
        if (
            not isinstance(ref_id, str)
            or not ref_id
            or not isinstance(pattern, str)
            or not pattern
            or len(pattern) > self._budget.max_payload_chars
            or len(pattern) > MAX_QUERY_CHARS
            or regex is not False
            or not isinstance(case_sensitive, bool)
            or isinstance(start_line, bool)
            or not isinstance(start_line, int)
            or start_line < 1
            or (
                end_line is not None
                and (
                    isinstance(end_line, bool)
                    or not isinstance(end_line, int)
                    or end_line < start_line
                )
            )
            or isinstance(context_lines, bool)
            or not isinstance(context_lines, int)
            or not 0 <= context_lines <= MAX_CONTEXT_LINES
            or isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 20
        ):
            return self._respond(
                "rejected", "context.search", "malformed_arguments")
        if ref_id in self._blocked_refs:
            return self._respond(
                "rejected", "context.search", "revoked_or_blocked")
        effective_auth = (
            auth_context if auth_context is not None else self._session._auth)
        if not effective_auth.permits("restore"):
            return self._respond(
                "rejected", "context.search", "unauthorised")
        dead_refs = self._session._effective_dead_payload_refs(effective_auth)
        if isinstance(dead_refs, Rejected):
            reason = (
                "unauthorised" if dead_refs.reason == "unauthorised"
                else "storage_unavailable")
            return self._respond("rejected", "context.search", reason)
        if ref_id in dead_refs:
            return self._respond(
                "rejected", "context.search", "revoked_or_blocked")
        if ref_id not in self._session._session_owned_refs():
            return self._respond(
                "rejected", "context.search", "unauthorised")
        try:
            outcome = self._session.search_original(
                ref_id,
                pattern,
                regex=regex,
                case_sensitive=case_sensitive,
                start_line=start_line,
                end_line=end_line,
                context_lines=context_lines,
                limit=limit,
                max_bytes=self._budget.max_restore_bytes,
                block_dead=True,
                auth_context=auth_context,
            )
        except ValueError:
            return self._respond(
                "rejected", "context.search", "malformed_arguments")
        if isinstance(outcome, Rejected):
            reason = (
                "revoked_or_blocked" if outcome.detail == "revoked_or_blocked"
                else "unauthorised"
            )
            return self._respond("rejected", "context.search", reason)
        return self._respond(
            "accepted",
            "context.search",
            "ok",
            data={
                "ref_id": outcome.ref_id,
                "total_matches": outcome.total_matches,
                "line_count": outcome.line_count,
                "truncated": outcome.truncated,
                "quarantined_lines": sum(
                    1 for hit in outcome.hits if hit.line.quarantined),
                "hits": [
                    {
                        "line_number": hit.line_number,
                        "start": hit.start,
                        "end": hit.end,
                        "matched": hit.matched,
                        "text": hit.line.text,
                    }
                    for hit in outcome.hits
                ],
            },
        )

    def _pin(self, args: dict[str, Any]) -> ToolResponse:
        target_id = args.get("target_id")
        reason = args.get("reason")
        if (
            not isinstance(target_id, str)
            or not target_id
            or not isinstance(reason, str)
            or not reason
            or len(reason) > self._budget.max_payload_chars
        ):
            return self._respond(
                "rejected", "context.pin", "malformed_arguments")
        state = self._session.state()
        if state.record(target_id) is None:
            return self._respond(
                "rejected", "context.pin", "malformed_arguments")
        self._pending_pin_requests.append(PinRequest(
            target_id=target_id,
            revision=state.revision,
            reason=reason,
            authority="model_proposal",
        ))
        return self._respond(
            "deferred",
            "context.pin",
            "pin_request_queued",
            data={
                "target_id": target_id,
                "requires_user_authority": True,
                "authority": "model_proposal",
            },
        )

    def _update_intent(
        self,
        args: dict[str, Any],
        *,
        auth_context: AuthContext | None,
    ) -> ToolResponse:
        op = args.get("op")
        target_id = args.get("target_id")
        kind = args.get("kind")
        content = args.get("content")
        evidence = args.get("evidence_refs", ())
        if (
            not isinstance(op, str)
            or op not in _UPDATE_OPS
            or not isinstance(target_id, str)
            or not target_id
            or not isinstance(kind, str)
            or kind not in STATE_KINDS
            or not isinstance(content, str)
            or len(content) > self._budget.max_payload_chars
            or not isinstance(evidence, (list, tuple))
            or not all(isinstance(ref, str) for ref in evidence)
        ):
            return self._respond(
                "rejected", "context.update_intent", "malformed_arguments")
        state = self._session.state()
        # Deterministic idempotency key: a fresh handler on the same
        # session must mint the SAME id for the SAME intent (dedup,
        # never a silent lost update) and a DIFFERENT id for different
        # content (never a false source-key conflict).
        intent_digest = sha256_canonical({
            "op": op,
            "target_id": target_id,
            "kind": kind,
            "content": content,
            "evidence_refs": list(evidence),
        })
        event = IngestEvent(
            event_id=f"ctx-tool-{state.revision}-{intent_digest[:32]}",
            role="assistant",
            text=content,
            kind=kind,
            record_id=target_id,
            op=op,
            pinned=False,
            evidence_refs=tuple(evidence),
        )
        meta = TrustedIngestMeta(
            source_authority=Authority.ASSISTANT,
            branch=state.branch,
            host_permission_grant=False,
            allow_derived_proposal=False,
        )
        decision = self._session.ingest(
            event, meta, auth_context=auth_context)
        if decision.committed:
            data: dict[str, Any] = {
                "revision": decision.revision,
                "authority": "model_proposal",
            }
            if not decision.acted:
                # Idempotent replay of an already-recorded intent:
                # committed but nothing new was written — say so.
                data["acted"] = False
            return self._respond(
                "accepted",
                "context.update_intent",
                "ok",
                data=data,
            )
        reason = (decision.reject_reason or "").replace("-", "_")
        if decision.security_reject or reason in _AUTHORITY_REJECT_REASONS:
            return self._respond(
                "rejected", "context.update_intent", "authority_insufficient")
        return self._respond(
            "rejected",
            "context.update_intent",
            "verification_rejected",
            data={"reject_reason": decision.reject_reason},
        )

    # ------------------------------------------------------------ helpers

    def _respond(
        self,
        status: str,
        tool: str,
        reason: str,
        *,
        data: dict[str, Any] | None = None,
    ) -> ToolResponse:
        return ToolResponse(
            status=status,
            tool=tool,
            reason=reason,
            revision=self._session.state().revision,
            data={} if data is None else data,
            turns_counted=self.turns_counted,
            tokens_counted=self.tokens_counted,
        )


def _is_nonneg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0
