"""Session runtime (C13, WP-P1-05): ``ContextSession``.

One session binds a trusted ``AuthContext``, a ``PolicySnapshot`` and a
``StoragePort`` into the ingest → verify → reduce → commit → render loop.
Every outcome — committed, rejected, degraded — mints a ``Receipt``; store
-level rejects are receipted exactly like functional ones.

Trust discipline:

* ``AuthContext`` and ``PolicySnapshot`` are constructed by the trusted
  host from its own metadata and passed in — never accepted from clients.
  ``IngestEvent.client_auth_context`` is refused outright.
* C04 screening (quarantine labelling + secret redaction) runs BEFORE any
  L0–L3 write; secrets never reach the blob store.
* C09 verification gates run before C08 reduction; a V6 authority reject is
  a security reject — never degraded into an accept.
* Mutations serialise on ``_mutation_lock``; read-only calls never take it.
"""
from __future__ import annotations

import platform
import threading
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any

from .fitter import (
    Fit,
    FitPolicy,
    FitSession,
    Part as FitPart,
    ToolResult,
)

from ..context_planner.v2.cache import reusable_prefix
from ..context_planner.v2.cost import CLOUD_CACHED, CostProfile
from ..context_planner.v2.select import (
    CandidateAction,
    DecisionContext,
    PlannerDecision,
    select,
)
from ..core.pipeline import compress_context
from ..core.tokenizer import DEFAULT_TOKENIZER, TokenizerPort
from ..evidence.recall import MAX_LIMIT, SCAN_CAP_BYTES, rank_spans, search_lines
from ..foundation.canonical_json import canonical_bytes
from ..foundation.digest import sha256_bytes, sha256_canonical, sha256_text
from ..foundation.version import ENGINE_VERSION
from ..intent.reducer import (
    MAX_CONFLICTS,
    Rejection as ReducerRejection,
)
from ..intent.reducer import (
    TrustedContext,
    apply,
    materialise_handoff,
)
from ..intent.state import (
    STATE_KINDS,
    STATUSES,
    Conflict,
    IntentRecord,
    IntentState,
)
from ..model.authority import Authority
from ..model.records import (
    AuthContext,
    Checkpoint,
    DeltaOperation,
    Receipt,
    StateDelta,
    TokenCount,
)
from ..model.validate import ValidationFailure, load_schema, validate
from ..observation import ObservationWindow
from ..projection import (
    EvidenceView,
    PinnedItem,
    Projection,
    RenderTarget,
    StateNote,
    diff as projection_diff,
    render as render_projection,
)
from ..storage.port import (
    BlobPolicy,
    Committed,
    JournalPage,
    Rejected,
    ScopeKey,
    StoragePort,
    StoreCommitRequest,
)
from ..transcript.envelope import Envelope, Message, Part
from ..trust.quarantine import (
    LabelledLine,
    label_lines,
    lossy_transform_permitted,
    strip_quarantined,
)
from ..trust.secrets import redact_secrets_in
from ..trust.trust_lines import contains_secret
from ..verification import kernel as verification
from ..verification.gates import (
    ResourceBudget,
    ResourceUsage,
    V5Budget,
    V5Response,
)


class _FunctionalFailure(RuntimeError):
    """Internal marker: a functional (non-security) failure in ``step``."""


@dataclass(frozen=True)
class RuntimeTriple:
    """The (engine, Python, Unicode) triple a projection was rendered under."""

    engine_version: str
    python_version: str
    unidata_version: str

    @staticmethod
    def current() -> "RuntimeTriple":
        return RuntimeTriple(
            engine_version=ENGINE_VERSION,
            python_version=platform.python_version(),
            unidata_version=unicodedata.unidata_version)


@dataclass(frozen=True)
class PolicySnapshot:
    """Immutable policy in force — digest-stamped for receipts."""

    strategy: str
    budget_tokens: int
    pin_count: int
    policy_epoch: int = 1
    typed_retention: bool = True
    semantic_enabled: bool = False
    quarantine: bool = True
    workspace_fingerprint: str = ""

    def digest(self) -> str:
        return sha256_canonical({
            "strategy": self.strategy,
            "budget_tokens": self.budget_tokens,
            "pin_count": self.pin_count,
            "policy_epoch": self.policy_epoch,
            "flags": {
                "typed_retention": self.typed_retention,
                "semantic_enabled": self.semantic_enabled,
                "quarantine": self.quarantine,
            },
            "workspace_fingerprint": self.workspace_fingerprint,
        })

    def to_dict(self) -> dict[str, Any]:
        """The ``tameru.policy-snapshot/1`` wire shape (schema-validated)."""
        return {
            "schema": "tameru.policy-snapshot/1",
            "policy_digest": self.digest(),
            "strategy": self.strategy,
            "budget_tokens": self.budget_tokens,
            "pin_count": self.pin_count,
            "flags": {
                "typed_retention": self.typed_retention,
                "semantic_enabled": self.semantic_enabled,
                "quarantine": self.quarantine,
            },
        }


@dataclass(frozen=True)
class TrustedIngestMeta:
    """Trusted-source metadata for one ingest — minted by the host, never
    by the client payload."""

    source_authority: Authority
    branch: str
    tenant: str | None = None
    workspace_fingerprint: str = ""
    host_permission_grant: bool = False
    allow_derived_proposal: bool = False


@dataclass(frozen=True)
class IngestEvent:
    """One untrusted-ingress payload. ``client_auth_context`` is ALWAYS a
    forgery attempt — the field exists so the refusal is explicit."""

    event_id: str
    role: str
    text: str
    kind: str = "task"
    record_id: str | None = None
    op: str = "add"
    pinned: bool = False
    evidence_refs: tuple[str, ...] = ()
    client_auth_context: AuthContext | None = None
    tool: str = ""
    label: str = ""
    call: str = ""
    query: str = ""


@dataclass(frozen=True)
class SessionDecision:
    """The outcome of one session call — every field total."""

    committed: bool
    acted: bool
    revision: int
    receipt: Receipt
    projection: Projection | None
    reject_reason: str | None = None
    degraded: bool = False
    unsealed: bool = False
    security_reject: bool = False
    blob_ref: str | None = None
    planner: PlannerDecision | None = None
    fit: Fit | None = None


@dataclass(frozen=True)
class RecallHit:
    """One recall result: a byte span of a stored payload plus its
    re-screened lines (always labelled ``observation``-sourced)."""

    ref_id: str
    start: int
    end: int
    score: int
    lines: tuple[LabelledLine, ...]


@dataclass(frozen=True)
class RecallOutcome:
    """The read-only result of ``ContextSession.recall``."""

    hits: tuple[RecallHit, ...]
    scanned_refs: int
    skipped_refs: int
    truncated: bool
    # Query terms found in no scanned payload; empty when every scored
    # term matched at least one window that was read.
    unmatched_terms: tuple[str, ...] = ()


@dataclass(frozen=True)
class SearchHit:
    """One scoped-search line result, re-screened as ``observation`` text."""

    ref_id: str
    line_number: int
    start: int
    end: int
    matched: bool
    line: LabelledLine


@dataclass(frozen=True)
class SearchOutcome:
    """The read-only result of ``ContextSession.search_original``."""

    ref_id: str
    hits: tuple[SearchHit, ...]
    total_matches: int
    line_count: int
    truncated: bool


# Rejection reasons that are security rejects, never functional degradation.
_SECURITY_REJECT_REASONS = frozenset({
    "authority-insufficient", "pin-requires-user-authority",
    "pinned-immutable", "permission-requires-host-authority",
    "permission-requires-host-grant", "user-record-immutable",
    "evidence-blocked", "unauthorised",
})

_AUTHORITY_ROLES = {
    Authority.SYSTEM: ("system", "host_injected"),
    Authority.DEVELOPER: ("developer", "host_injected"),
    Authority.USER_PIN: ("user", "user_authored"),
    Authority.USER: ("user", "user_authored"),
    Authority.ASSISTANT: ("assistant", "model_generated"),
}
_UNTRUSTED_ROLES = ("tool", "tool_output")

_MAX_HISTORY_MESSAGES = 512
_IMPORT_ID_CAP = 16

# sparse state notes are re-sent on every rendered read until a
# consolidation rewrite folds them into the stable prefix; the candidate
# prices that re-send over this many future turns.
_CONSOLIDATION_HORIZON_TURNS = 8

# Authorities the projection can render as standalone state notes — mirrors
# ``projection.render._authority_render``: content below ``user`` has no
# honest standalone role and must never be promoted into one. Such records
# stay in state and in the tool-role history window; they simply have no
# sparse-note representation.
_NOTE_AUTHORITIES = frozenset({
    "system", "developer", "user_pin", "user", "assistant"})

# the receipt/2 token-count source vocabulary — a count claiming any
# other source, or ``estimate:v1`` claiming exactness, cannot be summed
# into an honest receipt total.
_TOKEN_SOURCES = frozenset({
    "estimate:v1", "tokenizer", "provider_usage_field", "host_counter"})

# Record statuses whose content must never resurface through restore or
# recall: a retracted, invalidated or superseded record's payload is dead
# unless a live current record still claims the same digest.
_DEAD_STATUSES = frozenset({"invalidated", "retracted", "superseded"})


def _payload_bytes(text: str) -> bytes:
    """UTF-8 bytes of payload text; ``surrogatepass`` encodes lone
    surrogates so any Unicode text round-trips through storage instead
    of raising ``UnicodeEncodeError``."""
    return text.encode("utf-8", "surrogatepass")


def _stored_payload_text(data: bytes) -> str:
    """Decode stored payload bytes back to text.

    ``surrogatepass`` round-trips lone surrogates written by ingest;
    bytes that are not valid UTF-8 even under that mapping fall back to
    replacement characters so labelling never raises.
    """
    try:
        return data.decode("utf-8", errors="surrogatepass")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")


def _record_dict(r: IntentRecord) -> dict[str, Any]:
    return {
        "record_id": r.record_id, "kind": r.kind, "status": r.status,
        "authority": r.authority, "payload_digest": r.payload_digest,
        "valid_from_revision": r.valid_from_revision,
        "valid_to_revision": r.valid_to_revision, "pinned": r.pinned,
        "evidence": list(r.evidence), "provenance": r.provenance,
    }


def _state_digest(state: IntentState) -> str:
    return sha256_canonical({
        "branch": state.branch,
        "revision": state.revision,
        "records": [_record_dict(r) for r in state.records],
        "applied": sorted(state.applied_delta_ids),
    })


def _import_diverges(
    a: IntentRecord, b: IntentRecord, *, a_status: str, b_status: str
) -> bool:
    """Content-level divergence between an existing record and an
    imported one. ``a_status``/``b_status`` carry the PRE-downgrade source
    statuses: the importer rewrites ``complete`` (and unknown) statuses
    to ``active`` before the record exists, so comparing stored statuses
    would flag every benign re-import of a completed record and mask
    real disagreements. Authority/pinned stay excluded — the mandatory
    downgrade rewrites them mechanically on every import."""
    return (
        a.kind != b.kind
        or a_status != b_status
        or a.payload_digest != b.payload_digest
        or a.evidence != b.evidence)


class ContextSession:
    """The in-process v2 session: ingest → verify → reduce → commit → render.

    ``storage`` is any ``StoragePort``; ``auth_context`` is the trusted
    caller context minted by the host. ``session_id`` is the host-supplied
    unique session identity: blob source keys and commit idempotency keys
    are namespaced by it, so two sessions sharing a ``(tenant, branch)``
    scope can never collide on or replay each other's event ids. ``scope``
    defaults to the auth context's ``(tenant, branch)`` bound to
    ``session_id``; an explicit scope must carry the same session.
    """

    def __init__(
        self,
        storage: StoragePort,
        auth_context: AuthContext,
        policy: PolicySnapshot,
        *,
        session_id: str,
        tokenizer: TokenizerPort | None = None,
        observations: ObservationWindow | None = None,
        scope: ScopeKey | None = None,
        target: RenderTarget | None = None,
        system_prompt: str = "",
        tool_schemas: tuple[str, ...] = (),
        initial_triple: RuntimeTriple | None = None,
        fit_policy: FitPolicy | None = None,
        fitter: FitSession | None = None,
    ) -> None:
        if not session_id or not session_id.strip():
            raise ValueError("session_id must be a non-empty host identity")
        if scope is not None and scope.session != session_id:
            raise ValueError("scope.session must equal session_id")
        if fit_policy is not None and fitter is not None:
            raise ValueError("pass at most one of fit_policy or fitter")
        self._storage = storage
        self._auth = auth_context
        self._policy = policy
        self._tokenizer = tokenizer if tokenizer is not None else DEFAULT_TOKENIZER
        self._tokenizer_ref = str(getattr(self._tokenizer, "source", "estimate:v1"))
        self._observations = observations
        self._session_id = session_id
        self._scope = scope if scope is not None else ScopeKey(
            tenant=auth_context.tenant, branch=auth_context.branch,
            session=session_id)
        self._target = target if target is not None else RenderTarget(
            provider="local", model="stdlib",
            chat_template_id="tameru-default",
            tokenizer_id=self._tokenizer_ref)
        self._system_prompt = system_prompt
        self._tool_schemas = tool_schemas

        self._state = IntentState(
            branch=auth_context.branch, revision=0,
            lineage=(auth_context.branch,))
        self._head: Checkpoint | None = None
        self._receipts: list[Receipt] = []
        self._recent_messages: list[Message] = []
        self._record_texts: dict[str, str] = {}
        self._record_rev: dict[str, int] = {}
        self._session_pins: set[str] = set()
        self._quarantined_imported_pins: set[str] = set()
        self._imported_manifest_ids: set[str] = set()
        self._untrusted_only_refs: set[str] = set()
        self._blob_refs: dict[str, str] = {}
        # Insertion-ordered recall candidates (ref_id -> digest) in
        # actual registration order — local ingest/step blobs AND
        # verified manifest payload refs, so recall's newest-first
        # scan honours real arrival time across the import boundary.
        # Imported refs stay OUT of ``_blob_refs`` so evidence validity
        # never launders import authority into trusted citations.
        self._recall_refs: dict[str, str] = {}
        self._published_dead_set: frozenset[str] = frozenset()
        self._pending_dead_refs: dict[str, int] = {}
        self._pending_live_refs: dict[str, int] = {}
        self._consolidated_revision = 0
        self._commit_revision: int | None = None
        self._prepared_fingerprint: tuple[object, ...] | None = None
        self._prepared_candidate: CandidateAction | None = None
        self._last_valid_projection: Projection | None = None
        self._last_valid_state: IntentState | None = None
        self._last_valid_policy_digest = policy.digest()
        self._last_valid_policy_epoch = policy.policy_epoch
        self._mutation_lock = threading.Lock()
        self._retention_epoch = 1  # store RetentionPolicy.policy_epoch default
        if fitter is not None:
            self._fitter: FitSession | None = fitter
        elif fit_policy is not None:
            self._fitter = FitSession(fit_policy, tokenizer=self._tokenizer)
        else:
            self._fitter = None
        self._tool_results: dict[str, ToolResult] = {}
        self._ref_tools: dict[str, tuple[str, str]] = {}

        current = RuntimeTriple.current()
        self._runtime_triple = current
        self._unsealed = (
            initial_triple is not None and initial_triple != current)
        if self._unsealed:
            # triple migration: re-render under the current triple; the L1
            # IntentState is untouched — only the projection is re-sealed.
            self._last_valid_projection = self._render_current()
            self._last_valid_state = self._state

    # ------------------------------------------------------------ read API

    @property
    def scope(self) -> ScopeKey:
        """The storage scope this session commits under (read-only)."""
        return self._scope

    @property
    def policy(self) -> PolicySnapshot:
        """The immutable policy snapshot in force (read-only)."""
        return self._policy

    @property
    def fitter(self) -> FitSession | None:
        """The wired ``FitSession``, or ``None`` when fitting is disabled."""
        return self._fitter

    def fit_tool_results(
        self,
        parts: Sequence[FitPart],
        window: int | None = None,
        *,
        cold: bool = False,
    ) -> Fit:
        """Run ``FitSession.fit`` on host-supplied parts and bind their refs
        so subsequent ``restore``/``recall``/``search_original`` calls feed
        read-back regret automatically."""
        if self._fitter is None:
            raise RuntimeError("fitter is not configured on this ContextSession")
        target_window = self._policy.budget_tokens if window is None else window
        with self._mutation_lock:
            for part in parts:
                if isinstance(part, ToolResult) and part.ref and part.tool:
                    self._ref_tools[part.ref] = (part.key, part.tool)
            return self._fitter.fit(parts, target_window, cold=cold)

    def _forget_tool_record(self, record_id: str) -> None:
        self._tool_results.pop(record_id, None)
        if self._ref_tools:
            self._ref_tools = {
                ref: entry
                for ref, entry in self._ref_tools.items()
                if entry[0] != record_id
            }
        if self._fitter is not None:
            self._fitter.forget(record_id)

    def _note_fitter_read_backs(self, ref_ids: Sequence[str]) -> None:
        if self._fitter is None or not ref_ids:
            return
        tools: set[str] = set()
        for ref_id in ref_ids:
            entry = self._ref_tools.get(ref_id)
            if entry is None:
                continue
            key, tool = entry
            shown = self._fitter.shown.get(key)
            if shown is not None and not shown.superseded and tool:
                tools.add(tool)
        if tools:
            with self._mutation_lock:
                for tool in sorted(tools):
                    self._fitter.note_read_back(tool)

    def state(self) -> IntentState:
        """The current immutable intent state (read-only, lock-free)."""
        return self._state

    def receipts(self) -> tuple[Receipt, ...]:
        """Every minted receipt, in order (read-only, lock-free)."""
        return tuple(self._receipts)

    def render_committed(self) -> Projection:
        """Render the committed state's projection (read-only, lock-free)."""
        return self._render_current()

    def check_read_auth(self, auth: AuthContext, right: str) -> Rejected | None:
        """Current-authority gate for protected reads.

        ``state()``/``receipts()``/``render_committed()`` stay unconditional
        for trusted in-process callers; a boundary that exposes them (the
        v4 wire ops) must call this first. The caller must hold ``right``
        now, be bound to this session's ``(tenant, branch)``, and pass the
        store's own caller/epoch/scope fencing — the same check every
        storage op runs, so a revoked or foreign-scope auth cannot read
        what it could never commit under.
        """
        if not auth.permits(right):
            return Rejected("unauthorised", missing_right=right)
        if (auth.tenant != self._scope.tenant
                or auth.branch != self._scope.branch):
            return Rejected("unauthorised")
        probe = self._store_call("heads", auth, self._scope)
        if isinstance(probe, Rejected):
            # ``heads`` fences caller/epoch/scope before its own data right;
            # a ``missing_right`` rejection therefore means fencing passed
            # and only heads' "read" tier failed — journal-tier callers
            # legitimately hold no "read", so only fencing failures
            # (``missing_right`` unset) propagate.
            if probe.missing_right is None:
                return probe
        return None

    # --------------------------------------------------------- receipts

    def _count_or_default(self, text: str) -> tuple[TokenCount, bool]:
        """``(count, used_default)`` — a count the configured tokenizer
        legitimately produced vs one the built-in estimator stood in for.

        A tokenizer failure or an invalid result (not a ``TokenCount``, a
        bool/negative/non-int or oversized value, a non-boolean ``exact``,
        a source outside the receipt vocabulary, ``estimate:v1`` claiming
        exactness, or zero for non-blank text) falls back to
        ``DEFAULT_TOKENIZER`` — a count is never silently zero or
        unreceiptable, and the fallback is always reported as an
        estimate, never exact."""
        try:
            count = self._tokenizer.count(text)
        except Exception:
            count = None
        if (
            isinstance(count, TokenCount)
            and type(count.value) is int
            and 0 <= count.value <= (1 << 62)
            and type(count.exact) is bool
            and type(count.source) is str
            and count.source in _TOKEN_SOURCES
            and not (count.source == "estimate:v1" and count.exact)
            and (count.value > 0 or not text.strip())
        ):
            return count, False
        return DEFAULT_TOKENIZER.count(text), True

    def _token_count(self, text: str) -> TokenCount:
        return self._count_or_default(text)[0]

    def _projection_count(self, projection: Projection) -> TokenCount:
        """Token total for a whole rendered projection — every message,
        system prompt and tool schemas included.

        Per-message counts carry the tokenizer's own provenance —
        ``_count_or_default`` already guarantees each source is a valid
        receipt source and ``estimate:v1`` never claims exactness. When
        ANY message fell back to the built-in estimator or the
        per-message sources disagree, the WHOLE projection is recounted
        with the estimator and reported ``estimate:v1``/inexact — a
        total mixing two counting sources would misreport both."""
        counted = [
            self._count_or_default(m.text) for m in projection.messages]
        if not counted:
            return TokenCount(value=0, exact=False, source="estimate:v1")
        sources = {count.source for count, _fell_back in counted}
        if (
            any(fell_back for _count, fell_back in counted)
            or len(sources) != 1
        ):
            total = sum(
                DEFAULT_TOKENIZER.count(m.text).value
                for m in projection.messages)
            return TokenCount(
                value=total, exact=False, source="estimate:v1")
        total = sum(count.value for count, _fell_back in counted)
        return TokenCount(
            value=total,
            exact=all(count.exact for count, _fell_back in counted),
            source=counted[0][0].source)

    @staticmethod
    def _projection_transient(projection: Projection) -> bool:
        """True when the projection carries a ``tameru.step_result``
        message — a transient minted for ONE specific input. Re-serving
        it for a different input would replay a stale result."""
        return any(
            part.meta("tameru.step_result") == "1"
            for message in projection.messages
            for part in message.parts)

    def _mint_receipt(
        self,
        *,
        correlation_id: str,
        input_digest: str,
        output_digest: str,
        tokens_before: int | TokenCount,
        tokens_after: int | TokenCount,
        reason_codes: tuple[str, ...] = (),
        veto: bool = False,
        risk_summary: str | None = None,
        selected: tuple[str, ...] = (),
    ) -> Receipt:
        seq = len(self._receipts)
        # bare ints carry no provenance of their own — they are reported
        # as estimates rather than borrowing the tokenizer's exactness.
        before = (tokens_before if isinstance(tokens_before, TokenCount)
                  else TokenCount(
                      value=tokens_before, exact=False,
                      source="estimate:v1"))
        after = (tokens_after if isinstance(tokens_after, TokenCount)
                 else TokenCount(
                     value=tokens_after, exact=False,
                     source="estimate:v1"))
        # receipt identifiers are durable: screen credentials exactly like
        # ingest payloads before any part of them reaches a blob or the
        # in-memory ledger.
        cid = correlation_id
        if contains_secret(cid):
            cid = redact_secrets_in(cid)
        cid = cid[:100]
        return Receipt(
            receipt_id=f"rcpt:{cid}:{seq}"[:128],
            correlation_id=cid[:128],
            input_digest=input_digest,
            output_digest=output_digest,
            tokens_before=before,
            tokens_after=after,
            selected=selected,
            reason_codes=reason_codes, veto=veto, risk_summary=risk_summary)

    def _persist_receipt(self, auth: AuthContext, receipt: Receipt) -> None:
        """Record + best-effort durable receipt. Persistence failure NEVER
        fails the decision — receipts are evidence, not a gate."""
        self._receipts.append(receipt)
        if not auth.permits("blob_write"):
            return
        try:
            self._store_call(
                "put_blob",
                auth, self._scope,
                canonical_bytes(receipt.to_dict()),
                BlobPolicy(
                    source_key=self._scoped_key(
                        "blob", "receipt", receipt.receipt_id),
                    retention_class="receipt"))
        except Exception:
            pass  # receipt persistence is best-effort by contract

    def _reject_decision(
        self,
        auth: AuthContext,
        *,
        correlation_id: str,
        input_digest: str,
        reason: str,
        security: bool = False,
        tokens_before: int = 0,
        tokens_after: int = 0,
        extra_codes: tuple[str, ...] = (),
    ) -> SessionDecision:
        receipt = self._mint_receipt(
            correlation_id=correlation_id, input_digest=input_digest,
            output_digest=_state_digest(self._state),
            tokens_before=tokens_before, tokens_after=tokens_after,
            reason_codes=(reason, *extra_codes), veto=security)
        self._persist_receipt(auth, receipt)
        return SessionDecision(
            committed=False, acted=False, revision=self._state.revision,
            receipt=receipt, projection=None, reject_reason=reason,
            unsealed=self._unsealed, security_reject=security)

    # ------------------------------------------------------------ helpers

    @staticmethod
    def _state_digest(state: IntentState) -> str:
        return _state_digest(state)

    def _scoped_key(self, purpose: str, *parts: str) -> str:
        """Session-namespaced storage key: a digest over the FULL session
        id and operation ids — never truncated, so two distinct
        operations can never alias onto one store key."""
        return (
            f"{purpose}:"
            f"{sha256_canonical({'session': self._session_id, 'parts': list(parts)})}")

    def _storage_probe(self, auth: AuthContext) -> Rejected | None:
        """Live caller/epoch/scope fencing — ``heads`` runs the store's
        authorisation check with no extra right, so revocation, epoch
        regress and foreign scope still refuse before anything is served."""
        probe = self._store_call("heads", auth, self._scope)
        return probe if isinstance(probe, Rejected) else None

    def _check_read_auth(self, auth: AuthContext) -> Rejected | None:
        """Projection authority: the explicit ``read`` right plus live
        storage fencing — the one gate every served projection passes."""
        if not auth.permits("read"):
            return Rejected("unauthorised", missing_right="read")
        return self._storage_probe(auth)

    def _store_call(self, op: str, *args: Any, **kwargs: Any) -> Any:
        """Invoke one ``StoragePort`` method; a raising adapter is a
        storage fault surfaced as ``Rejected("storage_unavailable")`` —
        never an escaping exception and never payload or exception
        text in the result. The reason is minted at this runtime
        boundary; it is deliberately NOT part of the port's closed
        reject vocabulary."""
        try:
            return getattr(self._storage, op)(*args, **kwargs)
        except Exception:
            return Rejected("storage_unavailable")

    def _evidence_view(
        self, consolidated_revision: int | None = None
    ) -> EvidenceView:
        pinned: list[PinnedItem] = []
        notes: list[StateNote] = []
        for r in self._state.records:
            if not r.current or r.status in (
                    "superseded", "retracted", "invalidated"):
                # the reducer leaves a CURRENT successor tombstone for
                # every terminal op — projecting it would resurface dead
                # text as a live instruction.
                continue
            is_pinned = r.pinned or r.record_id in self._session_pins
            if is_pinned and r.record_id not in self._quarantined_imported_pins:
                pinned.append(PinnedItem(
                    record_id=r.record_id,
                    text=self._record_texts.get(r.record_id, r.payload_digest),
                    authority=r.authority))
                continue
            if r.authority not in _NOTE_AUTHORITIES:
                continue  # sub-user content has no honest note rendering
            rev = self._record_rev.get(r.record_id, 0)
            text = self._record_texts.get(r.record_id, "")
            if r.authority == "assistant":
                # assistant notes are descriptive: clip to the first line.
                first = text.splitlines()[0] if text else r.payload_digest
                summary = first[:120]
            else:
                # authoritative notes are instructions: the ENTIRE screened
                # text survives — a second line is never silently dropped.
                summary = text
            notes.append(StateNote(
                record_id=r.record_id, kind=r.kind, status=r.status,
                summary=summary, revision=rev, authority=r.authority,
                evidence_refs=r.evidence))
        pinned.sort(key=lambda p: p.record_id)
        boundary = (self._consolidated_revision
                    if consolidated_revision is None
                    else consolidated_revision)
        snapshot = tuple(
            n for n in notes if n.revision <= boundary)
        sparse = tuple(
            n for n in notes if n.revision > boundary)
        return EvidenceView(
            pinned=tuple(pinned), active_snapshot=snapshot,
            sparse_notes=sparse)

    def _envelope(self, extra: tuple[Message, ...] = ()) -> Envelope:
        history = self._recent_messages[-_MAX_HISTORY_MESSAGES:]
        if self._fitter is not None and self._fitter.shown:
            shown = self._fitter.shown
            rendered_history: list[Message] = []
            for msg in history:
                if msg.role == "tool" and msg.parts:
                    rec_id = msg.parts[0].meta("tameru.record_id")
                    if rec_id is not None and rec_id in shown:
                        part = msg.parts[0]
                        rendered_history.append(Message(
                            role=msg.role,
                            parts=(Part.text_part(
                                shown[rec_id].text,
                                provenance=part.provenance,
                                authority=part.authority,
                                wire_meta=part.wire_meta,
                            ),),
                        ))
                        continue
                rendered_history.append(msg)
            history = rendered_history
        return Envelope(
            messages=tuple(history) + extra,
            provider=self._target.provider)

    def _render_current(
        self,
        extra: tuple[Message, ...] = (),
        *,
        consolidated_revision: int | None = None,
        include_history: bool = True,
    ) -> Projection:
        boundary = (self._consolidated_revision
                    if consolidated_revision is None
                    else consolidated_revision)
        target = RenderTarget(
            provider=self._target.provider, model=self._target.model,
            chat_template_id=self._target.chat_template_id,
            tokenizer_id=self._target.tokenizer_id,
            cache_block_size=self._target.cache_block_size,
            consolidated_revision=boundary)
        checkpoint = self._head if self._head is not None else Checkpoint(
            checkpoint_id="ckpt-genesis", branch=self._state.branch,
            state_digest=_state_digest(self._state),
            created_seq=self._state.revision,
            record_count=sum(1 for r in self._state.records if r.current))
        envelope = (
            self._envelope(extra) if include_history
            else Envelope(messages=extra, provider=self._target.provider))
        return render_projection(
            checkpoint,
            self._evidence_view(consolidated_revision=consolidated_revision),
            envelope,
            target, system_prompt=self._system_prompt,
            tool_schemas=self._tool_schemas)

    @staticmethod
    def _record_statuses(state: IntentState) -> dict[str, str]:
        return {r.record_id: r.status for r in state.records if r.current}

    # ------------------------------------------------------------- ingest

    def ingest(
        self,
        event: IngestEvent,
        trusted_meta: TrustedIngestMeta,
        *,
        auth_context: AuthContext | None = None,
        semantic_review: Callable[[str, V5Budget], V5Response] | None = None,
        semantic_budget: V5Budget | None = None,
    ) -> SessionDecision:
        """Screen → verify → reduce → optional review → store → commit
        one ingest event.

        ``semantic_review`` is an optional, per-ingest, host-requested
        veto that runs only when ``policy.semantic_enabled`` is ``True``
        and the event would actually change state — never on replays,
        never without the callback. The trusted host binds its own
        review criteria inside the callback; it receives ONLY the
        C04-screened proposal text and the remaining ``V5Budget`` — it
        cannot grant authority, performs no automatic network or wire
        delivery, must not re-enter this session, and a hook timeout
        only stops the engine waiting (the host must cancel the
        underlying work itself). No callback means no extra call
        regardless of policy. ``semantic_budget`` bounds the whole
        attempt chain; ``None`` uses the gate defaults.
        """
        auth = auth_context if auth_context is not None else self._auth
        with self._mutation_lock:
            return self._ingest_locked(
                event, trusted_meta, auth,
                semantic_review=semantic_review,
                semantic_budget=semantic_budget)

    def _ingest_locked(
        self,
        event: IngestEvent,
        trusted_meta: TrustedIngestMeta,
        auth: AuthContext,
        *,
        semantic_review: Callable[[str, V5Budget], V5Response] | None = None,
        semantic_budget: V5Budget | None = None,
    ) -> SessionDecision:
        input_digest = sha256_text(event.text)
        cid = f"ingest:{event.event_id[:96]}"

        # 1. Client-supplied auth is ALWAYS a forgery attempt — fail closed.
        if event.client_auth_context is not None:
            return self._reject_decision(
                auth, correlation_id=cid, input_digest=input_digest,
                reason="client_auth_context_forbidden", security=True,
                extra_codes=("forgery_attempt",))

        # 1b. The record-kind vocabulary is closed: kinds outside
        # STATE_KINDS can never reduce (the reducer would raise), so they
        # are a caller error rejected before any write. Kinds inside
        # STATE_KINDS but outside the wire schema still fail closed at
        # C09 prepare as "malformed".
        if event.kind not in STATE_KINDS:
            return self._reject_decision(
                auth, correlation_id=cid, input_digest=input_digest,
                reason="unknown_kind")

        # 2. C04 screen BEFORE any L0–L3 write. Line-level quarantine is
        # preserved conservatively: ONE quarantined line downgrades the
        # whole event to observation_untrusted — instruction-imitating
        # content never rides inside a part labelled with higher authority.
        source = trusted_meta.source_authority.name.lower()
        labelled = label_lines(event.text.splitlines(), source_authority=source)
        screened = event.text
        if contains_secret(screened):
            screened = redact_secrets_in(screened)
        any_quarantined = any(line.quarantined for line in labelled)

        # 3. Preflight size BEFORE any durable write — an over-limit
        #    ingest is refused before it can consume quota, claim the
        #    event source key, or leave a dangling blob reference after
        #    verification rejects. The screened payload itself is only
        #    persisted after every gate below has passed.
        payload_bytes = len(_payload_bytes(screened))
        resource_budget = ResourceBudget()
        if payload_bytes > resource_budget.max_payload_bytes:
            return self._reject_decision(
                auth, correlation_id=cid, input_digest=input_digest,
                reason="payload_limit_exceeded", security=True,
                extra_codes=("payload_limit_exceeded",))

        # 4. Build the delta; any quarantined line downgrades the event.
        authority = (Authority.OBSERVATION_UNTRUSTED
                     if any_quarantined else trusted_meta.source_authority)
        if event.op != "add" and event.record_id is None:
            return self._reject_decision(
                auth, correlation_id=cid, input_digest=input_digest,
                reason="missing_record_id")
        target_id = (event.record_id
                     if event.record_id is not None else event.event_id)
        # A lifecycle comment is not a replacement instruction: on a
        # note-authority record the successor keeps the ORIGINAL payload
        # digest (and note text below) — the screened comment still lands
        # as its own blob evidence and history turn. Sub-user records
        # keep the historic digest-replace so persisted observation-only
        # logs reproduce their state digests.
        prior = self._state.record(target_id)
        retain_payload = (
            event.op in ("block", "reopen", "complete", "retract",
                         "invalidate")
            and prior is not None
            and prior.authority in _NOTE_AUTHORITIES)
        delta = StateDelta(
            delta_id=event.event_id[:200], branch=self._state.branch,
            base_seq=self._state.revision, authority=authority,
            operations=(DeltaOperation(
                op=event.op, target=target_id, kind=event.kind,
                payload_digest=(None if retain_payload
                                else sha256_text(screened)),
                evidence=event.evidence_refs),))

        # 5. C09 verification before C08 reduction.
        current_records = [r for r in self._state.records if r.current]
        known_targets = frozenset(r.record_id for r in current_records)
        known_evidence = frozenset(
            set(self._blob_refs) | self._untrusted_only_refs
            | {ev for r in current_records for ev in r.evidence})
        target_authorities: dict[str, Authority | None] = {
            r.record_id: Authority.parse(r.authority)
            for r in current_records}
        try:
            prep = verification.prepare(
                delta.to_dict(), known_targets=known_targets,
                known_evidence=known_evidence,
                target_authorities=target_authorities,
                pinned_targets=frozenset(
                    self._session_pins
                    | {r.record_id for r in current_records if r.pinned}),
                auth_context=auth,
                expected_scope=(self._scope.tenant, self._scope.branch),
                resource_budget=resource_budget,
                resource_usage=ResourceUsage(payload_bytes=payload_bytes),
                policy_digest=self._policy.digest())
        except ValidationFailure:
            return self._reject_decision(
                auth, correlation_id=cid, input_digest=input_digest,
                reason="malformed")
        outcome = verification.verify(prep)
        if not outcome.passed:
            return self._reject_decision(
                auth, correlation_id=cid, input_digest=input_digest,
                reason=(outcome.reason_codes[0]
                        if outcome.reason_codes else "verification_failed"),
                security=outcome.security_reject,
                extra_codes=outcome.reason_codes)

        # 6. C08 reduction with trusted context. The reducer's evidence
        # guard is deny-by-default: ``allowed_evidence_ids`` is the same
        # resolvable universe C09 just verified against.
        trusted_ctx = TrustedContext(
            allowed_evidence_ids=known_evidence,
            untrusted_only_evidence_ids=frozenset(self._untrusted_only_refs),
            host_permission_grant=trusted_meta.host_permission_grant,
            allow_derived_proposal=trusted_meta.allow_derived_proposal)
        next_state = apply(self._state, delta, trusted_ctx=trusted_ctx)
        if isinstance(next_state, ReducerRejection):
            return self._reject_decision(
                auth, correlation_id=cid, input_digest=input_digest,
                reason=next_state.reason,
                security=next_state.reason in _SECURITY_REJECT_REASONS,
                extra_codes=(next_state.detail,) if next_state.detail else ())

        state_changed = next_state is not self._state

        # 6b. Optional host-requested semantic review — AFTER the
        #     deterministic gates and the reducer, BEFORE any durable
        #     write; replays (``state_changed`` False) never call back.
        #     The callback sees only the screened text under a bounded
        #     budget and cannot grant authority — its verdict can only
        #     veto. Live read/commit/blob_write/lease rights are
        #     re-checked here so an unauthorized caller can never spend
        #     host review budget.
        review_codes: tuple[str, ...] = ()
        if state_changed and semantic_review is not None:
            if self._policy.semantic_enabled is not True:
                return self._reject_decision(
                    auth, correlation_id=cid, input_digest=input_digest,
                    reason="semantic_disabled")
            read_err = self._check_read_auth(auth)
            if (read_err is not None
                    or not all(auth.permits(r)
                               for r in ("commit", "blob_write", "lease"))):
                storage_fault = (
                    read_err is not None
                    and read_err.reason == "storage_unavailable")
                return self._reject_decision(
                    auth, correlation_id=cid, input_digest=input_digest,
                    reason=("storage_unavailable" if storage_fault
                            else "unauthorised"),
                    security=not storage_fault)
            hook = semantic_review

            def review(
                _prep: verification.PreparedTransaction,
                budget: V5Budget,
            ) -> V5Response:
                return hook(screened, budget)

            result = verification.verify(replace(
                prep, v5_hook=review, v5_budget=semantic_budget))
            review_codes = result.v5_codes()
            if not result.passed:
                reason = (result.reason_codes[0]
                          if result.reason_codes else "semantic_rejected")
                if reason not in (
                        "v5_timeout", "v5_malformed",
                        "v5_budget_exceeded", "v5_unavailable",
                        "semantic_verification_failed"):
                    reason = "semantic_rejected"
                return self._reject_decision(
                    auth, correlation_id=cid, input_digest=input_digest,
                    reason=reason, security=result.security_reject,
                    extra_codes=review_codes)

        # 7. C12 fenced commit. The screened payload (L3) is persisted
        #    here — after every gate above, before the replay branch —
        #    so a replayed event id carrying different text still hits
        #    the store's source-key conflict. The blob registers as
        #    session evidence only after the commit below succeeds. An
        #    idempotent replay (the reducer already applied this delta)
        #    is a no-op: re-committing would regress the write fence to
        #    the replayed revision and duplicate the event's
        #    history/message effects — report it without a new commit.
        blob = self._store_call(
            "put_blob",
            auth, self._scope, _payload_bytes(screened),
            BlobPolicy(
                source_key=self._scoped_key(
                    "blob", "ingest", event.event_id)))
        if isinstance(blob, Rejected):
            return self._reject_decision(
                auth, correlation_id=cid, input_digest=input_digest,
                reason=blob.reason,
                security=blob.reason == "unauthorised",
                extra_codes=review_codes + ((blob.missing_right,)
                             if blob.missing_right else ()))
        if not state_changed:
            # A replay reports a committed outcome AND serves a projection
            # without a new commit — the same authority decision the
            # commit path applies must pass first: commit right for the
            # committed claim, read right + live fencing for the projection.
            # A write-only, revoked or foreign-scope caller gets no success.
            if not auth.permits("commit"):
                return self._reject_decision(
                    auth, correlation_id=cid, input_digest=input_digest,
                    reason="unauthorised", security=True,
                    extra_codes=("commit",))
            read_err = self._check_read_auth(auth)
            if read_err is not None:
                return self._reject_decision(
                    auth, correlation_id=cid, input_digest=input_digest,
                    reason=read_err.reason,
                    security=read_err.reason != "storage_unavailable",
                    extra_codes=((read_err.missing_right,)
                                 if read_err.missing_right else ()))
            projection = self._render_current()
            receipt = self._mint_receipt(
                correlation_id=cid, input_digest=input_digest,
                output_digest=_state_digest(self._state),
                tokens_before=0,
                tokens_after=self._projection_count(projection),
                reason_codes=("replayed",))
            self._persist_receipt(auth, receipt)
            return SessionDecision(
                committed=True, acted=False,
                revision=self._state.revision, receipt=receipt,
                projection=projection, unsealed=self._unsealed)
        committed = self._commit_state(
            auth, next_state, idempotency_key=f"ingest:{event.event_id}",
            referenced_blobs=(blob.ref_id,), correlation_id=cid,
            input_digest=input_digest)
        if isinstance(committed, Rejected):
            return self._reject_decision(
                auth, correlation_id=cid, input_digest=input_digest,
                reason=committed.reason,
                security=committed.reason == "unauthorised",
                extra_codes=review_codes + ((committed.missing_right,)
                             if committed.missing_right else ()))

        # 8. Commit accepted — advance session state; the blob becomes
        #    citable session evidence only now that the commit holding
        #    it has landed.
        self._blob_refs[blob.ref_id] = blob.digest
        self._recall_refs.setdefault(blob.ref_id, blob.digest)
        self._state = next_state
        self._head = committed.checkpoint
        self._commit_revision = committed.revision
        role, provenance = _AUTHORITY_ROLES.get(authority, _UNTRUSTED_ROLES)
        # the bounded window mirrors the reducer: a non-add op retires the
        # target's earlier text FIRST (an update must not leave the old
        # wording alive as a fresh instruction, a retract/invalidate/
        # supersede leaves nothing), then the surviving ops append the new
        # screened text tagged with its record id for the next update.
        if event.op != "add":
            self._recent_messages[:] = [
                m for m in self._recent_messages
                if m.parts[0].meta("tameru.record_id") != target_id]
            self._forget_tool_record(target_id)
        if event.op not in ("retract", "invalidate", "supersede"):
            self._recent_messages.append(Message(
                role=role,
                parts=(Part.text_part(
                    screened, provenance=provenance,
                    authority=authority.name.lower(),
                    wire_meta=(("tameru.record_id", target_id),)),)))
            if role == "tool":
                tool_name = event.tool or event.kind
                tr = ToolResult(
                    key=target_id,
                    text=screened,
                    ref=blob.ref_id,
                    tool=tool_name,
                    label=event.label or tool_name,
                    call=event.call,
                    query=event.query,
                    age=0,
                )
                self._tool_results[target_id] = tr
                self._ref_tools[blob.ref_id] = (target_id, tool_name)
                if self._fitter is not None:
                    self._fitter.admit(tr)
            elif role == "assistant" and self._tool_results:
                self._tool_results = {
                    k: replace(v, age=v.age + 1)
                    for k, v in self._tool_results.items()
                }
        del self._recent_messages[:-_MAX_HISTORY_MESSAGES]
        if self._tool_results:
            live_ids = {
                m.parts[0].meta("tameru.record_id")
                for m in self._recent_messages if m.parts
            }
            evicted = [k for k in self._tool_results if k not in live_ids]
            for k in evicted:
                self._forget_tool_record(k)
        if not retain_payload:
            self._record_texts[target_id] = screened
        self._record_rev[target_id] = next_state.revision
        if authority == Authority.OBSERVATION_UNTRUSTED:
            self._untrusted_only_refs.add(blob.ref_id)
            self._untrusted_only_refs.update(event.evidence_refs)
        if event.pinned and authority in (Authority.USER, Authority.USER_PIN):
            self._session_pins.add(target_id)
        # a USER/USER_PIN re-authorization clears a quarantined import pin
        if trusted_meta.source_authority in (Authority.USER, Authority.USER_PIN):
            self._quarantined_imported_pins.discard(target_id)
        reauthorized: frozenset[str] = frozenset()
        if (
            authority in (Authority.USER, Authority.USER_PIN)
            and event.op not in ("retract", "invalidate", "supersede")
        ):
            if retain_payload and prior is not None and prior.payload_digest:
                reauthorized = frozenset(
                    ref_id for ref_id, digest in self._recall_refs.items()
                    if digest == prior.payload_digest
                )
            else:
                reauthorized = frozenset({blob.ref_id})
        published = self._publish_dead_payload_refs(auth, live_refs=reauthorized)
        extra_codes = (
            () if published else ("tombstone_publish_failed",)
        )

        rendered = self._render_current()
        receipt = self._mint_receipt(
            correlation_id=cid, input_digest=input_digest,
            output_digest=committed.checkpoint.state_digest,
            tokens_before=0,
            tokens_after=self._projection_count(rendered),
            reason_codes=("committed", *review_codes, *extra_codes))
        self._persist_receipt(auth, receipt)
        self._last_valid_projection = rendered
        self._last_valid_state = self._state
        # the commit ran under the caller's write rights; the projection is
        # session content and passes the same read + live-fencing gate every
        # served projection does — a commit-only caller gets the honest
        # committed decision with the projection withheld.
        served: Projection | None = rendered
        if self._check_read_auth(auth) is not None:
            served = None
        return SessionDecision(
            committed=True, acted=state_changed,
            revision=next_state.revision, receipt=receipt,
            projection=served, unsealed=self._unsealed,
            blob_ref=blob.ref_id)

    def _store_head_revision(
        self, auth: AuthContext, branch: str, state_digest: str
    ) -> int | None:
        """The store-assigned revision of a branch head, proven through
        the public journal — ``None`` when the port cannot show it
        (missing ``journal`` right, faulting adapter, compacted away).
        A commit's ``checkpoint_digest`` is unique per revision, so at
        most one journal entry matches."""
        since = 0
        while True:
            page: JournalPage | Rejected = self._store_call(
                "journal", auth, self._scope, since=since,
                page_limit=512)
            if isinstance(page, Rejected):
                return None
            for entry in page.entries:
                if (entry.branch == branch
                        and entry.checkpoint_digest == state_digest):
                    return entry.revision
            if page.next_since is None:
                return None
            since = page.next_since

    def _commit_state(
        self,
        auth: AuthContext,
        state: IntentState,
        *,
        idempotency_key: str,
        referenced_blobs: tuple[str, ...],
        correlation_id: str,
        input_digest: str,
        parent: tuple[str | None, str | None, int] | None = None,
    ) -> Committed | Rejected:
        """Lease → checkpoint → CAS commit. Pure w.r.t. session state — the
        caller advances ``self._state`` only on ``Committed``.

        ``parent`` overrides the CAS parent for this one commit as
        ``(checkpoint_id, state_digest, revision)`` — a pristine receiver
        completing a hand-off onto a head it does not own yet, proven
        through ``heads`` + ``journal``. Session fields are never mutated
        from it."""
        lease = self._store_call("acquire_lease", auth, self._scope)
        if isinstance(lease, Rejected):
            return lease
        if parent is None:
            parent_id = (
                self._head.checkpoint_id if self._head is not None else None)
            parent_state_digest = (
                self._head.state_digest if self._head is not None else None)
            parent_revision = self._commit_revision
        else:
            parent_id, parent_state_digest, parent_revision = parent
        state_digest = _state_digest(state)
        checkpoint = Checkpoint(
            checkpoint_id=f"ckpt-{state_digest[:40]}",
            branch=state.branch, state_digest=state_digest,
            created_seq=state.revision,
            record_count=sum(1 for r in state.records if r.current),
            parent=parent_id)
        payload_digest = sha256_bytes(canonical_bytes(checkpoint.to_dict()))
        # Idempotency is namespaced by session AND hashed over the full
        # operation id: the same caller key in two sessions is two distinct
        # operations, and long ids can never collide through truncation.
        ns_key = self._scoped_key("commit", idempotency_key)
        req = StoreCommitRequest(
            commit_id=(
                f"commit-{sha256_text(ns_key + state_digest)[:40]}"),
            idempotency_key=ns_key, scope=self._scope,
            branch=state.branch,
            parent_revision=parent_revision,
            parent_digest=parent_state_digest,
            checkpoint=checkpoint, payload_digest=payload_digest,
            lease_epoch=lease.epoch, policy_epoch=self._retention_epoch,
            referenced_blobs=referenced_blobs)
        committed: Committed | Rejected = self._store_call(
            "commit", auth, req)
        if isinstance(committed, Rejected) \
                and committed.reason == "stale_policy":
            # retention advanced beneath the session: re-read the live
            # epoch fence and retry once — a second stale_policy is a
            # genuine reject, not a refreshable race.
            pol = self._store_call("retention_policy", auth, self._scope)
            if not isinstance(pol, Rejected):
                self._retention_epoch = pol.policy_epoch
                req = replace(req, policy_epoch=self._retention_epoch)
                committed = self._store_call("commit", auth, req)
        return committed

    # ---------------------------------------------------------------- step

    def step(
        self,
        *,
        event_kind: str = "optional",
        cache_state: str = "unknown",
        auth_context: AuthContext | None = None,
        lossy_compress: bool = False,
        original_input: str | None = None,
        query: str = "",
        projection_fits: Callable[[Projection], bool] | None = None,
        cost_profile: CostProfile = CLOUD_CACHED,
        _inject_functional_failure: bool = False,
    ) -> SessionDecision:
        """One planner step: render → diff → select → decide.

        Functional failures degrade to the last verified projection after
        re-validation; security rejects never reach this path's fallback.

        ``projection_fits`` is an optional wire-side budget predicate the
        caller supplies (the v4 worker passes its reply caps): it runs on
        the rendered projection after the token budget check but before
        the original is pinned or the result cached, so a step whose
        result could never be served leaves no storage side effects. The
        in-process API stays independent of wire limits by leaving it
        ``None``. ``cost_profile`` prices the planner transaction; the
        default ``CLOUD_CACHED`` is unchanged for every existing caller.
        """
        if not isinstance(cost_profile, CostProfile):
            raise ValueError("cost_profile must be a CostProfile")
        auth = auth_context if auth_context is not None else self._auth
        with self._mutation_lock:
            try:
                if _inject_functional_failure:
                    raise _FunctionalFailure("injected functional failure")
                return self._step_locked(
                    auth, event_kind=event_kind, cache_state=cache_state,
                    lossy_compress=lossy_compress,
                    original_input=original_input, query=query,
                    projection_fits=projection_fits,
                    cost_profile=cost_profile)
            except RuntimeError:
                # _FunctionalFailure subclasses RuntimeError — one catch.
                return self._functional_fallback(
                    auth, original_input=original_input,
                    projection_fits=projection_fits)

    def _step_locked(
        self,
        auth: AuthContext,
        *,
        event_kind: str,
        cache_state: str,
        lossy_compress: bool,
        original_input: str | None,
        query: str,
        projection_fits: Callable[[Projection], bool] | None,
        cost_profile: CostProfile,
    ) -> SessionDecision:
        cid = f"step:{len(self._receipts)}"
        input_digest = sha256_text(original_input or "")

        # the read right is enforced at the runtime boundary too: a
        # rightless, revoked, foreign-scope or under-epoch caller gets no
        # projection — the same gate the functional fallback applies.
        read_err = self._check_read_auth(auth)
        if read_err is not None:
            # a storage fault is NOT a security reject: authority could
            # not be verified, so nothing is served — but the receipt
            # names the fault and carries no veto.
            storage_fault = read_err.reason == "storage_unavailable"
            receipt = self._mint_receipt(
                correlation_id=cid, input_digest=input_digest,
                output_digest=_state_digest(self._state),
                tokens_before=0, tokens_after=0,
                reason_codes=(read_err.reason, "step_denied"),
                veto=not storage_fault)
            self._persist_receipt(auth, receipt)
            return SessionDecision(
                committed=False, acted=False,
                revision=self._state.revision, receipt=receipt,
                projection=None, reject_reason=read_err.reason,
                unsealed=self._unsealed,
                security_reject=not storage_fault)

        # stable-mode recoverability: lossy compaction is refused fail-open
        # when any evidence ref it could drop does not resolve — or when the
        # original input itself cannot be persisted as a durable reference.
        extra: tuple[Message, ...] = ()
        original_ref: str | None = None
        lossy: tuple[str, str] | None = None
        if lossy_compress and original_input is not None:
            compressed = self._lossy_compress(auth, original_input, query)
            if compressed is None:
                receipt = self._mint_receipt(
                    correlation_id=cid, input_digest=input_digest,
                    output_digest=_state_digest(self._state),
                    tokens_before=0, tokens_after=0,
                    reason_codes=("evidence_unresolvable_fail_open",))
                self._persist_receipt(auth, receipt)
                return SessionDecision(
                    committed=False, acted=False,
                    revision=self._state.revision, receipt=receipt,
                    projection=None, reject_reason="lossy_refused_fail_open",
                    unsealed=self._unsealed)
            lossy = compressed
            extra = (Message("user", (Part.text_part(
                lossy[0], provenance="user_authored",
                authority="user",
                wire_meta=(("tameru.step_result", "1"),)),)),)

        # candidate invalidation: any drift in the prepared fingerprint
        # forces re-preparation — never serve a stale candidate.
        fingerprint = (
            self._state.revision, auth.epoch, self._policy.digest(),
            self._policy.policy_epoch, self._policy.workspace_fingerprint,
            self._consolidated_revision, cost_profile)
        if self._prepared_fingerprint != fingerprint:
            self._prepared_fingerprint = fingerprint
            self._prepared_candidate = self._prepare_candidate(cost_profile)

        prev_projection = self._last_valid_projection
        fit_result: Fit | None = None
        if self._fitter is not None and self._tool_results:
            prefix_proj = self._render_current(extra, include_history=False)
            prefix_tokens = self._projection_count(prefix_proj).value
            fit_parts: list[FitPart] = [prefix_tokens] if prefix_tokens > 0 else []
            for msg in self._recent_messages[-_MAX_HISTORY_MESSAGES:]:
                rec_id = (
                    msg.parts[0].meta("tameru.record_id")
                    if msg.parts else None)
                if msg.role == "tool" and rec_id is not None and rec_id in self._tool_results:
                    fit_parts.append(self._tool_results[rec_id])
                else:
                    msg_text = "\n".join(p.text for p in msg.parts if p.text)
                    fit_parts.append(self._token_count(msg_text).value)
            fit_result = self._fitter.fit(
                fit_parts, self._policy.budget_tokens,
                cold=(cache_state == "cold"))
        projection = self._render_current(extra)
        projection_count = self._projection_count(projection)
        total_tokens = projection_count.value
        if total_tokens > self._policy.budget_tokens:
            receipt = self._mint_receipt(
                correlation_id=cid, input_digest=input_digest,
                output_digest=projection.digest,
                tokens_before=0, tokens_after=projection_count,
                reason_codes=("budget_exceeded",))
            self._persist_receipt(auth, receipt)
            return SessionDecision(
                committed=False, acted=False,
                revision=self._state.revision, receipt=receipt,
                projection=None, reject_reason="budget_exceeded",
                unsealed=self._unsealed, fit=fit_result)

        # a caller-supplied wire budget (v4 reply caps) is enforced here —
        # after rendering, before the pin below and before the projection
        # is cached — so a result that could never be served stays
        # storage-neutral instead of leaking a hard-pinned original.
        if projection_fits is not None and not projection_fits(projection):
            receipt = self._mint_receipt(
                correlation_id=cid, input_digest=input_digest,
                output_digest=projection.digest,
                tokens_before=0, tokens_after=projection_count,
                reason_codes=("projection_too_large",))
            self._persist_receipt(auth, receipt)
            return SessionDecision(
                committed=False, acted=False,
                revision=self._state.revision, receipt=receipt,
                projection=None, reject_reason="projection_too_large",
                unsealed=self._unsealed, fit=fit_result)

        # the screened original is persisted pinned only now that the step
        # will be served — a rejected step stays storage-neutral: no
        # unreachable hard-pinned blob and no quota leak. If the pin
        # cannot be written the lossy result is refused fail-open.
        if lossy is not None:
            screened_original = lossy[1]
            original = self._store_call(
                "put_blob",
                auth, self._scope, _payload_bytes(screened_original),
                BlobPolicy(
                    pinned=True,
                    source_key=self._scoped_key(
                        "blob", "lossy-original",
                        sha256_text(screened_original))))
            if isinstance(original, Rejected):
                receipt = self._mint_receipt(
                    correlation_id=cid, input_digest=input_digest,
                    output_digest=_state_digest(self._state),
                    tokens_before=0, tokens_after=0,
                    reason_codes=("evidence_unresolvable_fail_open",))
                self._persist_receipt(auth, receipt)
                return SessionDecision(
                    committed=False, acted=False,
                    revision=self._state.revision, receipt=receipt,
                    projection=None, reject_reason="lossy_refused_fail_open",
                    unsealed=self._unsealed)
            self._blob_refs[original.ref_id] = original.digest
            self._recall_refs.setdefault(original.ref_id, original.digest)
            original_ref = original.ref_id

        # diff + reusable prefix + joint select — no provider token streams
        # are available in-process, so the diff stays conservative.
        change = projection_diff(
            prev_projection if prev_projection is not None else projection,
            projection,
            tokenizer_ref=self._tokenizer_ref)
        block = max(1, self._target.cache_block_size)
        reuse = reusable_prefix(
            total_tokens=total_tokens,
            earliest_changed_token=change.index,
            cache_block_size=block,
            identity_matches=(self._tokenizer_ref == self._target.tokenizer_id))
        ctx = DecisionContext(
            event_kind=event_kind, cache_state=cache_state,
            stock_state="disabled", total_tokens=total_tokens,
            block_size=block)
        candidates = ((self._prepared_candidate,)
                      if self._prepared_candidate is not None else ())
        decision = select(
            candidates, ctx, cost_profile,
            reused_tokens=reuse.eligible_tokens)

        acted = decision.acted or bool(fit_result and fit_result.changes)
        if decision.acted and self._prepared_candidate is not None \
                and self._prepared_candidate.kind == "consolidate-state-notes":
            # paying the consolidation rewrite folds sparse notes into the
            # stable prefix — the snapshot boundary advances.
            self._consolidated_revision = self._state.revision

        tokens_before = (
            self._projection_count(prev_projection)
            if prev_projection is not None else 0)
        receipt = self._mint_receipt(
            correlation_id=cid, input_digest=input_digest,
            output_digest=projection.digest,
            tokens_before=tokens_before, tokens_after=projection_count,
            reason_codes=(
                ("planner-act",) if decision.acted else ("keep-now",))
            + (("fitter-act",) if fit_result and fit_result.changes else ())
            + (change.reason,)
            + ((f"omitted:{len(projection.omitted)}",)
               if projection.omitted else ()),
            selected=(original_ref,) if original_ref is not None else ())
        self._persist_receipt(auth, receipt)
        self._last_valid_projection = projection
        self._last_valid_state = self._state
        return SessionDecision(
            committed=False, acted=acted, revision=self._state.revision,
            receipt=receipt, projection=projection, unsealed=self._unsealed,
            blob_ref=original_ref, planner=decision, fit=fit_result)

    def _prepare_candidate(
        self, cost_profile: CostProfile
    ) -> CandidateAction | None:
        """The one candidate this session knows: consolidate sparse notes
        into the stable prefix when any exist past the snapshot boundary."""
        view = self._evidence_view()
        if not view.sparse_notes:
            return None
        sparse_tokens = sum(
            self._token_count(n.summary).value for n in view.sparse_notes)
        if sparse_tokens <= 0:
            return None
        # utility = sparse tokens re-sent every turn over an 8-turn
        # horizon, priced at the uncached-minus-cached read spread —
        # consolidation only pays while future reads still cost the
        # difference folding the notes removes.
        return CandidateAction(
            position=self._consolidation_position(),
            kind="consolidate-state-notes",
            utility_utok=(
                sparse_tokens * _CONSOLIDATION_HORIZON_TURNS
                * max(0, cost_profile.uncached_token
                      - cost_profile.cached_read_token)))

    def _consolidation_position(self) -> int:
        """Token offset where a consolidation first diverges: the leading
        run of messages byte-identical between the current render and the
        render with every sparse note already folded into the snapshot.
        Consolidation inserts into the stable prefix, so everything after
        the insertion point — not just the sparse tail — is rebuilt."""
        current = self._render_current()
        consolidated = self._render_current(
            consolidated_revision=self._state.revision)
        same = 0
        for before, after in zip(current.messages, consolidated.messages):
            if before != after:
                break
            same += 1
        return sum(
            self._token_count(m.text).value
            for m in current.messages[:same])

    def _lossy_compress(
        self, auth: AuthContext, text: str, query: str
    ) -> tuple[str, str] | None:
        """Fail-open lossy compaction → ``(compressed, screened_original)``.

        ``None`` means the caller must keep the original untouched: an
        evidence ref the compression could drop does not resolve. The
        screened original comes back for the caller to persist pinned
        ONLY if the step is accepted — a rejected step must leave no
        hard-pinned blob behind. Lossy output is never the only copy of
        its input once it is served.
        """
        # the pinned original is durable storage: screen credentials
        # exactly like ingest payloads before any bytes reach the store.
        if contains_secret(text):
            text = redact_secrets_in(text)
        # every evidence ref the state cites must resolve before anything
        # derived from it may be dropped
        refs = {ev for r in self._state.records for ev in r.evidence}
        refs |= set(self._blob_refs)
        for ref in refs:
            res = self._store_call("read_range", auth, ref, 0, 1)
            # ``bad_range`` on this probe means the blob exists, is
            # authorised and untombstoned but holds zero bytes — an
            # empty pinned original is still resolvable evidence.
            if isinstance(res, Rejected) and res.detail != "bad_range":
                return None
        labelled = label_lines(text.splitlines(), source_authority="user")
        if lossy_transform_permitted(labelled):
            result = compress_context(text, query or "", ccr=False)
            return result.compressed_text, text
        # quarantined lines survive verbatim; only permitted lines compress
        safe = "\n".join(line.text for line in strip_quarantined(labelled))
        held = [line.text for line in labelled if line.quarantined]
        result = compress_context(safe, query or "", ccr=False)
        return (result.compressed_text + (
            "\n" + "\n".join(held) if held else ""), text)

    # ------------------------------------------------------------- fallback

    def _projection_records_valid(self) -> bool:
        """No record rendered into the last valid projection was revoked or
        invalidated since — a stale projection is never served."""
        if self._last_valid_state is None:
            return False
        before = self._record_statuses(self._last_valid_state)
        now = self._record_statuses(self._state)
        for rid, status in before.items():
            if now.get(rid) != status:
                return False
        return True

    def _functional_fallback(
        self,
        auth: AuthContext,
        *,
        original_input: str | None,
        projection_fits: Callable[[Projection], bool] | None,
    ) -> SessionDecision:
        """Degrade to last verified state — NEVER a security accept.

        Re-validates auth (revocation, epoch, scope), policy drift and
        projection freshness before serving anything cached. The cached
        projection is served only when the caller supplied NO fresh
        ``original_input`` (a cached view must never stand in for new
        input), it is currently authorised, fresh, carries no transient
        step result minted for a different input, the policy is
        unchanged AND the whole rendered view still fits both the token
        budget and the caller's wire-fit predicate; the original-input
        fallback renders through ``_render_current`` so pins, notes,
        history, system prompt and tool schemas all count.
        """
        cid = f"fallback:{len(self._receipts)}"
        input_digest = sha256_text(original_input or "")
        read_err = self._check_read_auth(auth)
        if read_err is not None:
            storage_fault = read_err.reason == "storage_unavailable"
            receipt = self._mint_receipt(
                correlation_id=cid, input_digest=input_digest,
                output_digest=_state_digest(self._state),
                tokens_before=0, tokens_after=0,
                reason_codes=(read_err.reason, "functional_fallback_denied"),
                veto=not storage_fault)
            self._persist_receipt(auth, receipt)
            return SessionDecision(
                committed=False, acted=False,
                revision=self._state.revision, receipt=receipt,
                projection=None, reject_reason=read_err.reason,
                degraded=True, unsealed=self._unsealed,
                security_reject=not storage_fault)

        policy_ok = (
            self._policy.digest() == self._last_valid_policy_digest
            and self._policy.policy_epoch == self._last_valid_policy_epoch)
        cached = self._last_valid_projection
        if (original_input is None and policy_ok and cached is not None
                and self._projection_records_valid()
                and not self._projection_transient(cached)):
            cached_count = self._projection_count(cached)
            if (cached_count.value <= self._policy.budget_tokens
                    and (projection_fits is None
                         or projection_fits(cached))):
                receipt = self._mint_receipt(
                    correlation_id=cid, input_digest=input_digest,
                    output_digest=cached.digest,
                    tokens_before=0, tokens_after=cached_count,
                    reason_codes=("functional_fallback_cached",))
                self._persist_receipt(auth, receipt)
                return SessionDecision(
                    committed=False, acted=False,
                    revision=self._state.revision, receipt=receipt,
                    projection=cached, degraded=True,
                    reject_reason="functional_fallback_cached",
                    unsealed=self._unsealed)

        # policy drifted, the cached view is stale/transient/over-budget,
        # or it fails the wire predicate: the CURRENT original input is
        # the honest fallback when the ENTIRE rendered view — system
        # prompt, tool schemas, pins, notes and history included — fits
        # both budgets. Nothing is pinned on this path.
        if original_input is not None:
            screened = original_input
            if contains_secret(screened):
                screened = redact_secrets_in(screened)
            projection = self._render_current((Message(
                "user", (Part.text_part(
                    screened, provenance="user_authored",
                    authority="user",
                    wire_meta=(("tameru.step_result", "1"),)),)),))
            count = self._projection_count(projection)
            if (count.value <= self._policy.budget_tokens
                    and (projection_fits is None
                         or projection_fits(projection))):
                receipt = self._mint_receipt(
                    correlation_id=cid, input_digest=input_digest,
                    output_digest=projection.digest,
                    tokens_before=0, tokens_after=count,
                    reason_codes=("functional_fallback_original",))
                self._persist_receipt(auth, receipt)
                return SessionDecision(
                    committed=False, acted=False,
                    revision=self._state.revision, receipt=receipt,
                    projection=projection, degraded=True,
                    reject_reason="functional_fallback_original",
                    unsealed=self._unsealed)

        receipt = self._mint_receipt(
            correlation_id=cid, input_digest=input_digest,
            output_digest=_state_digest(self._state),
            tokens_before=0, tokens_after=0,
            reason_codes=("functional_fallback_failed",))
        self._persist_receipt(auth, receipt)
        return SessionDecision(
            committed=False, acted=False, revision=self._state.revision,
            receipt=receipt, projection=None, degraded=True,
            reject_reason="functional_fallback_failed", unsealed=self._unsealed)

    # ------------------------------------------------------------- restore

    def restore(
        self,
        ref_id: str,
        start: int = 0,
        end: int | None = None,
        *,
        auth_context: AuthContext | None = None,
    ) -> tuple[bytes, tuple[LabelledLine, ...]] | Rejected:
        """Read-only restore: raw bytes plus C04 re-screened lines.

        Restored content is NEVER trusted — every line is re-labelled as
        ``observation``-sourced so instruction-imitating payloads stay
        quarantined.
        """
        auth = auth_context if auth_context is not None else self._auth
        # the documented recovery right gates the boundary BEFORE any
        # protected blob bytes are read; storage authz stays as depth.
        if not auth.permits("restore"):
            return Rejected("unauthorised", missing_right="restore")
        data = self._store_call("read_range", auth, ref_id, start, end)
        if isinstance(data, Rejected):
            return data
        self._note_fitter_read_backs((ref_id,))
        labelled = tuple(label_lines(
            _stored_payload_text(data).splitlines(),
            source_authority="observation"))
        return data, labelled

    def _dead_payload_refs(self) -> frozenset[str]:
        """Blob refs whose content is dead: payloads tied by digest to a
        replaced instruction — a closed version of a note-authority
        record — or to any version of a record whose current version is
        dead, plus refs cited as evidence only by dead current records.
        Restoring or recalling these would resurrect retracted or
        replaced instructions; closed versions of sub-user records are
        evidence, not instructions, and stay recoverable while their
        record lives."""
        live_digests: set[str] = set()
        dead_digests: set[str] = set()
        current_status = {
            r.record_id: r.status for r in self._state.records if r.current}
        for r in self._state.records:
            digest = r.payload_digest
            if not digest:
                continue
            if r.current:
                if r.status in _DEAD_STATUSES:
                    dead_digests.add(digest)
                else:
                    live_digests.add(digest)
            elif (r.authority in _NOTE_AUTHORITIES
                    or current_status.get(r.record_id) in _DEAD_STATUSES):
                dead_digests.add(digest)
        tied_dead = dead_digests - live_digests
        out = {
            ref_id for ref_id, digest in (
                self._recall_refs).items()
            if digest in tied_dead
        }
        citing: dict[str, list[bool]] = {}
        for r in self._state.records:
            if not r.current:
                continue
            is_dead = r.status in _DEAD_STATUSES
            for ref_id in r.evidence:
                citing.setdefault(ref_id, []).append(is_dead)
        for ref_id, flags in citing.items():
            if flags and all(flags):
                out.add(ref_id)
        return frozenset(out)

    def _publish_dead_payload_refs(
        self,
        auth: AuthContext,
        *,
        live_refs: frozenset[str] = frozenset(),
    ) -> bool:
        """Publish only newly withdrawn refs and explicitly reauthorized refs
        tagged with their commit revision so stale retries cannot overwrite a
        newer withdrawal or reauthorization. Retains unsent deltas on failure
        so subsequent model-facing reads retry and fail closed until sent."""
        if not hasattr(self._storage, "record_dead_refs"):
            return True
        local_dead = self._dead_payload_refs()
        rev = self._commit_revision if self._commit_revision is not None else 0
        newly_dead = local_dead - self._published_dead_set
        pending_dead = dict(self._pending_dead_refs)
        pending_live = dict(self._pending_live_refs)
        for ref_id in newly_dead:
            pending_dead[ref_id] = max(pending_dead.get(ref_id, -1), rev)
            if pending_live.get(ref_id, -1) <= rev:
                pending_live.pop(ref_id, None)
        for ref_id in live_refs:
            if ref_id not in newly_dead:
                pending_live[ref_id] = max(pending_live.get(ref_id, -1), rev)
                if pending_dead.get(ref_id, -1) <= rev:
                    pending_dead.pop(ref_id, None)
        if not pending_dead and not pending_live:
            self._published_dead_set = local_dead
            return True
        by_rev: dict[int, tuple[set[str], set[str]]] = {}
        for ref_id, r in pending_dead.items():
            by_rev.setdefault(r, (set(), set()))[0].add(ref_id)
        for ref_id, r in pending_live.items():
            by_rev.setdefault(r, (set(), set()))[1].add(ref_id)
        for batch_rev in sorted(by_rev):
            d_set, l_set = by_rev[batch_rev]
            res = self._store_call(
                "record_dead_refs", auth, self._scope,
                frozenset(d_set), live_refs=frozenset(l_set),
                revision=batch_rev,
            )
            if isinstance(res, Rejected):
                self._pending_dead_refs = pending_dead
                self._pending_live_refs = pending_live
                return False
            for ref_id in d_set:
                pending_dead.pop(ref_id, None)
            for ref_id in l_set:
                pending_live.pop(ref_id, None)
        self._published_dead_set = local_dead
        self._pending_dead_refs = {}
        self._pending_live_refs = {}
        return True

    def _effective_dead_payload_refs(
        self, auth: AuthContext
    ) -> frozenset[str] | Rejected:
        """Local dead payload refs unioned with scope-level tombstones.

        Retries any pending tombstone publication first and fails closed
        (returns ``Rejected``) if publication or reading scope tombstones
        rejects or faults."""
        if self._pending_dead_refs or self._pending_live_refs:
            if not self._publish_dead_payload_refs(auth):
                return Rejected("storage_unavailable")
        local_dead = self._dead_payload_refs()
        if not hasattr(self._storage, "scope_dead_refs"):
            return local_dead
        scope_dead = self._store_call("scope_dead_refs", auth, self._scope)
        if isinstance(scope_dead, Rejected):
            return scope_dead
        if not isinstance(scope_dead, (set, frozenset)) or not all(
            isinstance(ref, str) for ref in scope_dead
        ):
            return Rejected("storage_unavailable")
        return local_dead | frozenset(str(ref) for ref in scope_dead)

    def recall(
        self,
        query: str,
        *,
        limit: int = 5,
        max_bytes: int = 16_384,
        exclude_refs: frozenset[str] = frozenset(),
        auth_context: AuthContext | None = None,
    ) -> RecallOutcome | Rejected:
        """Deterministic question-driven recall over this session's
        stored payloads. Read-only: no receipts, no state change, and
        every returned line is re-screened as ``observation``-sourced.
        ``unmatched_terms`` lists query terms found in no scanned
        payload; when ``truncated`` is true, older payloads beyond the
        scan cap were not searched."""
        auth = auth_context if auth_context is not None else self._auth
        if not auth.permits("restore"):
            return Rejected("unauthorised", missing_right="restore")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) \
                or max_bytes < 1:
            raise ValueError("max_bytes must be a positive int")
        dead = self._effective_dead_payload_refs(auth)
        if isinstance(dead, Rejected):
            return dead
        docs: list[tuple[str, bytes]] = []
        scanned_refs = 0
        skipped_refs = 0
        scan_truncated = False
        payload_refs = self._recall_refs
        scanned = 0
        # Read newest-first — the same order rank_spans scans — under
        # the same byte cap, so the cap stops reads at the document it
        # would stop scoring instead of fetching every blob first.
        for ref_id, _digest in reversed(list(payload_refs.items())):
            if ref_id in exclude_refs or ref_id in dead:
                continue
            remaining = SCAN_CAP_BYTES - scanned
            data = self._store_call(
                "read_range", auth, ref_id, 0, remaining + 1)
            if isinstance(data, Rejected):
                if data.detail == "bad_range":
                    # end beyond the blob's size: the whole document
                    # fits the remaining budget — read it in full.
                    data = self._store_call("read_range", auth, ref_id)
                if isinstance(data, Rejected):
                    if data.reason in ("unauthorised", "storage_unavailable"):
                        return data
                    skipped_refs += 1
                    continue
            if len(data) > remaining:
                # Larger than the remaining scan budget — the same
                # stop rule rank_spans applies: older payloads stay
                # unread.
                scan_truncated = True
                break
            docs.append((ref_id, data))
            scanned += len(data)
            scanned_refs += 1
        docs.reverse()
        ranking = rank_spans(docs, query, limit=limit)
        by_ref = {ref_id: data for ref_id, data in docs}
        hits: list[RecallHit] = []
        total = 0
        dropped = False
        for span in ranking.spans:
            size = span.end - span.start
            if total + size > max_bytes:
                dropped = True
                break
            total += size
            text = _stored_payload_text(
                by_ref[span.ref_id][span.start:span.end])
            hits.append(RecallHit(
                ref_id=span.ref_id, start=span.start, end=span.end,
                score=span.score,
                lines=tuple(label_lines(
                    text.splitlines(), source_authority="observation"))))
        if hits:
            self._note_fitter_read_backs(tuple(h.ref_id for h in hits))
        return RecallOutcome(
            hits=tuple(hits), scanned_refs=scanned_refs,
            skipped_refs=skipped_refs,
            truncated=scan_truncated or ranking.truncated or dropped,
            unmatched_terms=ranking.unmatched_terms)

    # -------------------------------------------------------------- export

    def search_original(
        self,
        ref_id: str,
        pattern: str,
        *,
        regex: bool = False,
        case_sensitive: bool = False,
        start_line: int = 1,
        end_line: int | None = None,
        context_lines: int = 0,
        limit: int = MAX_LIMIT,
        max_bytes: int = 16_384,
        block_dead: bool = True,
        auth_context: AuthContext | None = None,
    ) -> SearchOutcome | Rejected:
        """Deterministic scoped search (literal or safe regex) inside one
        stored original payload. Read-only: gates on ``restore``, blocks
        dead payload refs by default (including scope-level tombstones),
        caps reads at ``SCAN_CAP_BYTES`` and re-screens every returned line
        as ``observation``-sourced."""
        auth = auth_context if auth_context is not None else self._auth
        if not auth.permits("restore"):
            return Rejected("unauthorised", missing_right="restore")
        if block_dead:
            dead = self._effective_dead_payload_refs(auth)
            if isinstance(dead, Rejected):
                return dead
            if ref_id in dead:
                return Rejected("unauthorised", detail="revoked_or_blocked")
        size_truncated = False
        data = self._store_call("read_range", auth, ref_id, 0, SCAN_CAP_BYTES)
        if isinstance(data, Rejected):
            if data.detail == "bad_range":
                data = self._store_call("read_range", auth, ref_id)
            if isinstance(data, Rejected):
                return data
        elif len(data) >= SCAN_CAP_BYTES:
            size_truncated = True
        self._note_fitter_read_backs((ref_id,))
        found = search_lines(
            data,
            pattern,
            regex=regex,
            case_sensitive=case_sensitive,
            start_line=start_line,
            end_line=end_line,
            context_lines=context_lines,
            limit=limit,
            max_bytes=max_bytes,
        )
        hits: list[SearchHit] = []
        for match in found.matches:
            raw_line = _stored_payload_text(
                data[match.start:match.end]).rstrip("\r\n")
            screened = label_lines([raw_line], source_authority="observation")
            hits.append(SearchHit(
                ref_id=ref_id,
                line_number=match.line_number,
                start=match.start,
                end=match.end,
                matched=match.matched,
                line=screened[0] if screened else LabelledLine(
                    text="",
                    authority="observation",
                    instruction_imitating=False,
                    forged_label=False,
                    quarantined=False,
                ),
            ))
        return SearchOutcome(
            ref_id=ref_id,
            hits=tuple(hits),
            total_matches=found.total_matches,
            line_count=found.line_count,
            truncated=size_truncated or found.truncated,
        )

    # -------------------------------------------------------------- export

    def export_manifest(
        self, auth_context: AuthContext
    ) -> dict[str, Any] | Rejected:
        """Export the committed state as a ``context-manifest/1`` bundle.

        ``permission_ref`` records never cross harnesses — the handoff
        materialisation excludes them by construction.
        """
        if not auth_context.permits("export"):
            return Rejected("unauthorised", missing_right="export")
        # one committed snapshot: the mutation lock spans ref paging AND
        # the state read, so no ingest/import can commit in between and
        # leave the manifest describing two different revisions.
        with self._mutation_lock:
            return self._export_locked(auth_context)

    def _export_locked(
        self, auth_context: AuthContext
    ) -> dict[str, Any] | Rejected:
        export_id = self._store_call("begin_export", auth_context, self._scope)
        if isinstance(export_id, Rejected):
            return export_id
        refs: list[dict[str, str]] = []
        seen_refs: set[str] = set()
        cursor = 0
        try:
            while True:
                page = self._store_call(
                    "read_export_page", auth_context, export_id, cursor)
                if isinstance(page, Rejected):
                    return page
                for br in page.blob_refs:
                    if br.ref_id not in seen_refs:
                        seen_refs.add(br.ref_id)
                        refs.append({"ref_id": br.ref_id, "digest": br.digest})
                if page.done or page.next_cursor is None:
                    break
                cursor = page.next_cursor
        finally:
            # ``_store_call`` converts adapter faults to Rejected — a
            # failing close can never mask the export's own outcome.
            self._store_call("close_export", auth_context, export_id)

        handoff = materialise_handoff(self._state)
        head = self._head
        manifest = {
            "schema": "tameru.context-manifest/1",
            "manifest_id": (
                f"manifest-{_state_digest(self._state)[:32]}"),
            "checkpoint": (
                head.checkpoint_id if head is not None else "ckpt-genesis"),
            "branch": self._state.branch,
            "state_digest": _state_digest(self._state),
            "policy_digest": self._policy.digest(),
            "engine_version": self._runtime_triple.engine_version,
            "python_requires": self._runtime_triple.python_version,
            "unidata_version": self._runtime_triple.unidata_version,
            "downgrade": "observation_untrusted",
        }
        validate(manifest, load_schema("context-manifest/1"))
        records = [_record_dict(r) for r in handoff.records]
        lineage = list(self._state.lineage)
        parents = [list(p) for p in self._state.parents]
        payload = {
            "manifest": manifest, "records": records, "refs": refs,
            "lineage": lineage, "parents": parents,
            "workspace_fingerprint": self._policy.workspace_fingerprint,
            "source_tenant": auth_context.tenant,
            "source_branch": auth_context.branch,
        }
        return {
            "manifest": manifest,
            "integrity_digest": sha256_canonical(payload),
            "workspace_fingerprint": self._policy.workspace_fingerprint,
            "source_tenant": auth_context.tenant,
            "source_branch": auth_context.branch,
            "lineage": lineage,
            "parents": parents,
            "records": records,
            "refs": refs,
        }

    # ------------------------------------------------------------- import

    def import_manifest(
        self,
        auth_context: AuthContext,
        bundle: dict[str, Any],
    ) -> SessionDecision:
        """Five-check fail-closed manifest import with mandatory downgrade.

        The workspace check is receiver-bound: the bundle's declared
        ``workspace_fingerprint`` must equal THIS session's configured
        policy fingerprint — a caller cannot assert an expectation.
        """
        with self._mutation_lock:
            return self._import_locked(auth_context, bundle)

    def _import_locked(
        self,
        auth: AuthContext,
        bundle: dict[str, Any],
    ) -> SessionDecision:
        if not isinstance(bundle, dict):
            bundle = {}

        def fail(reason: str, manifest_id: str = "") -> SessionDecision:
            cid = f"import:{manifest_id[:96] or 'unknown'}"
            receipt = self._mint_receipt(
                correlation_id=cid,
                input_digest=sha256_canonical({
                    k: bundle.get(k) for k in (
                        "manifest", "records", "refs", "lineage",
                        "parents", "workspace_fingerprint",
                        "source_tenant", "source_branch")}),
                output_digest=_state_digest(self._state),
                tokens_before=0, tokens_after=0,
                reason_codes=(reason,), veto=True)
            self._persist_receipt(auth, receipt)
            return SessionDecision(
                committed=False, acted=False,
                revision=self._state.revision, receipt=receipt,
                projection=None, reject_reason=reason,
                unsealed=self._unsealed, security_reject=True)

        # 1. integrity: recompute over the canonical payload fields
        try:
            payload = {
                "manifest": bundle["manifest"],
                "records": bundle["records"],
                "refs": bundle["refs"],
                "lineage": bundle["lineage"],
                "parents": bundle["parents"],
                "workspace_fingerprint": bundle["workspace_fingerprint"],
                "source_tenant": bundle["source_tenant"],
                "source_branch": bundle["source_branch"],
            }
        except (KeyError, TypeError):
            return fail("manifest_integrity_failed")
        if sha256_canonical(payload) != bundle.get("integrity_digest"):
            return fail("manifest_integrity_failed")

        # 2. schema
        try:
            manifest = bundle["manifest"]
            validate(manifest, load_schema("context-manifest/1"))
        except (ValidationFailure, KeyError, TypeError):
            return fail("manifest_schema_invalid")
        manifest_id = str(manifest.get("manifest_id", ""))

        # 3. provenance / replay
        if not manifest_id:
            return fail("manifest_provenance_invalid")
        if manifest_id in self._imported_manifest_ids:
            return fail("manifest_replay", manifest_id)
        # durable replay guard: the committed state's applied-delta marker
        # survives restart — an in-memory set alone cannot see a replay.
        if f"import:{manifest_id[:80]}" in self._state.applied_delta_ids:
            return fail("manifest_replay", manifest_id)
        if manifest.get("downgrade") != "observation_untrusted":
            return fail("manifest_provenance_invalid", manifest_id)

        # 4. destination authority + scope binding
        if not auth.permits("import"):
            return fail("unauthorised", manifest_id)
        if bundle.get("source_tenant") != auth.tenant \
                or bundle.get("source_branch") != auth.branch:
            return fail("foreign_scope_import", manifest_id)
        resolved_refs: list[str] = []
        raw_refs = bundle.get("refs", ())
        if not isinstance(raw_refs, (list, tuple)):
            return fail("foreign_scope_import", manifest_id)
        # payload bytes the bundle's records claim: only refs whose
        # verified content digest matches a record's payload_digest are
        # retained — every other blob is discarded unread.
        raw_records = bundle.get("records")
        needed_digests = {
            rec["payload_digest"]
            for rec in (raw_records
                        if isinstance(raw_records, (list, tuple)) else ())
            if isinstance(rec, dict)
            and isinstance(rec.get("payload_digest"), str)
            and rec["payload_digest"]}
        payload_texts: dict[str, str] = {}
        # ref_id -> verified content digest for manifest blobs that carry
        # a record payload — candidates for recall registration after the
        # commit lands; unrelated manifest blobs never qualify.
        payload_refs: dict[str, str] = {}
        for ref in raw_refs:
            ref_id = ref.get("ref_id") if isinstance(ref, dict) else None
            ref_digest = ref.get("digest") if isinstance(ref, dict) else None
            if not isinstance(ref_id, str) or not ref_id:
                return fail("foreign_scope_import", manifest_id)
            data = self._store_call("read_range", auth, ref_id)
            if isinstance(data, Rejected):
                # unknown to this store or bound to a foreign scope —
                # either way it does not belong to the destination. A
                # storage fault is reported honestly, not as scope.
                if data.reason == "storage_unavailable":
                    return fail("storage_unavailable", manifest_id)
                return fail(
                    "unauthorised" if data.reason == "unauthorised"
                    else "foreign_scope_import", manifest_id)
            data_digest = sha256_bytes(data)
            if (isinstance(ref_digest, str) and len(ref_digest) == 64
                    and data_digest != ref_digest):
                return fail("foreign_scope_import", manifest_id)
            if data_digest in needed_digests:
                payload_texts[data_digest] = _stored_payload_text(data)
                payload_refs[ref_id] = data_digest
            resolved_refs.append(ref_id)

        # 5. workspace match — bound to the receiver's configured policy
        # fingerprint, never to a caller-supplied expectation
        if (bundle.get("workspace_fingerprint")
                != self._policy.workspace_fingerprint):
            return fail("workspace_mismatch", manifest_id)

        # ---- success path: mandatory downgrade import ----
        try:
            (imported, quarantined, untrusted_evidence,
             collisions, orig_statuses) = self._downgrade_records(
                bundle.get("records", ()), manifest_id)
            raw_lineage = bundle.get("lineage", ())
            if isinstance(raw_lineage, str):
                raw_lineage = (raw_lineage,)
            lineage = tuple(self._state.lineage) + tuple(
                str(entry) for entry in raw_lineage
                if str(entry) not in self._state.lineage)
            parents = tuple(self._state.parents) + tuple(
                (str(p[0]), int(p[1]))
                for p in bundle.get("parents", ())
                if isinstance(p, (list, tuple)) and len(p) >= 2
                and (str(p[0]), int(p[1])) not in self._state.parents)
        except (ValueError, KeyError, TypeError, IndexError):
            return fail("manifest_schema_invalid", manifest_id)

        # 6. verified transition — the imported record set must pass the
        # same C09 gates an ingest delta faces (structure, evidence
        # dependency, economic effect, authority veto) plus the reducer's
        # add-only invariants, BEFORE any next state is constructed. The
        # reducer itself cannot express a downgraded import (its ``add``
        # forces status/evidence/provenance), so equivalence is enforced
        # explicitly; commit binding stays with ``_commit_state``.
        if imported:
            reject = self._verify_import_transition(
                imported, resolved_refs, manifest_id)
            if reject is not None:
                return fail(reject, manifest_id)

        new_rev = self._state.revision + 1
        # divergent same-id imports are kept, never auto-resolved: both
        # versions coexist and a Conflict records the divergence. The id's
        # owner may be an existing current record or an earlier record in
        # this same bundle.
        conflicts = list(self._state.conflicts)
        for orig_rid, imported_rec in collisions:
            owner = next(
                (r for r in self._state.records
                 if r.record_id == orig_rid and r.current), None)
            owner_status = owner.status if owner is not None else ""
            if owner is None:
                pos = next(
                    i for i, r in enumerate(imported)
                    if r is imported_rec)
                owner = next(
                    (r for r in imported[:pos]
                     if r.record_id == orig_rid), None)
                if owner is not None:
                    owner_status = orig_statuses.get(
                        owner.record_id, owner.status)
            # statuses compare PRE-downgrade: an imported "complete" that
            # arrives "active" is not divergent from a local "complete".
            if owner is not None and _import_diverges(
                    owner, imported_rec,
                    a_status=owner_status,
                    b_status=orig_statuses.get(
                        imported_rec.record_id, imported_rec.status)):
                conflicts.append(Conflict(
                    conflict_id=(
                        f"import:{manifest_id[:32]}:{orig_rid}:"
                        f"{len(conflicts)}"),
                    record_id=orig_rid, reason="import-conflict",
                    lineages=()))
        # Conflicts are never truncated (reducer contract): reaching
        # MAX_CONFLICTS raises the host-visible flag, every entry stays.
        needs_clarification = (
            self._state.needs_clarification
            or len(conflicts) >= MAX_CONFLICTS)
        next_state = IntentState(
            branch=self._state.branch, revision=new_rev,
            records=self._state.records + tuple(imported),
            conflicts=tuple(conflicts),
            applied_delta_ids=(self._state.applied_delta_ids
                               | {f"import:{manifest_id[:80]}"}),
            lineage=lineage, parents=parents,
            needs_clarification=needs_clarification,
            revoked_permissions=self._state.revoked_permissions,
            gc_roots=self._state.gc_roots)

        # A pristine receiver on the same store can complete the
        # hand-off through the public API: when the branch head IS the
        # exported checkpoint it becomes this commit's CAS parent —
        # proven through ``heads`` + ``journal``, never by poking
        # session state. A moved head or missing rights keeps the
        # honest ``stale_parent``.
        cas_parent: tuple[str | None, str | None, int] | None = None
        if (self._head is None and self._commit_revision is None
                and self._state.revision == 0):
            heads_map = self._store_call("heads", auth, self._scope)
            if not isinstance(heads_map, Rejected):
                head_cp = heads_map.get(self._state.branch)
                if (head_cp is not None
                        and head_cp.checkpoint_id
                        == manifest.get("checkpoint")
                        and head_cp.state_digest
                        == manifest.get("state_digest")):
                    head_rev = self._store_head_revision(
                        auth, self._state.branch, head_cp.state_digest)
                    if head_rev is not None:
                        cas_parent = (
                            head_cp.checkpoint_id,
                            head_cp.state_digest, head_rev)
                elif (head_cp is not None
                        and head_cp.state_digest
                        == _state_digest(next_state)
                        and head_cp.parent == manifest.get("checkpoint")):
                    # The head IS this exact import already landed —
                    # the first attempt committed but its ack was lost.
                    # Rebuild the ORIGINAL cas parent from the manifest
                    # so the store's idempotent dedup returns the first
                    # ``Committed``; any other head stays ``stale_parent``.
                    orig_rev = self._store_head_revision(
                        auth, self._state.branch,
                        str(manifest.get("state_digest")))
                    if orig_rev is not None:
                        cas_parent = (
                            str(manifest.get("checkpoint")),
                            str(manifest.get("state_digest")), orig_rev)

        committed = self._commit_state(
            auth, next_state, idempotency_key=f"import:{manifest_id}",
            referenced_blobs=tuple(resolved_refs),
            correlation_id=f"import:{manifest_id[:96]}",
            input_digest=sha256_text(manifest_id), parent=cas_parent)
        if isinstance(committed, Rejected):
            return fail(committed.reason, manifest_id)

        self._state = next_state
        self._head = committed.checkpoint
        self._commit_revision = committed.revision
        self._quarantined_imported_pins.update(quarantined)
        self._imported_manifest_ids.add(manifest_id)
        self._untrusted_only_refs.update(untrusted_evidence)
        # Register recall visibility for every verified payload ref an
        # imported record claims, in BUNDLE RECORD order — manifest ref
        # order follows export paging, not arrival semantics. Dead
        # statuses now survive the downgrade, so ``_dead_payload_refs``
        # excludes a donor's withdrawn payload at every hop —
        # registration needs no live-status filter, and digests only
        # closed bundle versions claim never qualify. ``_blob_refs``
        # stays untouched: these refs are observation text, never
        # citable evidence.
        refs_by_digest: dict[str, list[str]] = {}
        for ref_id, digest in payload_refs.items():
            refs_by_digest.setdefault(digest, []).append(ref_id)
        for rec in imported:
            for ref_id in refs_by_digest.get(rec.payload_digest, ()):
                self._recall_refs.setdefault(ref_id, rec.payload_digest)
        self._publish_dead_payload_refs(auth)
        for rec in imported:
            # bind verified payload bytes where the bundle carried them:
            # the record keeps its downgraded authority and the text
            # enters history as untrusted tool output — never promoted.
            # A dead-status import stays withdrawn: its text never
            # enters history or ``_record_texts`` — a live imported
            # record carrying the same digest appends it under its own
            # binding.
            dead = rec.status in _DEAD_STATUSES
            text = payload_texts.get(rec.payload_digest)
            self._record_texts[rec.record_id] = (
                text if text is not None and not dead else "")
            self._record_rev[rec.record_id] = new_rev
            if text is not None and not dead:
                msg = Message(
                    role="tool",
                    parts=(Part.text_part(
                        text, provenance="tool_output",
                        authority=Authority.OBSERVATION_UNTRUSTED
                        .name.lower()),))
                # re-importing overlapping content must not stack identical
                # copies in the history window — the bytes are already
                # visible, only the record bindings are new. Equality is
                # role+text, not Message identity: ingest entries carry a
                # ``tameru.record_id`` wire tag the import copy lacks, and
                # that internal tag must not defeat the dedup.
                if not any(
                        m.role == msg.role and m.text == msg.text
                        for m in self._recent_messages):
                    self._recent_messages.append(msg)
        del self._recent_messages[:-_MAX_HISTORY_MESSAGES]
        rendered = self._render_current()
        receipt = self._mint_receipt(
            correlation_id=f"import:{manifest_id[:96]}",
            input_digest=sha256_text(manifest_id),
            output_digest=committed.checkpoint.state_digest,
            tokens_before=0,
            tokens_after=self._projection_count(rendered),
            reason_codes=("imported", f"records:{len(imported)}"))
        self._persist_receipt(auth, receipt)
        self._last_valid_projection = rendered
        self._last_valid_state = self._state
        # same gate as the ingest commit: ``import`` + ``commit`` rights
        # authorise the write, never the read — the projection is withheld
        # from a caller that fails the read/live-fencing check.
        served: Projection | None = rendered
        if self._check_read_auth(auth) is not None:
            served = None
        return SessionDecision(
            committed=True, acted=bool(imported),
            revision=next_state.revision, receipt=receipt,
            projection=served, unsealed=self._unsealed)

    def _verify_import_transition(
        self,
        imported: list[IntentRecord],
        resolved_refs: list[str],
        manifest_id: str,
    ) -> str | None:
        """C09 + reducer-equivalent checks for a downgraded import.

        Returns the rejection reason, or ``None`` when the transition is
        verified. Evidence may resolve only through refs the manifest
        itself carried (already read-verified) or refs this session
        already knows — a record citing anything else is dangling.
        """
        current = [r for r in self._state.records if r.current]
        known_targets = frozenset(r.record_id for r in current)
        known_evidence = (
            frozenset(resolved_refs) | frozenset(self._blob_refs)
            | self._untrusted_only_refs
            | {ev for r in current for ev in r.evidence})
        # reducer add-invariants: fresh unique targets disjoint from every
        # current record, mandatory downgrade, unpinned, next revision.
        seen: set[str] = set()
        for rec in imported:
            if rec.record_id in seen or rec.record_id in known_targets:
                return "import_id_conflict"
            seen.add(rec.record_id)
            if (rec.authority != Authority.OBSERVATION_UNTRUSTED.name.lower()
                    or rec.pinned
                    or rec.valid_from_revision != self._state.revision + 1):
                return "manifest_schema_invalid"
        ops = tuple(DeltaOperation(
            op="add", target=rec.record_id, kind=rec.kind,
            payload_digest=rec.payload_digest or None,
            evidence=rec.evidence) for rec in imported)
        delta = StateDelta(
            delta_id=f"import:{manifest_id[:80]}",
            branch=self._state.branch, base_seq=self._state.revision,
            authority=Authority.OBSERVATION_UNTRUSTED, operations=ops)
        try:
            prep = verification.prepare(
                delta.to_dict(), known_targets=known_targets,
                known_evidence=known_evidence,
                target_authorities={
                    r.record_id: Authority.parse(r.authority)
                    for r in current},
                pinned_targets=frozenset(
                    self._session_pins
                    | {r.record_id for r in current if r.pinned}))
        except ValidationFailure:
            return "manifest_schema_invalid"
        outcome = verification.verify(prep)
        if not outcome.passed:
            return (outcome.reason_codes[0]
                    if outcome.reason_codes else "verification_failed")
        return None

    def _downgrade_records(
        self,
        raw_records: Any,
        manifest_id: str,
    ) -> tuple[list[IntentRecord], list[str], set[str],
               list[tuple[str, IntentRecord]], dict[str, str]]:
        """Bundle records → downgraded ``observation_untrusted`` imports.

        ``permission_ref`` never crosses; ``pinned`` strips to quarantine;
        ``complete`` and unknown statuses arrive ``active`` — an
        unverified import never claims completion it did not earn under
        this engine — while dead statuses (retracted/superseded/
        invalidated) are preserved so a withdrawal survives every hop.
        Only CURRENT records (``valid_to_revision`` unset) import: history
        intervals cannot be re-anchored onto this revision honestly.
        Returns ``(records, quarantined_ids, untrusted_evidence,
        collisions, orig_statuses)`` where each collision is
        ``(original_rid, record)`` for an id that needed the ``@manifest``
        disambiguation, and ``orig_statuses`` maps each imported
        ``record_id`` to the status the bundle claimed BEFORE downgrade —
        divergence checks must compare claims, not rewritten statuses.
        """
        if not isinstance(raw_records, (list, tuple)):
            raise TypeError("records must be a list")
        imported: list[IntentRecord] = []
        quarantined: list[str] = []
        untrusted_evidence: set[str] = set()
        collisions: list[tuple[str, IntentRecord]] = []
        orig_statuses: dict[str, str] = {}
        seen_ids = {r.record_id for r in self._state.records}
        new_rev = self._state.revision + 1
        for rec in raw_records:
            if not isinstance(rec, dict):
                continue
            if rec.get("kind") == "permission_ref":
                continue
            if rec.get("valid_to_revision") is not None:
                continue  # historical interval — not re-anchored
            rid = rec.get("record_id")
            kind = rec.get("kind")
            status = rec.get("status")
            if not isinstance(rid, str) or not rid \
                    or not isinstance(kind, str) \
                    or not isinstance(status, str):
                raise TypeError("malformed record")
            evidence_raw = rec.get("evidence", ())
            if not isinstance(evidence_raw, (list, tuple)):
                raise TypeError("malformed evidence")
            evidence = tuple(str(e) for e in evidence_raw)
            final_id = rid
            if final_id in seen_ids:
                final_id = f"{rid}@{manifest_id[:_IMPORT_ID_CAP]}"
                while final_id in seen_ids:
                    final_id = f"{final_id}@{manifest_id[:8]}"
            seen_ids.add(final_id)
            was_pinned = bool(rec.get("pinned", False))
            # ``complete`` and unknown statuses arrive ``active`` — an
            # unverified import never claims completion it did not earn
            # under this engine. Dead statuses (retracted/superseded/
            # invalidated) are PRESERVED: a withdrawn instruction must
            # stay withdrawn at every hop, and the preserved status is
            # what lets ``_dead_payload_refs`` exclude its payload.
            final_status = ("active" if status not in STATUSES
                            or status == "complete" else status)
            record = IntentRecord(
                record_id=final_id, kind=kind, status=final_status,
                authority="observation_untrusted",
                payload_digest=str(rec.get("payload_digest", "")),
                valid_from_revision=new_rev, branch=self._state.branch,
                valid_to_revision=None,
                pinned=False, evidence=evidence, provenance="derived")
            imported.append(record)
            orig_statuses[final_id] = status
            if final_id != rid:
                collisions.append((rid, record))
            if was_pinned:
                quarantined.append(final_id)
            untrusted_evidence.update(evidence)
        return (imported, quarantined, untrusted_evidence, collisions,
                orig_statuses)
