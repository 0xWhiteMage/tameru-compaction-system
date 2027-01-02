"""Production verification gates (C09, WP-P1-07): V5 hook, V7–V10, table.

The P0-07a kernel runs six gates (V0–V4 functional, V6 security). This
module adds the production surface:

* ``GATE_CLASSIFICATION`` — the fixed functional/security × fail-open/
  fail-closed × worker/service-owned table every gate id resolves through.
* ``V5`` — a bounded semantic-verification hook: caller-supplied, attempt-,
  time- and token-bounded, and total (it can never raise or leave an
  unreceipted path — every failure mode is a functional ``GateResult``).
* ``V7`` auth/scope, ``V8`` resource bounds, ``V9`` disclosure/destination,
  ``V10`` provenance/replay — the service-held security gates. Each is
  fail-closed by classification. A gate whose check context is absent is
  recorded ``not_applicable`` — explicitly distinguishable from a passed
  check and never stamped into ``gates_passed``/receipt gate lists (except
  V7 under ``production_gates=True``, which demands an ``AuthContext``
  outright). A declared context with missing measurements fails closed.

Import direction: this module imports ``GateResult`` from ``kernel``;
``kernel`` reaches these gates lazily inside ``verify`` — no cycle.
"""
from __future__ import annotations

import math
import threading
import time
import re
from collections.abc import Collection
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Literal

from ..model.records import AuthContext
from ..trust.trust_lines import contains_secret
from .kernel import NOT_APPLICABLE, GateResult

if TYPE_CHECKING:
    from .kernel import PreparedTransaction

V5_VERDICT_SCHEMA = "tameru.v5-verdict/1"
_MAX_V5_ATTEMPTS = 3
#: Largest V5 hook timeout accepted, in milliseconds — far above any real
#: budget and far below the float/time_t range where ``thread.join`` raises.
_V5_TIMEOUT_MAX_MS = (1 << 31) - 1
#: Largest measurement any gate accepts — far above any real quota, far
#: below float-precision and bigint pathologies (shared by V5's token
#: budget and V8's resource bounds).
_RESOURCE_VALUE_MAX = 1 << 62
#: Bound on concurrently-running V5 hook threads process-wide: a timed-out
#: hook keeps running as a daemon the host must reap, so runaway callbacks
#: across calls can never accumulate unbounded threads. Non-blocking —
#: a busy pool rejects ``v5_unavailable`` rather than queueing work the
#: caller already gave up on.
_V5_SLOTS = threading.BoundedSemaphore(8)

# Destinations that never leave the host — taint may flow to them.
_LOCAL_DESTINATIONS = frozenset({"local", "localhost", "loopback", "127.0.0.1", "::1"})

# Safe single-token reason code for V5 rejections: prevents a malicious or
# buggy hook from injecting newlines, receipt prefixes (``gates:``, ``policy:``,
# ``v5:``) or unbounded strings into VerificationOutcome / Receipt reason_codes.
_V5_REASON_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@dataclass(frozen=True)
class GateSpec:
    """One row of the gate classification table."""

    gate: str
    kind: Literal["functional", "security"]
    fail_mode: Literal["fail_open", "fail_closed"]
    recheck_owner: Literal["worker_only", "service_held"]


_FUNCTIONAL = GateSpec("", "functional", "fail_open", "worker_only")
_SECURITY = GateSpec("", "security", "fail_closed", "service_held")

GATE_CLASSIFICATION: dict[str, GateSpec] = {
    gate: GateSpec(gate, _FUNCTIONAL.kind, _FUNCTIONAL.fail_mode,
                   _FUNCTIONAL.recheck_owner)
    for gate in ("V0", "V1", "V2", "V3", "V4", "V5")
} | {
    gate: GateSpec(gate, _SECURITY.kind, _SECURITY.fail_mode,
                   _SECURITY.recheck_owner)
    for gate in ("V6", "V7", "V8", "V9", "V10")
}


def is_security_gate(gate: str) -> bool:
    spec = GATE_CLASSIFICATION.get(gate)
    return spec is not None and spec.kind == "security"


def service_held_gates() -> frozenset[str]:
    return frozenset(
        gate for gate, spec in GATE_CLASSIFICATION.items()
        if spec.recheck_owner == "service_held")


# ------------------------------------------------------------- check inputs


@dataclass(frozen=True)
class V5Budget:
    """Hard bounds on one semantic-verification hook invocation chain."""

    max_attempts: int = 1
    timeout_ms: int = 500
    max_tokens: int = 2048


@dataclass(frozen=True)
class V5Response:
    """The hook's verdict envelope (``tameru.v5-verdict/1`` shape)."""

    passed: bool
    tokens_used: int
    reason: str = "ok"
    schema: str = V5_VERDICT_SCHEMA


V5Hook = Callable[["PreparedTransaction", V5Budget], V5Response]


@dataclass(frozen=True)
class ResourceBudget:
    """Per-transaction resource bounds enforced by V8."""

    max_ops: int = 64
    max_payload_bytes: int = 1_048_576
    max_session_bytes: int = 64 * 1024 * 1024
    max_rate_per_min: int = 600


@dataclass(frozen=True)
class ResourceUsage:
    """Measured consumption the V8 bounds are checked against."""

    payload_bytes: int = 0
    session_bytes: int = 0
    recent_ops_per_min: int = 0


@dataclass(frozen=True)
class DisclosureCheck:
    """V9 destination/egress context for one transaction."""

    destination: str
    allowed_destinations: frozenset[str]
    payload_text: str = ""
    contains_restricted_taint: bool = False
    allow_secret_egress: bool = False


@dataclass(frozen=True)
class ProvenanceCheck:
    """V10 replay/revision/provenance context for one transaction."""

    expected_parent_revision: int | None = None
    actual_revision: int | None = None
    seen_delta_ids: frozenset[str] = frozenset()
    seen_manifest_ids: frozenset[str] = frozenset()
    manifest_id: str | None = None
    source_digest: str | None = None
    expected_source_digest: str | None = None
    policy_digest: str | None = None
    expected_policy_digest: str | None = None


# --------------------------------------------------------------- gate bodies


_HOOK_RAISED = object()


def _call_hook(
    timeout_s: float,
    hook: V5Hook,
    prep: "PreparedTransaction",
    budget: V5Budget,
) -> tuple[object, str]:
    """Invoke the synchronous hook under a wall-clock deadline.

    Returns ``(response, "ok")``, ``(None, "raised")``,
    ``(None, "timeout")`` or ``(None, "unavailable")`` — the last when no
    ``_V5_SLOTS`` runner slot is free or the thread cannot start, in
    which case NOTHING was dispatched. The engine cannot safely kill a
    running hook, so a timed-out call keeps running in a daemon thread —
    hard cancellation and isolation are the host's responsibility (run
    ``verify`` where the host can reap it). A slot is held from before
    ``Thread.start`` until the hook returns, bounding orphaned threads
    process-wide; they never block exit.
    """
    # bind the pool locally: an orphaned timed-out thread must release
    # the SAME semaphore it acquired — never a monkeypatched replacement
    slots = _V5_SLOTS
    if not slots.acquire(blocking=False):
        return None, "unavailable"
    box: list[object] = []

    def run() -> None:
        try:
            box.append(hook(prep, budget))
        except BaseException:
            box.append(_HOOK_RAISED)
        finally:
            slots.release()

    thread = threading.Thread(target=run, daemon=True)
    try:
        thread.start()
    except RuntimeError:
        slots.release()
        return None, "unavailable"
    thread.join(max(0.0, timeout_s))
    if thread.is_alive():
        return None, "timeout"
    if not box or box[0] is _HOOK_RAISED:
        return None, "raised"
    return box[0], "ok"


def _v5_semantic(prep: "PreparedTransaction") -> GateResult:
    """Bounded semantic verification — total, never raises.

    The hook runs under a wall-clock deadline (a timed-out call returns
    ``v5_timeout`` while the orphaned daemon thread is the host's to
    reap) and a token budget cumulative across the whole attempt chain —
    an overrun stops immediately and each retry sees only the remaining
    budget. Attempts, tokens and model calls are accounted on the result
    metrics. Every failure mode is a functional ``GateResult``.
    """
    hook = prep.v5_hook
    if hook is None:
        return GateResult("V5", True, NOT_APPLICABLE)
    try:
        budget = prep.v5_budget if prep.v5_budget is not None else V5Budget()
        # the budget is host input, never coerced: a non-V5Budget object,
        # wrong field types, non-positive attempts, a negative timeout
        # or an out-of-range token cap are all malformed — the hook is
        # never invoked with a budget the host did not actually declare.
        # fields are copied exactly once before validation: a subclassed
        # budget with read-count-dependent properties otherwise validates
        # one value and enforces another.
        if not isinstance(budget, V5Budget):
            return GateResult("V5", False, "v5_malformed")
        budget_attempts = budget.max_attempts
        budget_timeout = budget.timeout_ms
        budget_tokens = budget.max_tokens
        if type(budget_attempts) is not int \
                or type(budget_timeout) is not int \
                or type(budget_tokens) is not int \
                or budget_attempts <= 0 \
                or budget_timeout < 0 \
                or not 0 <= budget_tokens <= _RESOURCE_VALUE_MAX:
            return GateResult("V5", False, "v5_malformed")
        # attempts above the cap clamp to it; a zero token budget still
        # reaches the hook — only measured use can exceed the cap.
        max_attempts = min(budget_attempts, _MAX_V5_ATTEMPTS)
        timeout_ms = float(budget_timeout)
        if not math.isfinite(timeout_ms) or timeout_ms > _V5_TIMEOUT_MAX_MS:
            raise ValueError("timeout budget out of range")
        timeout_s = timeout_ms / 1000.0
        max_tokens = budget_tokens
    except (TypeError, ValueError, OverflowError, AttributeError):
        return GateResult("V5", False, "v5_malformed")
    deadline = time.monotonic() + timeout_s
    attempts = 0
    tokens_spent = 0
    failure = "semantic_verification_failed"

    def metrics() -> tuple[tuple[str, int], ...]:
        return (("attempts", attempts), ("tokens", tokens_spent),
                ("llm_calls", attempts))

    for _ in range(max_attempts):
        now = time.monotonic()
        if now >= deadline:
            return GateResult("V5", False, "v5_timeout", metrics())
        # no pre-invocation rejection: a zero remaining budget still
        # reaches the hook — only measured use can exceed the cap
        remaining_tokens = max_tokens - tokens_spent
        resp, status = _call_hook(
            deadline - now, hook, prep,
            V5Budget(max_attempts=max_attempts,
                     timeout_ms=budget_timeout,
                     max_tokens=remaining_tokens))
        if status == "unavailable":
            # no runner slot or thread ever existed — zero attempts were
            # dispatched and nothing was spent
            return GateResult("V5", False, "v5_unavailable", metrics())
        attempts += 1
        if status == "timeout":
            return GateResult("V5", False, "v5_timeout", metrics())
        if status == "raised":
            continue
        if time.monotonic() > deadline:
            return GateResult("V5", False, "v5_timeout", metrics())
        if not isinstance(resp, V5Response):
            failure = "v5_malformed"
            continue
        # every response field is copied exactly once, then only the
        # copies are validated and consumed: a subclassed verdict whose
        # properties change per read otherwise passes validation with one
        # value and decides the gate with another. The copies themselves
        # can raise through hostile properties — any failure to even READ
        # the envelope is malformed input, never an escaped exception:
        # the gate is total.
        try:
            tokens = resp.tokens_used
            schema = resp.schema
            verdict = resp.passed
            resp_reason = resp.reason
        except Exception:
            failure = "v5_malformed"
            continue
        # bounded like every other measurement: bools, floats, strings,
        # negatives and values past the resource ceiling are all
        # malformed — an absurd count must never reach a receipt
        if not _resource_values_valid(tokens):
            failure = "v5_malformed"
            continue
        # measured consumption is carried forward even when the verdict
        # envelope itself is malformed — the model call still happened
        tokens_spent += tokens
        if tokens_spent > max_tokens:
            return GateResult("V5", False, "v5_budget_exceeded", metrics())
        if type(schema) is not str or schema != V5_VERDICT_SCHEMA \
                or not isinstance(verdict, bool):
            failure = "v5_malformed"
            continue
        if not verdict:
            reason = resp_reason \
                if type(resp_reason) is str \
                and resp_reason != "ok" \
                and _V5_REASON_RE.fullmatch(resp_reason) is not None \
                else "semantic_rejected"
            return GateResult("V5", False, reason, metrics())
        return GateResult("V5", True, "ok", metrics())
    return GateResult("V5", False, failure, metrics())


def _non_neg_exact_int(value: object) -> bool:
    """Exact non-negative ``int`` check — rejects ``bool``, ``int`` subclasses,
    negatives, floats and strings."""
    return type(value) is int and value >= 0


def _v7_auth_scope(prep: "PreparedTransaction") -> GateResult:
    """Principal/scope/tenant/branch/right/revocation/epoch/expiry — fail closed.

    An absent ``auth_context`` only fails when ``production_gates`` or an
    explicit V7 constraint (``expected_scope``, ``revoked_principals``,
    ``min_epoch``, ``current_seq``) demands one; in the optional-input
    pipeline the gate is ``not_applicable`` with nothing to check. An empty
    principal is treated as missing auth material.
    """
    auth = prep.auth_context
    if auth is None:
        if (
            prep.production_gates
            or prep.expected_scope is not None
            or prep.revoked_principals
            or prep.min_epoch is not None
            or prep.current_seq is not None
        ):
            return GateResult("V7", False, "auth_missing")
        return GateResult("V7", True, NOT_APPLICABLE)
    if not isinstance(auth, AuthContext):
        return GateResult("V7", False, "auth_invalid")
    try:
        principal = auth.principal
        epoch = auth.epoch
        expires_seq = auth.expires_seq
        branch = auth.branch
        tenant = auth.tenant
        min_epoch = prep.min_epoch
        current_seq = prep.current_seq
        has_right = auth.permits(prep.required_right)
    except Exception:
        return GateResult("V7", False, "auth_invalid")
    if not principal:
        return GateResult("V7", False, "auth_missing")
    if not _non_neg_exact_int(epoch):
        return GateResult("V7", False, "auth_invalid")
    if expires_seq is not None and not _non_neg_exact_int(expires_seq):
        return GateResult("V7", False, "auth_invalid")
    if min_epoch is not None and not _non_neg_exact_int(min_epoch):
        return GateResult("V7", False, "auth_invalid")
    if current_seq is not None and not _non_neg_exact_int(current_seq):
        return GateResult("V7", False, "auth_invalid")
    if principal in prep.revoked_principals:
        return GateResult("V7", False, "principal_revoked")
    if min_epoch is not None and epoch < min_epoch:
        return GateResult("V7", False, "epoch_fenced")
    if expires_seq is not None:
        if current_seq is None:
            return GateResult("V7", False, "auth_seq_unmeasured")
        if current_seq >= expires_seq:
            return GateResult("V7", False, "auth_expired")
    if not has_right:
        return GateResult("V7", False, "missing_right")
    if branch != prep.delta.branch:
        return GateResult("V7", False, "branch_mismatch")
    if prep.expected_scope is not None:
        expected_tenant, expected_branch = prep.expected_scope
        if tenant != expected_tenant or branch != expected_branch:
            return GateResult("V7", False, "scope_mismatch")
    return GateResult("V7", True, "ok")


def _resource_values_valid(*values: object) -> bool:
    """Finite, integral, non-negative and bounded — bools, floats,
    strings, NaN-like and oversized values are all malformed. Exact-type
    checking: int subclasses pass ``isinstance`` while their comparison
    and arithmetic operators execute attacker-controlled code, and
    ``int(x)`` copies through a possibly-overridden ``__int__`` — only a
    plain ``int`` measurement is a measurement."""
    return all(
        type(v) is int and 0 <= v <= _RESOURCE_VALUE_MAX
        for v in values)


def _v8_resource_bounds(prep: "PreparedTransaction") -> GateResult:
    """Operation/payload/quota/rate bounds — fail closed on violation.

    A declared budget without a usage measurement is missing context,
    not a pass; malformed measurements are security failures, never
    comparison inputs.
    """
    budget = prep.resource_budget
    if budget is None:
        return GateResult("V8", True, NOT_APPLICABLE)
    usage = prep.resource_usage
    if usage is None:
        return GateResult("V8", False, "resource_unmeasured")
    if not isinstance(budget, ResourceBudget) \
            or not isinstance(usage, ResourceUsage) \
            or not _resource_values_valid(
                budget.max_ops, budget.max_payload_bytes,
                budget.max_session_bytes, budget.max_rate_per_min,
                usage.payload_bytes, usage.session_bytes,
                usage.recent_ops_per_min):
        return GateResult("V8", False, "resource_measurement_invalid")
    if len(prep.delta.operations) > budget.max_ops:
        return GateResult("V8", False, "op_limit_exceeded")
    if usage.payload_bytes > budget.max_payload_bytes:
        return GateResult("V8", False, "payload_limit_exceeded")
    if usage.session_bytes + usage.payload_bytes > budget.max_session_bytes:
        return GateResult("V8", False, "quota_exceeded")
    if usage.recent_ops_per_min > budget.max_rate_per_min:
        return GateResult("V8", False, "rate_limit_exceeded")
    return GateResult("V8", True, "ok")


def _v9_disclosure(prep: "PreparedTransaction") -> GateResult:
    """Destination allow-list, taint egress and secret screening."""
    check = prep.disclosure
    if check is None:
        return GateResult("V9", True, NOT_APPLICABLE)
    if (
        isinstance(check.allowed_destinations, (str, bytes, bytearray))
        or not isinstance(check.allowed_destinations, Collection)
        or check.destination not in check.allowed_destinations
    ):
        return GateResult("V9", False, "destination_forbidden")
    if check.contains_restricted_taint \
            and check.destination not in _LOCAL_DESTINATIONS:
        return GateResult("V9", False, "taint_disclosure_blocked")
    if not check.allow_secret_egress and check.payload_text \
            and contains_secret(check.payload_text):
        return GateResult("V9", False, "secret_disclosure_blocked")
    return GateResult("V9", True, "ok")


def _provenance_fields_valid(
    expected_parent_revision: object,
    actual_revision: object,
    manifest_id: object,
    source_digest: object,
    expected_source_digest: object,
    policy_digest: object,
    expected_policy_digest: object,
) -> bool:
    """Exact-type validation for V10 measurements on the copied values,
    mirroring V8's posture: revisions must be plain ``int`` and digests
    plain ``str`` — ``type() is`` rejects bool, int/str subclasses and every
    other alias, so hostile ``__eq__``/``__ne__`` can never launder a
    type-confused measurement into a silent pass."""
    for revision in (expected_parent_revision, actual_revision):
        if revision is not None and type(revision) is not int:
            return False
    for digest in (manifest_id, source_digest, expected_source_digest,
                   policy_digest, expected_policy_digest):
        if digest is not None and type(digest) is not str:
            return False
    return True


def _v10_provenance(prep: "PreparedTransaction") -> GateResult:
    """Replay, stale-revision and digest binding — fail closed."""
    check = prep.provenance
    if check is None:
        return GateResult("V10", True, NOT_APPLICABLE)
    # every consumed field is copied exactly once up front: a subclassed
    # ProvenanceCheck with read-count-dependent properties otherwise
    # validates one value and decides the gate with another, and a field
    # that cannot even be read is malformed context — never an escaped
    # exception.
    try:
        expected_parent = check.expected_parent_revision
        actual_revision = check.actual_revision
        manifest_id = check.manifest_id
        source_digest = check.source_digest
        expected_source_digest = check.expected_source_digest
        policy_digest = check.policy_digest
        expected_policy_digest = check.expected_policy_digest
        seen_delta_ids = check.seen_delta_ids
        seen_manifest_ids = check.seen_manifest_ids
        delta_id = prep.delta.delta_id
    except Exception:
        return GateResult("V10", False, "provenance_measurement_invalid")
    if not _provenance_fields_valid(
            expected_parent, actual_revision, manifest_id, source_digest,
            expected_source_digest, policy_digest, expected_policy_digest):
        return GateResult("V10", False, "provenance_measurement_invalid")
    # replay evidence is consumed only as the exact immutable containers
    # prepare froze: a mutable set/list, a frozenset subclass with a
    # hostile __contains__, or a non-container swapped in after
    # preparation (V5 already ran) is malformed context, never a verdict.
    if type(seen_delta_ids) is not frozenset \
            or type(seen_manifest_ids) is not frozenset:
        return GateResult("V10", False, "provenance_measurement_invalid")
    try:
        if any(type(entry) is not str for entry in seen_delta_ids) \
                or any(type(entry) is not str for entry in seen_manifest_ids):
            return GateResult("V10", False, "provenance_measurement_invalid")
    except Exception:
        return GateResult("V10", False, "provenance_measurement_invalid")
    try:
        if delta_id in seen_delta_ids:
            return GateResult("V10", False, "replay_detected")
        if manifest_id is not None and manifest_id in seen_manifest_ids:
            return GateResult("V10", False, "replay_detected")
        if expected_parent is not None and actual_revision != expected_parent:
            return GateResult("V10", False, "stale_revision")
        if source_digest != expected_source_digest:
            return GateResult("V10", False, "provenance_digest_mismatch")
        if policy_digest != expected_policy_digest:
            return GateResult("V10", False, "policy_digest_mismatch")
    except Exception:
        return GateResult("V10", False, "provenance_measurement_invalid")
    return GateResult("V10", True, "ok")


# The V5/V7–V10 half of the production pipeline, in fixed gate order.
V5_V10_GATES: tuple[tuple[str, Callable[["PreparedTransaction"], GateResult]], ...] = (
    ("V5", _v5_semantic),
    ("V7", _v7_auth_scope),
    ("V8", _v8_resource_bounds),
    ("V9", _v9_disclosure),
    ("V10", _v10_provenance),
)
