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
  fail-closed by classification and pass-through when its check context is
  absent (except V7 under ``production_gates=True``, which demands an
  ``AuthContext`` outright).

Import direction: this module imports ``GateResult`` from ``kernel``;
``kernel`` reaches these gates lazily inside ``verify`` — no cycle.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Literal

from ..trust.trust_lines import contains_secret
from .kernel import GateResult

if TYPE_CHECKING:
    from .kernel import PreparedTransaction

V5_VERDICT_SCHEMA = "tameru.v5-verdict/1"
_MAX_V5_ATTEMPTS = 3

# Destinations that never leave the host — taint may flow to them.
_LOCAL_DESTINATIONS = frozenset({"local", "localhost", "loopback", "127.0.0.1", "::1"})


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


def _v5_semantic(prep: "PreparedTransaction") -> GateResult:
    """Bounded semantic verification — total, never raises.

    Every failure mode is a functional reject: the hook raising, returning
    a malformed verdict, exceeding its token budget or its wall-clock bound
    are all ``V5`` rejections, never exceptions and never silent passes.
    """
    hook = prep.v5_hook
    if hook is None:
        return GateResult("V5", True, "ok")
    try:
        budget = prep.v5_budget if prep.v5_budget is not None else V5Budget()
        max_attempts = max(1, min(int(budget.max_attempts), _MAX_V5_ATTEMPTS))
        timeout_s = max(0.0, float(budget.timeout_ms)) / 1000.0
        max_tokens = int(budget.max_tokens)
    except (TypeError, ValueError, OverflowError):
        return GateResult("V5", False, "v5_malformed")
    deadline = time.monotonic() + timeout_s
    failure = "semantic_verification_failed"
    for _ in range(max_attempts):
        if time.monotonic() >= deadline:
            return GateResult("V5", False, "v5_timeout")
        try:
            resp = hook(prep, budget)
        except Exception:
            continue
        if time.monotonic() > deadline:
            return GateResult("V5", False, "v5_timeout")
        if not isinstance(resp, V5Response):
            failure = "v5_malformed"
            continue
        if resp.schema != V5_VERDICT_SCHEMA or not isinstance(resp.passed, bool):
            failure = "v5_malformed"
            continue
        tokens = resp.tokens_used
        if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens < 0:
            failure = "v5_malformed"
            continue
        if tokens > max_tokens:
            failure = "v5_budget_exceeded"
            continue
        if not resp.passed:
            reason = resp.reason \
                if isinstance(resp.reason, str) \
                and resp.reason not in ("", "ok") \
                else "semantic_rejected"
            return GateResult("V5", False, reason)
        return GateResult("V5", True, "ok")
    return GateResult("V5", False, failure)


def _v7_auth_scope(prep: "PreparedTransaction") -> GateResult:
    """Principal/scope/tenant/branch/right/revocation — fail closed.

    An absent ``auth_context`` only fails when ``production_gates`` demands
    one; in the optional-input pipeline the gate passes with nothing to
    check. An empty principal is treated as missing auth material.
    """
    auth = prep.auth_context
    if auth is None:
        if prep.production_gates:
            return GateResult("V7", False, "auth_missing")
        return GateResult("V7", True, "ok")
    if not auth.principal:
        return GateResult("V7", False, "auth_missing")
    if auth.principal in prep.revoked_principals:
        return GateResult("V7", False, "principal_revoked")
    if not auth.permits(prep.required_right):
        return GateResult("V7", False, "missing_right")
    if auth.branch != prep.delta.branch:
        return GateResult("V7", False, "branch_mismatch")
    if prep.expected_scope is not None:
        tenant, branch = prep.expected_scope
        if auth.tenant != tenant or auth.branch != branch:
            return GateResult("V7", False, "scope_mismatch")
    return GateResult("V7", True, "ok")


def _v8_resource_bounds(prep: "PreparedTransaction") -> GateResult:
    """Operation/payload/quota/rate bounds — fail closed on violation."""
    budget = prep.resource_budget
    if budget is None:
        return GateResult("V8", True, "ok")
    usage = prep.resource_usage
    if len(prep.delta.operations) > budget.max_ops:
        return GateResult("V8", False, "op_limit_exceeded")
    payload = usage.payload_bytes if usage is not None else 0
    session_bytes = usage.session_bytes if usage is not None else 0
    ops_rate = usage.recent_ops_per_min if usage is not None else 0
    if payload > budget.max_payload_bytes:
        return GateResult("V8", False, "payload_limit_exceeded")
    if session_bytes + payload > budget.max_session_bytes:
        return GateResult("V8", False, "quota_exceeded")
    if ops_rate > budget.max_rate_per_min:
        return GateResult("V8", False, "rate_limit_exceeded")
    return GateResult("V8", True, "ok")


def _v9_disclosure(prep: "PreparedTransaction") -> GateResult:
    """Destination allow-list, taint egress and secret screening."""
    check = prep.disclosure
    if check is None:
        return GateResult("V9", True, "ok")
    if check.destination not in check.allowed_destinations:
        return GateResult("V9", False, "destination_forbidden")
    if check.contains_restricted_taint \
            and check.destination not in _LOCAL_DESTINATIONS:
        return GateResult("V9", False, "taint_disclosure_blocked")
    if not check.allow_secret_egress and check.payload_text \
            and contains_secret(check.payload_text):
        return GateResult("V9", False, "secret_disclosure_blocked")
    return GateResult("V9", True, "ok")


def _v10_provenance(prep: "PreparedTransaction") -> GateResult:
    """Replay, stale-revision and digest binding — fail closed."""
    check = prep.provenance
    if check is None:
        return GateResult("V10", True, "ok")
    if prep.delta.delta_id in check.seen_delta_ids:
        return GateResult("V10", False, "replay_detected")
    if check.manifest_id is not None \
            and check.manifest_id in check.seen_manifest_ids:
        return GateResult("V10", False, "replay_detected")
    if check.expected_parent_revision is not None \
            and check.actual_revision is not None \
            and check.expected_parent_revision != check.actual_revision:
        return GateResult("V10", False, "stale_revision")
    if check.source_digest != check.expected_source_digest:
        return GateResult("V10", False, "provenance_digest_mismatch")
    if check.policy_digest != check.expected_policy_digest:
        return GateResult("V10", False, "policy_digest_mismatch")
    return GateResult("V10", True, "ok")


# The V5/V7–V10 half of the production pipeline, in fixed gate order.
V5_V10_GATES: tuple[tuple[str, Callable[["PreparedTransaction"], GateResult]], ...] = (
    ("V5", _v5_semantic),
    ("V7", _v7_auth_scope),
    ("V8", _v8_resource_bounds),
    ("V9", _v9_disclosure),
    ("V10", _v10_provenance),
)
