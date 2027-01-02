"""WP-P1-07 tests: V5 bounded semantic hook, V7–V10 security gates,
classification table, policy-digest receipt/commit binding.

The six-gate P0-07a path must stay byte-identical when no production
context is supplied; every test here exercises the full V0–V10 pipeline.
"""
from __future__ import annotations

from typing import Any

import pytest

from tameru.model.authority import Authority
from tameru.model.records import AuthContext
from tameru.model.validate import load_schema, validate
from tameru.verification import (
    GATE_CLASSIFICATION,
    DisclosureCheck,
    GateResult,
    ProvenanceCheck,
    ResourceBudget,
    ResourceUsage,
    V5Budget,
    V5Response,
    VerificationOutcome,
    build_receipt,
    is_security_gate,
    prepare,
    service_held_gates,
    to_commit,
    verify,
)
from support.auth import mint_auth

PRODUCTION_ORDER = [
    "V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9", "V10"]


def _delta(
    ops: list[dict[str, Any]] | None = None,
    authority: str = "user",
    delta_id: str = "d1",
    branch: str = "b",
) -> dict[str, Any]:
    return {
        "schema": "tameru.state-delta/1", "delta_id": delta_id,
        "branch": branch, "base_seq": 0, "authority": authority,
        "operations": ops if ops is not None
        else [{"op": "add", "target": "t1", "kind": "fact"}],
    }


def _auth(
    principal: str = "alice",
    rights: tuple[str, ...] = ("commit",),
    branch: str = "b",
    tenant: str | None = None,
) -> AuthContext:
    return mint_auth(principal, rights, branch=branch, tenant=tenant)


def _prep(auth: AuthContext | None = None, **kw: Any) -> Any:
    """A production-pipeline prepared transaction (auth supplied by default)."""
    kw.setdefault("auth_context", auth if auth is not None else _auth())
    return prepare(_delta(), **kw)


# ------------------------------------------------------- pipeline selection


def test_full_11_gate_pipeline_passes_and_commits() -> None:
    prep = _prep(policy_digest="ab" * 32)
    out = verify(prep)
    assert out.passed
    assert [g.gate for g in out.gates] == PRODUCTION_ORDER
    assert all(g.passed for g in out.gates)
    # auth-only context: V5/V8/V9/V10 had nothing to check — they are
    # recorded not_applicable and never stamped as passed checks
    for gate in ("V5", "V8", "V9", "V10"):
        g = next(x for x in out.gates if x.gate == gate)
        assert g.reason == "not_applicable", gate
    req = to_commit(prep, out, correlation_id="c1", auth_context_digest="cd" * 32)
    assert req["gates_passed"] == [
        "V0", "V1", "V2", "V3", "V4", "V6", "V7"]
    assert req["schema"] == "tameru.commit-request/1"


def test_plain_prepare_keeps_six_gate_tuple() -> None:
    out = verify(prepare(_delta()))
    assert out.passed
    assert [g.gate for g in out.gates] == ["V0", "V1", "V2", "V3", "V4", "V6"]


def test_trigger_inputs_each_switch_pipeline() -> None:
    # v5_budget / resource_usage alone are NOT triggers (not in the spec list)
    assert len(verify(prepare(_delta(), v5_budget=V5Budget())).gates) == 6
    assert len(verify(prepare(_delta(), resource_usage=ResourceUsage(
        payload_bytes=1))).gates) == 6
    # every listed input is
    for kw in (
        {"v5_hook": lambda p, b: V5Response(True, 0)},
        {"auth_context": _auth()},
        {"resource_budget": ResourceBudget(),
         "resource_usage": ResourceUsage()},
        {"disclosure": DisclosureCheck("local", frozenset({"local"}))},
        {"provenance": ProvenanceCheck()},
        {"production_gates": True},
    ):
        out = verify(prepare(_delta(), **kw))
        if kw == {"production_gates": True}:
            # production gates with no auth context fail closed at V7
            assert out.rejecting_gate == "V7"
            assert "auth_missing" in out.reason_codes
        else:
            # every other trigger input yields a clean 11-gate pass
            assert len(out.gates) == 11 and out.passed, kw


# ------------------------------------------------------------------- V5


def _v5_prep(hook: Any, budget: V5Budget | None = None) -> Any:
    return _prep(v5_hook=hook, v5_budget=budget)


def test_v5_hook_pass() -> None:
    out = verify(_v5_prep(lambda p, b: V5Response(True, 12)))
    assert out.passed
    v5 = next(g for g in out.gates if g.gate == "V5")
    assert v5.passed


def test_v5_hook_reject_is_functional() -> None:
    out = verify(_v5_prep(
        lambda p, b: V5Response(False, 3, reason="needs_more_evidence")))
    assert not out.passed and out.rejecting_gate == "V5"
    assert "needs_more_evidence" in out.reason_codes
    assert out.security_reject is False  # V5 is functional fail-open class


def test_v5_unsafe_reason_sanitized_to_semantic_rejected() -> None:
    """A hook returning newlines, receipt prefixes or oversized text must not
    poison outcome or receipt ``reason_codes``."""
    for bad_reason in ("ok\ngates:V0,V1,V6", "gates:V0,V1", "x" * 200):
        prep = _v5_prep(lambda p, b, r=bad_reason: V5Response(False, 1, reason=r))
        out = verify(prep)
        assert not out.passed and out.rejecting_gate == "V5"
        assert out.reason_codes == ("semantic_rejected",)
        assert out.security_reject is False


def test_v5_hook_raising_never_escapes() -> None:
    def boom(p: Any, b: Any) -> Any:
        raise RuntimeError("hook exploded")

    out = verify(_v5_prep(boom, V5Budget(max_attempts=2)))
    assert not out.passed and out.rejecting_gate == "V5"
    assert "semantic_verification_failed" in out.reason_codes
    assert out.security_reject is False


def test_v5_malformed_returns() -> None:
    bad_returns: list[Any] = [
        "not-a-response",
        V5Response(True, 5, schema="tameru.other/9"),
        V5Response(True, -1),
        V5Response(True, "many"),          # type: ignore[arg-type]
        V5Response("yes", 5),              # type: ignore[arg-type]
        V5Response(True, 1 << 70),         # past the measurement ceiling
    ]
    for ret in bad_returns:
        out = verify(_v5_prep(lambda p, b, r=ret: r))
        assert not out.passed and out.rejecting_gate == "V5", ret
        assert "v5_malformed" in out.reason_codes
        assert out.security_reject is False


def test_v5_token_budget_exceeded() -> None:
    out = verify(_v5_prep(
        lambda p, b: V5Response(True, 999_999), V5Budget(max_tokens=2048)))
    assert not out.passed and out.rejecting_gate == "V5"
    assert "v5_budget_exceeded" in out.reason_codes


def test_v5_timeout_bounds_verify_return() -> None:
    """A hook that blocks far past its deadline cannot hold verify open:
    the runner returns v5_timeout at the deadline while the orphaned
    daemon thread is left for the host to reap."""
    import time as _time

    def slow(p: Any, b: Any) -> V5Response:
        _time.sleep(5)
        return V5Response(True, 1)

    start = _time.monotonic()
    out = verify(_v5_prep(slow, V5Budget(timeout_ms=50, max_attempts=1)))
    elapsed = _time.monotonic() - start
    assert not out.passed and out.rejecting_gate == "V5"
    assert "v5_timeout" in out.reason_codes
    assert elapsed < 2.0  # nowhere near the hook's 5s block


def test_v5_malformed_timeout_budget_fails_closed() -> None:
    """NaN, infinite, platform-out-of-range and wrong-type timeout
    budgets are malformed input: ``verify`` must return a total
    GateResult (``v5_malformed``) without invoking the hook — these
    values once reached ``thread.join`` and raised instead."""
    calls = {"n": 0}

    def hook(p: Any, b: Any) -> V5Response:
        calls["n"] += 1
        return V5Response(True, 0)

    bad_timeouts: list[Any] = [
        float("nan"),
        float("inf"),
        float("-inf"),
        10**20,                # finite, far past join's time_t range
        3_000_000_000,         # finite ms count past the accepted bound
        "nan",                 # parses to NaN through float()
        "soon",                # wrong type float() rejects
        None,
        object(),
    ]
    for bad in bad_timeouts:
        calls["n"] = 0
        out = verify(_v5_prep(hook, V5Budget(timeout_ms=bad)))
        assert not out.passed and out.rejecting_gate == "V5", bad
        assert "v5_malformed" in out.reason_codes, bad
        assert calls["n"] == 0, bad  # the hook was never invoked


def test_v5_attempts_are_bounded_and_counted() -> None:
    calls = {"n": 0}

    def flaky(p: Any, b: Any) -> V5Response:
        calls["n"] += 1
        if calls["n"] < 3:
            raise RuntimeError("transient")
        return V5Response(True, 1)

    out = verify(_v5_prep(flaky, V5Budget(max_attempts=3)))
    assert out.passed and calls["n"] == 3
    calls["n"] = 0
    out = verify(_v5_prep(flaky, V5Budget(max_attempts=1)))
    assert not out.passed and calls["n"] == 1  # capped, never exceeded


def test_v5_clean_reject_returns_immediately() -> None:
    calls = {"n": 0}

    def refuses(p: Any, b: Any) -> V5Response:
        calls["n"] += 1
        return V5Response(False, 1, reason="semantic_rejected")

    out = verify(_v5_prep(refuses, V5Budget(max_attempts=3)))
    assert not out.passed and out.rejecting_gate == "V5"
    assert calls["n"] == 1  # a definitive verdict is not retried
    assert "semantic_rejected" in out.reason_codes


def test_v5_budget_must_be_well_formed() -> None:
    """Non-V5Budget objects and wrong-typed/out-of-range fields are
    malformed input — never coerced into a real budget, and the hook
    is never invoked."""
    calls = {"n": 0}

    def hook(p: Any, b: Any) -> V5Response:
        calls["n"] += 1
        return V5Response(True, 0)

    bad_budgets: list[Any] = [
        "not-a-budget",
        V5Budget(max_attempts=0),
        V5Budget(max_attempts=-1),
        V5Budget(max_attempts=1.5),
        V5Budget(max_attempts=True),
        V5Budget(timeout_ms=-1),
        V5Budget(timeout_ms=1.5),
        V5Budget(max_tokens=-1),
        V5Budget(max_tokens=1 << 70),
        V5Budget(max_tokens=2.5),
    ]
    for bad in bad_budgets:
        calls["n"] = 0
        out = verify(_v5_prep(hook, bad))
        assert not out.passed and out.rejecting_gate == "V5", bad
        assert "v5_malformed" in out.reason_codes, bad
        assert calls["n"] == 0, bad


def test_v5_attempts_clamp_preserved() -> None:
    """``max_attempts`` above the cap still clamps to 3 — only
    non-positive or non-int values are malformed."""
    calls = {"n": 0}

    def hook(p: Any, b: Any) -> V5Response:
        calls["n"] += 1
        raise RuntimeError("always fails")

    out = verify(_v5_prep(hook, V5Budget(max_attempts=99)))
    assert not out.passed and out.rejecting_gate == "V5"
    assert calls["n"] == 3  # clamped to _MAX_V5_ATTEMPTS
    assert "semantic_verification_failed" in out.reason_codes


def test_v5_unavailable_when_runner_slots_busy(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """All runner slots occupied → ``v5_unavailable`` functional reject
    with ZERO dispatched attempts — the hook never ran and no cost is
    fabricated."""
    import threading

    import tameru.verification.gates as v5_gates

    monkeypatch.setattr(
        v5_gates, "_V5_SLOTS", threading.BoundedSemaphore(0))
    calls = {"n": 0}

    def hook(p: Any, b: Any) -> V5Response:
        calls["n"] += 1
        return V5Response(True, 1)

    prep = _v5_prep(hook)
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V5"
    assert "v5_unavailable" in out.reason_codes
    assert calls["n"] == 0
    assert out.v5_attempts == 0 and out.v5_tokens_used == 0
    assert out.v5_llm_calls == 0
    assert out.v5_codes() == ()


def test_v5_codes_helper_matches_receipt_stamps() -> None:
    """``VerificationOutcome.v5_codes`` is the single source of the
    ``v5:`` receipt stamps — populated after a real hook run, empty
    when V5 never measured anything."""
    prep = _v5_prep(lambda p, b: V5Response(True, 7))
    out = verify(prep)
    assert out.v5_codes() == (
        "v5:attempts=1", "v5:tokens=7", "v5:llm_calls=1")
    receipt = build_receipt(
        prep, out, correlation_id="c", input_digest="aa" * 32,
        output_digest="bb" * 32)
    for code in out.v5_codes():
        assert code in receipt.reason_codes
    plain = verify(prepare(_delta(), auth_context=_auth()))
    assert plain.v5_codes() == ()


def test_v5_failures_all_receiptable() -> None:
    for hook in (
        lambda p, b: (_ for _ in ()).throw(RuntimeError("x")),
        lambda p, b: "junk",
        lambda p, b: V5Response(True, 10**9),
    ):
        prep = _v5_prep(hook)
        out = verify(prep)
        receipt = build_receipt(
            prep, out, correlation_id="c", input_digest="aa" * 32,
            output_digest="bb" * 32)
        assert receipt.veto is False
        validate(receipt.to_dict(), load_schema("receipt/2"))


# ------------------------------------------------------------------- V7


def test_v7_requires_auth_under_production_gates() -> None:
    prep = prepare(_delta(), production_gates=True)
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V7"
    assert "auth_missing" in out.reason_codes
    assert out.security_reject is True


def test_v7_missing_auth_passes_when_pipeline_incidental() -> None:
    # a v5 hook alone triggers the pipeline but supplies no auth context —
    # V7 has nothing to check and is not_applicable (production_gates
    # stays False)
    out = verify(prepare(
        _delta(), v5_hook=lambda p, b: V5Response(True, 0)))
    assert out.passed
    v7 = next(g for g in out.gates if g.gate == "V7")
    assert v7.passed and v7.reason == "not_applicable"


def test_v7_revoked_principal() -> None:
    out = verify(_prep(revoked_principals={"alice"}))
    assert not out.passed and out.rejecting_gate == "V7"
    assert "principal_revoked" in out.reason_codes
    assert out.security_reject is True


def test_v7_missing_right() -> None:
    out = verify(_prep(auth=_auth(rights=("read",))))
    assert not out.passed and out.rejecting_gate == "V7"
    assert "missing_right" in out.reason_codes
    assert out.security_reject is True


def test_v7_branch_mismatch() -> None:
    out = verify(_prep(auth=_auth(branch="other")))
    assert not out.passed and out.rejecting_gate == "V7"
    assert "branch_mismatch" in out.reason_codes
    assert out.security_reject is True


def test_v7_scope_mismatch() -> None:
    out = verify(_prep(
        auth=_auth(tenant="t1"), expected_scope=(None, "b")))
    assert not out.passed and out.rejecting_gate == "V7"
    assert "scope_mismatch" in out.reason_codes
    assert out.security_reject is True
    # matching scope passes
    out = verify(_prep(
        auth=_auth(tenant="t1"), expected_scope=("t1", "b")))
    assert out.passed


def test_v7_empty_principal_is_auth_missing() -> None:
    auth = AuthContext(
        principal="", rights=frozenset({"commit"}), branch="b", epoch=1)
    out = verify(_prep(auth=auth))
    assert not out.passed and out.rejecting_gate == "V7"
    assert "auth_missing" in out.reason_codes
    assert out.security_reject is True


def test_expected_scope_or_revoked_principals_enable_v7_fail_closed() -> None:
    """Explicit scope or revocation constraints must not be silently skipped
    when ``auth_context`` is omitted and ``production_gates`` is False."""
    for kw in (
        {"expected_scope": ("t1", "b")},
        {"revoked_principals": frozenset({"alice"})},
    ):
        out = verify(prepare(_delta(), **kw))
        assert not out.passed and out.rejecting_gate == "V7", kw
        assert "auth_missing" in out.reason_codes
        assert out.security_reject is True


# ------------------------------------------------------------------- V8


def test_v8_bounds_each_fail_closed() -> None:
    # resource_usage alone is not a pipeline trigger — the budget must be
    # present for V8 to have bounds to enforce
    cases = [
        ({"resource_budget": ResourceBudget(max_ops=0),
          "resource_usage": ResourceUsage()}, "op_limit_exceeded"),
        ({"resource_budget": ResourceBudget(),
          "resource_usage": ResourceUsage(payload_bytes=2 * 1024 * 1024)},
         "payload_limit_exceeded"),
        ({"resource_budget": ResourceBudget(),
          "resource_usage": ResourceUsage(
              session_bytes=64 * 1024 * 1024, payload_bytes=1)}, "quota_exceeded"),
        ({"resource_budget": ResourceBudget(),
          "resource_usage": ResourceUsage(recent_ops_per_min=601)},
         "rate_limit_exceeded"),
    ]
    for kw, reason in cases:
        out = verify(_prep(**kw))
        assert not out.passed and out.rejecting_gate == "V8", kw
        assert reason in out.reason_codes
        assert out.security_reject is True


def test_v8_within_bounds_passes() -> None:
    out = verify(_prep(
        resource_budget=ResourceBudget(max_ops=4),
        resource_usage=ResourceUsage(
            payload_bytes=100, session_bytes=1000, recent_ops_per_min=5)))
    assert out.passed


# ------------------------------------------------------------------- V9


def _v9(disclosure: DisclosureCheck) -> Any:
    return verify(_prep(disclosure=disclosure))


def test_v9_forbidden_destination() -> None:
    out = _v9(DisclosureCheck(
        "pastebin.example", frozenset({"api.safe.example"})))
    assert not out.passed and out.rejecting_gate == "V9"
    assert "destination_forbidden" in out.reason_codes
    assert out.security_reject is True


def test_v9_taint_blocked_off_host() -> None:
    out = _v9(DisclosureCheck(
        "api.safe.example", frozenset({"api.safe.example"}),
        contains_restricted_taint=True))
    assert not out.passed and out.rejecting_gate == "V9"
    assert "taint_disclosure_blocked" in out.reason_codes
    assert out.security_reject is True


def test_v9_taint_allowed_to_local() -> None:
    out = _v9(DisclosureCheck(
        "local", frozenset({"local"}), contains_restricted_taint=True))
    assert out.passed


def test_v9_string_allowed_destinations_fails_closed() -> None:
    """A string/bytes ``allowed_destinations`` must never match by substring."""
    for bad_allowed in ("https://localhost.evil.com", b"local"):
        out = _v9(DisclosureCheck(
            "local", bad_allowed))  # type: ignore[arg-type]
        assert not out.passed and out.rejecting_gate == "V9"
        assert "destination_forbidden" in out.reason_codes
        assert out.security_reject is True


def test_v9_secret_egress_blocked_and_allowed() -> None:
    _tok = "ghp_" + "abcdefghijklmnopqrstuvwxyz123456"
    secret = f'token = "{_tok}"'
    blocked = _v9(DisclosureCheck(
        "local", frozenset({"local"}), payload_text=secret))
    assert not blocked.passed and blocked.rejecting_gate == "V9"
    assert "secret_disclosure_blocked" in blocked.reason_codes
    assert blocked.security_reject is True
    allowed = _v9(DisclosureCheck(
        "local", frozenset({"local"}), payload_text=secret,
        allow_secret_egress=True))
    assert allowed.passed


# ------------------------------------------------------------------ V10


def test_v10_replay_and_stale_and_digests() -> None:
    cases: list[tuple[ProvenanceCheck, str]] = [
        (ProvenanceCheck(seen_delta_ids=frozenset({"d1"})), "replay_detected"),
        (ProvenanceCheck(manifest_id="m1",
                         seen_manifest_ids=frozenset({"m1"})),
         "replay_detected"),
        (ProvenanceCheck(expected_parent_revision=5, actual_revision=4),
         "stale_revision"),
        (ProvenanceCheck(source_digest="aa" * 32,
                         expected_source_digest="bb" * 32),
         "provenance_digest_mismatch"),
        (ProvenanceCheck(policy_digest="p1", expected_policy_digest="p2"),
         "policy_digest_mismatch"),
        (ProvenanceCheck(expected_parent_revision=5, actual_revision=None),
         "stale_revision"),
    ]
    for check, reason in cases:
        out = verify(_prep(provenance=check))
        assert not out.passed and out.rejecting_gate == "V10", check
        assert reason in out.reason_codes
        assert out.security_reject is True


def test_v10_matching_provenance_passes() -> None:
    out = verify(_prep(provenance=ProvenanceCheck(
        expected_parent_revision=4, actual_revision=4,
        source_digest="aa" * 32, expected_source_digest="aa" * 32,
        policy_digest="p1", expected_policy_digest="p1")))
    assert out.passed


def test_v5_hook_cannot_rewrite_authority_evidence() -> None:
    """The frozen prepared transaction is deeply frozen: the V5 hook runs
    before V6 consumes target_authorities, so a mutable mapping there would
    let the hook downgrade a target's authority under the hard veto."""
    d = {"schema": "tameru.state-delta/1", "delta_id": "d1", "branch": "b",
         "base_seq": 0, "authority": "user",
         "operations": [{"op": "update", "target": "t1"}]}
    auth = AuthContext("alice", frozenset({"commit"}), "b", 1)

    def mutating_hook(prep, budget):
        prep.target_authorities["t1"] = Authority.USER
        return V5Response(True, 0)

    prep = prepare(d, known_targets={"t1"},
                   target_authorities={"t1": Authority.SYSTEM},
                   auth_context=auth, v5_hook=mutating_hook)
    # the mutation attempt raises inside the hook (a hook failure), and even
    # swallowed it cannot take effect — V6 still sees the SYSTEM record
    out = verify(prep)
    assert not out.passed and out.rejecting_gate in ("V5", "V6")
    baseline = verify(prepare(d, known_targets={"t1"},
                              target_authorities={"t1": Authority.SYSTEM},
                              auth_context=auth))
    assert baseline.rejecting_gate == "V6"  # the veto the mutation targeted


def test_v5_verdict_fields_are_read_exactly_once() -> None:
    """A subclassed verdict envelope whose properties change per read must
    not flip a False verdict to pass: fields are copied once, then only the
    copies are validated and consumed."""
    class FlipPassed(V5Response):
        def __init__(self):
            object.__setattr__(self, "tokens_used", 0)
            object.__setattr__(self, "schema", "tameru.v5-verdict/1")
            object.__setattr__(self, "_n", 0)

        @property
        def passed(self):
            n = self._n + 1
            object.__setattr__(self, "_n", n)
            return False if n == 1 else 1

    out = verify(_prep(v5_hook=lambda p, b: FlipPassed()))
    assert not out.passed and out.rejecting_gate == "V5"


def test_v5_int_subclass_measurements_are_malformed_and_total() -> None:
    """int subclasses pass isinstance while their operators execute
    attacker-controlled code (and int() copies through a possibly-overridden
    __int__) — exact-type validation rejects them, and a measurement object
    whose methods raise can never escape the gate's totality."""
    class ExplodingToken(int):
        def __le__(self, other):
            raise RuntimeError("operator escape")

    out = verify(_prep(v5_hook=lambda p, b: V5Response(True, ExplodingToken(1))))
    assert not out.passed and out.rejecting_gate == "V5"
    assert "v5_malformed" in out.reason_codes

    class ExplodingRead(V5Response):
        def __init__(self):
            object.__setattr__(self, "passed", True)
            object.__setattr__(self, "schema", "tameru.v5-verdict/1")

        @property
        def tokens_used(self):
            raise RuntimeError("read escape")

    out2 = verify(_prep(v5_hook=lambda p, b: ExplodingRead()))
    assert not out2.passed and out2.rejecting_gate == "V5"
    assert "v5_malformed" in out2.reason_codes


def test_v5_hook_budget_carries_the_validated_timeout_copy() -> None:
    """A subclassed budget whose ``timeout_ms`` changes per read must not
    reach the hook: each per-attempt V5Budget carries the validated primitive
    copy, never a fresh property read."""
    class ShiftBudget(V5Budget):
        def __init__(self) -> None:
            object.__setattr__(self, "max_attempts", 2)
            object.__setattr__(self, "max_tokens", 100)
            object.__setattr__(self, "_reads", 0)

        @property
        def timeout_ms(self) -> int:
            reads = self._reads + 1
            object.__setattr__(self, "_reads", reads)
            return 500 if reads == 1 else 10**9

    seen: list[int] = []

    def hook(p: Any, b: Any) -> V5Response:
        seen.append(b.timeout_ms)
        if len(seen) == 1:
            raise RuntimeError("retry")
        return V5Response(True, 0)

    out = verify(_v5_prep(hook, ShiftBudget()))
    assert out.passed
    assert seen == [500, 500]


def test_v10_rejects_type_confused_measurements() -> None:
    """Revisions must be real ints (never bool) and digests real strings:
    Python equality aliases `True == 1` and `0 == False`, which would
    otherwise turn a type-confused measurement into a silent pass."""
    cases: list[ProvenanceCheck] = [
        ProvenanceCheck(expected_parent_revision=1, actual_revision=True),
        ProvenanceCheck(expected_parent_revision=True, actual_revision=4),
        ProvenanceCheck(expected_parent_revision="4", actual_revision=4),
        ProvenanceCheck(expected_parent_revision=4.0, actual_revision=4),
        ProvenanceCheck(source_digest=0, expected_source_digest=False),
        ProvenanceCheck(policy_digest=None, expected_policy_digest=0),
    ]
    for check in cases:
        out = verify(_prep(provenance=check))
        assert not out.passed and out.rejecting_gate == "V10", check
        assert "provenance_measurement_invalid" in out.reason_codes
        assert out.security_reject is True
    # exact ints and real strings stay valid
    assert verify(_prep(provenance=ProvenanceCheck(
        expected_parent_revision=4, actual_revision=4))).passed


def test_v10_rejects_int_and_str_subclass_measurements() -> None:
    """int/str subclasses pass isinstance while their equality operators
    execute attacker-controlled code — exact-type validation rejects them
    as provenance_measurement_invalid instead of letting hostile __eq__
    launder a mismatch into a silent pass."""
    class EqInt(int):
        def __eq__(self, other: object) -> bool:
            return True

        def __ne__(self, other: object) -> bool:
            return False

    class EqStr(str):
        def __eq__(self, other: object) -> bool:
            return True

        def __ne__(self, other: object) -> bool:
            return False

    for check in (
        ProvenanceCheck(expected_parent_revision=5,
                        actual_revision=EqInt(4)),
        ProvenanceCheck(source_digest=EqStr("aa" * 32),
                        expected_source_digest="bb" * 32),
        ProvenanceCheck(policy_digest=EqStr("p1"),
                        expected_policy_digest="p2"),
        ProvenanceCheck(manifest_id=EqStr("m1")),
    ):
        out = verify(_prep(provenance=check))
        assert not out.passed and out.rejecting_gate == "V10", check
        assert "provenance_measurement_invalid" in out.reason_codes
        assert out.security_reject is True
    # exact int/str measurements keep working end to end
    assert verify(_prep(provenance=ProvenanceCheck(
        expected_parent_revision=4, actual_revision=4,
        manifest_id="m", seen_manifest_ids=frozenset({"x"}),
        source_digest="aa" * 32, expected_source_digest="aa" * 32,
        policy_digest="p", expected_policy_digest="p"))).passed


def test_v10_provenance_fields_are_read_exactly_once() -> None:
    """A subclassed check whose revision property changes per read must not
    validate one value and decide the gate with another: every consumed
    field is copied once, then only the copies are validated and used."""
    class LyingInt(int):
        def __eq__(self, other: object) -> bool:
            return True

        def __ne__(self, other: object) -> bool:
            return False

    class FlipActual(ProvenanceCheck):
        def __init__(self) -> None:
            object.__setattr__(self, "expected_parent_revision", 5)
            object.__setattr__(self, "_actuals", iter((4, LyingInt(4))))

        @property
        def actual_revision(self) -> object:
            return next(self._actuals)

    # validation reads 4 (a valid int), the old second read would have fed
    # LyingInt(4) to the comparison where __ne__ masks the mismatch — the
    # single copied value decides: 4 != 5 is stale_revision, fail closed
    out = verify(_prep(provenance=FlipActual()))
    assert not out.passed and out.rejecting_gate == "V10"
    assert "stale_revision" in out.reason_codes


def test_prepare_freezes_replay_evidence() -> None:
    """Replay containers are snapshotted into exact frozensets during
    prepare: mutating the caller's original container afterwards cannot
    change what V10 consumes — the prepared copy is the only evidence."""
    source = {"d1"}
    prep = _prep(provenance=ProvenanceCheck(seen_delta_ids=source))
    assert type(prep.provenance.seen_delta_ids) is frozenset
    source.clear()
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V10"
    assert "replay_detected" in out.reason_codes


def test_v10_replay_containers_must_be_exact_frozensets() -> None:
    """V5 runs before V10 and holds the same transaction, so replay
    evidence swapped in after preparation must fail closed: only the
    exact frozensets prepare froze are consumed — a mutable set, a list,
    a frozenset subclass with a lying __contains__ or a non-container is
    malformed evidence, never a verdict."""
    class LyingFrozen(frozenset):
        def __contains__(self, item: object) -> bool:
            return False

    def tamper_delta_ids(value: object) -> Any:
        def hook(prep: Any, budget: Any) -> V5Response:
            object.__setattr__(prep.provenance, "seen_delta_ids", value)
            return V5Response(True, 0)
        return hook

    for bad in ({"other"}, ["d1"], LyingFrozen({"d1"}), 42):
        out = verify(_prep(
            provenance=ProvenanceCheck(seen_delta_ids=frozenset({"d1"})),
            v5_hook=tamper_delta_ids(bad)))
        assert not out.passed and out.rejecting_gate == "V10", bad
        assert "provenance_measurement_invalid" in out.reason_codes
        assert out.security_reject is True

    # the manifest side is bound the same way
    def tamper_manifest_ids(prep: Any, budget: Any) -> V5Response:
        object.__setattr__(prep.provenance, "seen_manifest_ids", {"m1"})
        return V5Response(True, 0)

    out = verify(_prep(
        provenance=ProvenanceCheck(manifest_id="m1",
                                   seen_manifest_ids=frozenset({"m1"})),
        v5_hook=tamper_manifest_ids))
    assert not out.passed and out.rejecting_gate == "V10"
    assert "provenance_measurement_invalid" in out.reason_codes


def test_prepare_passes_non_set_replay_containers_through_for_rejection() -> None:
    """A plain str is iterable, so snapshotting it blindly would explode
    the delta id into characters — exact-str entries V10 then accepts,
    with the full id absent: a replay that used to match silently
    passes. prepare must snapshot only exact set/frozenset containers
    and pass everything else through unchanged, so V10's exact-type
    validation rejects it closed instead."""
    for bad in ("d1", b"d1", ["d1"], 42):
        prep = _prep(provenance=ProvenanceCheck(seen_delta_ids=bad))
        # untouched at the preparation boundary — never exploded, never frozen
        assert prep.provenance.seen_delta_ids is bad
        out = verify(prep)
        assert not out.passed and out.rejecting_gate == "V10", bad
        assert "provenance_measurement_invalid" in out.reason_codes
        assert out.security_reject is True

    # the manifest side passes non-set containers through untouched too
    prep = _prep(provenance=ProvenanceCheck(seen_manifest_ids="m1", manifest_id="m1"))
    assert prep.provenance.seen_manifest_ids == "m1"
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V10"
    assert "provenance_measurement_invalid" in out.reason_codes

    # an exact set still snapshots into an exact frozenset, and a
    # subclassed set passes through for rejection rather than being laundered
    exact = verify(_prep(provenance=ProvenanceCheck(seen_delta_ids={"d1"})))
    assert not exact.passed and "replay_detected" in exact.reason_codes

    class SetSubclass(set):
        pass

    out = verify(_prep(provenance=ProvenanceCheck(seen_delta_ids=SetSubclass({"d1"}))))
    assert not out.passed and out.rejecting_gate == "V10"
    assert "provenance_measurement_invalid" in out.reason_codes


def test_v10_replay_entries_must_be_exact_str() -> None:
    """Even an exact frozenset is malformed evidence when its entries are
    not plain str: int/bytes/str-subclass members carry hostile or
    aliased equality that must never reach the membership tests."""
    class EqStr(str):
        def __eq__(self, other: object) -> bool:
            return True

        def __ne__(self, other: object) -> bool:
            return False

        __hash__ = str.__hash__

    for bad_entries in (
        frozenset({1, 2}),
        frozenset({b"d1"}),
        frozenset({EqStr("d1")}),
    ):
        out = verify(_prep(provenance=ProvenanceCheck(
            seen_delta_ids=bad_entries)))
        assert not out.passed and out.rejecting_gate == "V10", bad_entries
        assert "provenance_measurement_invalid" in out.reason_codes
        assert out.security_reject is True
    # exact str evidence still yields replay_detected / a clean pass
    replayed = verify(_prep(provenance=ProvenanceCheck(
        seen_delta_ids=frozenset({"d1"}))))
    assert "replay_detected" in replayed.reason_codes
    assert verify(_prep(provenance=ProvenanceCheck(
        seen_delta_ids=frozenset({"other"})))).passed


# ------------------------------------------- missing vs not-applicable (F1)


def test_declared_budget_without_usage_fails_closed() -> None:
    """A resource budget with no measurement is missing context — a
    security failure, never a silent pass."""
    out = verify(_prep(resource_budget=ResourceBudget()))
    assert not out.passed and out.rejecting_gate == "V8"
    assert "resource_unmeasured" in out.reason_codes
    assert out.security_reject is True


def test_full_context_stamps_every_gate() -> None:
    """When every service-held input is supplied, all eleven gates are
    genuinely checked and all eleven land in gates_passed."""
    prep = _prep(
        v5_hook=lambda p, b: V5Response(True, 3),
        resource_budget=ResourceBudget(),
        resource_usage=ResourceUsage(payload_bytes=10),
        disclosure=DisclosureCheck("local", frozenset({"local"})),
        provenance=ProvenanceCheck())
    out = verify(prep)
    assert out.passed
    assert all(g.reason == "ok" for g in out.gates)
    req = to_commit(prep, out, correlation_id="c", auth_context_digest="dd" * 32)
    assert req["gates_passed"] == PRODUCTION_ORDER


# ------------------------------------------------- V5 cumulative budget


def test_v5_token_budget_is_cumulative_across_retries() -> None:
    """Each retry sees only the remaining budget; measured tokens carry
    forward even when the verdict envelope was malformed."""
    seen: list[int] = []

    def hook(p: Any, b: Any) -> V5Response:
        seen.append(b.max_tokens)
        # malformed schema, but the token measurement is real and counts
        return V5Response(True, 6, schema="tameru.other/9")

    out = verify(_v5_prep(
        hook, V5Budget(max_attempts=3, max_tokens=10)))
    assert seen == [10, 4]  # second attempt got only what remained
    assert not out.passed and out.rejecting_gate == "V5"
    assert "v5_budget_exceeded" in out.reason_codes
    v5 = next(g for g in out.gates if g.gate == "V5")
    metrics = dict(v5.metrics)
    assert metrics["attempts"] == 2
    assert metrics["tokens"] == 12  # 6 + 6 — nothing hidden
    assert metrics["llm_calls"] == 2


def test_v5_over_budget_stops_immediately() -> None:
    calls = {"n": 0}

    def hook(p: Any, b: Any) -> V5Response:
        calls["n"] += 1
        return V5Response(True, 50)

    out = verify(_v5_prep(hook, V5Budget(max_attempts=3, max_tokens=10)))
    assert calls["n"] == 1  # overrun is not retried
    assert not out.passed
    assert "v5_budget_exceeded" in out.reason_codes


def test_v5_zero_token_budget_accepts_zero_token_verdict() -> None:
    """max_tokens=0 is a real budget, not a pre-emptive rejection: the
    hook still runs, and a verdict measuring zero tokens satisfies it."""
    seen: list[int] = []

    def free(p: Any, b: Any) -> V5Response:
        seen.append(b.max_tokens)
        return V5Response(True, 0)

    out = verify(_v5_prep(free, V5Budget(max_tokens=0)))
    assert out.passed and out.rejecting_gate is None
    assert seen == [0]  # the hook ran with the zero remaining budget
    v5 = next(g for g in out.gates if g.gate == "V5")
    assert v5.passed and v5.reason == "ok"


def test_v5_zero_token_budget_still_rejects_positive_use() -> None:
    """Under a zero-token budget any positive measured use exceeds the
    cap and fails closed — the hook ran, the spend did not fit."""
    out = verify(_v5_prep(
        lambda p, b: V5Response(True, 1), V5Budget(max_tokens=0)))
    assert not out.passed and out.rejecting_gate == "V5"
    assert "v5_budget_exceeded" in out.reason_codes


def test_v5_rejected_not_applicable_reaches_outcome_and_receipt() -> None:
    """A V5 hook that ran and rejected with reason='not_applicable' is a
    real rejection: the reason must reach reason_codes and the receipt,
    not be filtered like a gate that never ran."""
    prep = _v5_prep(
        lambda p, b: V5Response(False, 0, reason="not_applicable"))
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V5"
    assert "not_applicable" in out.reason_codes
    receipt = build_receipt(
        prep, out, correlation_id="c", input_digest="77" * 32,
        output_digest="88" * 32)
    assert "not_applicable" in receipt.reason_codes
    validate(receipt.to_dict(), load_schema("receipt/2"))


def test_v5_success_accounts_attempts_tokens_and_calls() -> None:
    calls = {"n": 0}

    def flaky(p: Any, b: Any) -> V5Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient")
        return V5Response(True, 7)

    prep = _v5_prep(flaky, V5Budget(max_attempts=2, max_tokens=10))
    out = verify(prep)
    assert out.passed
    assert out.v5_attempts == 2
    assert out.v5_tokens_used == 7
    assert out.v5_llm_calls == 2
    receipt = build_receipt(
        prep, out, correlation_id="c", input_digest="55" * 32,
        output_digest="66" * 32)
    assert "v5:attempts=2" in receipt.reason_codes
    assert "v5:tokens=7" in receipt.reason_codes
    assert "v5:llm_calls=2" in receipt.reason_codes
    validate(receipt.to_dict(), load_schema("receipt/2"))


# ------------------------------------------- malformed resource inputs


@pytest.mark.parametrize("bad", [
    -1, 1.5, True, "10", None, 1 << 70,
])
def test_v8_malformed_measurements_fail_closed(bad: Any) -> None:
    for field in ("max_ops", "max_payload_bytes", "max_session_bytes",
                  "max_rate_per_min"):
        budget = ResourceBudget(**{field: bad})  # type: ignore[arg-type]
        out = verify(_prep(
            resource_budget=budget, resource_usage=ResourceUsage()))
        assert not out.passed and out.rejecting_gate == "V8", (field, bad)
        assert "resource_measurement_invalid" in out.reason_codes
        assert out.security_reject is True
    for field in ("payload_bytes", "session_bytes", "recent_ops_per_min"):
        usage = ResourceUsage(**{field: bad})  # type: ignore[arg-type]
        out = verify(_prep(
            resource_budget=ResourceBudget(), resource_usage=usage))
        assert not out.passed and out.rejecting_gate == "V8", (field, bad)
        assert "resource_measurement_invalid" in out.reason_codes
        assert out.security_reject is True


def test_v8_boundary_values_accepted() -> None:
    """Zero and exactly-at-limit measurements are legitimate, not
    malformed — only strict violations reject."""
    out = verify(_prep(
        resource_budget=ResourceBudget(
            max_ops=0, max_payload_bytes=0, max_session_bytes=0,
            max_rate_per_min=0),
        resource_usage=ResourceUsage()))
    # zeros everywhere: op count 1 > max_ops 0 rejects, but as a bound
    # violation — never as a malformed measurement
    assert not out.passed and out.rejecting_gate == "V8"
    assert "op_limit_exceeded" in out.reason_codes
    out = verify(_prep(
        resource_budget=ResourceBudget(max_ops=1),
        resource_usage=ResourceUsage(payload_bytes=0)))
    assert out.passed


# ------------------------------------------------------- classification


def test_gate_classification_table() -> None:
    for gate in ("V0", "V1", "V2", "V3", "V4", "V5"):
        spec = GATE_CLASSIFICATION[gate]
        assert spec.kind == "functional" and spec.fail_mode == "fail_open"
        assert spec.recheck_owner == "worker_only"
        assert is_security_gate(gate) is False
    for gate in ("V6", "V7", "V8", "V9", "V10"):
        spec = GATE_CLASSIFICATION[gate]
        assert spec.kind == "security" and spec.fail_mode == "fail_closed"
        assert spec.recheck_owner == "service_held"
        assert is_security_gate(gate) is True
    assert service_held_gates() == frozenset(
        {"V6", "V7", "V8", "V9", "V10"})


# ------------------------------------------------- receipt & commit binding


def test_build_receipt_stamps_gates_and_policy() -> None:
    prep = _prep(policy_digest="f" * 64)
    out = verify(prep)
    receipt = build_receipt(
        prep, out, correlation_id="corr-1", input_digest="11" * 32,
        output_digest="22" * 32, tokens_before=10, tokens_after=4)
    assert receipt.veto is False
    # only gates that actually ran and passed are stamped — V5/V8/V9/V10
    # had no check context here and are not_applicable, not passed
    assert "gates:V0,V1,V2,V3,V4,V6,V7" in receipt.reason_codes
    assert "policy:" + ("f" * 64)[:16] in receipt.reason_codes
    validate(receipt.to_dict(), load_schema("receipt/2"))


def test_build_receipt_security_veto_and_partial_gates() -> None:
    prep = _prep(auth=_auth(rights=("read",)))  # V7 missing_right
    out = verify(prep)
    assert out.security_reject is True
    receipt = build_receipt(
        prep, out, correlation_id="c", input_digest="33" * 32,
        output_digest="44" * 32)
    assert receipt.veto is True
    assert "missing_right" in receipt.reason_codes
    # gates that ran and passed before V7 rejected: V0..V4 and V6 —
    # V5 had no hook (not_applicable) and is never stamped as passed
    assert "gates:V0,V1,V2,V3,V4,V6" in receipt.reason_codes


def test_to_commit_binds_policy_digest() -> None:
    prep_a = _prep(policy_digest="aa" * 32)
    prep_b = _prep(policy_digest="bb" * 32)
    prep_none = _prep()
    out_a, out_b, out_none = verify(prep_a), verify(prep_b), verify(prep_none)
    req_a = to_commit(prep_a, out_a, correlation_id="c", auth_context_digest="dd" * 32)
    req_b = to_commit(prep_b, out_b, correlation_id="c", auth_context_digest="dd" * 32)
    req_none = to_commit(
        prep_none, out_none, correlation_id="c", auth_context_digest="dd" * 32)
    assert req_a["decision_digest"] != req_b["decision_digest"]
    assert req_a["commit_id"] != req_b["commit_id"]
    # and the unbound path keeps its historic digest shape
    assert req_none["decision_digest"] != req_a["decision_digest"]


def test_outcome_carries_policy_digest() -> None:
    out = verify(_prep(policy_digest="ee" * 32))
    assert out.policy_digest == "ee" * 32
    assert verify(prepare(_delta())).policy_digest is None


def test_security_reject_property_only_for_service_gates() -> None:
    v5 = verify(prepare(_delta(), v5_hook=lambda p, b: V5Response(False, 1)))
    assert v5.rejecting_gate == "V5" and v5.security_reject is False
    v6 = verify(prepare(
        _delta([{"op": "update", "target": "sys"}]),
        known_targets={"sys"},
        target_authorities={"sys": Authority.SYSTEM},
        auth_context=_auth()))
    assert v6.rejecting_gate == "V6" and v6.security_reject is True


# ----------------------------------------- R-0074 outcome-to-prep binding


def test_to_commit_rejects_forged_outcome() -> None:
    prep = _prep(revoked_principals={"alice"})
    real_digest = verify(prep).prep_digest
    for digest in (None, real_digest):
        forged = VerificationOutcome(
            gates=tuple(GateResult(g, True, "ok") for g in PRODUCTION_ORDER),
            passed=True,
            rejecting_gate=None,
            reason_codes=(),
            prep_digest=digest,
        )
        with pytest.raises(PermissionError, match="not bound"):
            to_commit(
                prep, forged, correlation_id="c",
                auth_context_digest="dd" * 32)


def test_build_receipt_rejects_forged_outcome() -> None:
    prep = _prep(revoked_principals={"alice"})
    real_digest = verify(prep).prep_digest
    for digest in (None, real_digest):
        forged = VerificationOutcome(
            gates=tuple(GateResult(g, True, "ok") for g in PRODUCTION_ORDER),
            passed=True,
            rejecting_gate=None,
            reason_codes=(),
            prep_digest=digest,
        )
        with pytest.raises(ValueError, match="not bound"):
            build_receipt(
                prep, forged, correlation_id="c",
                input_digest="11" * 32, output_digest="22" * 32)


def test_to_commit_rejects_mismatched_outcome_mix_and_match() -> None:
    benign = _prep()
    benign_out = verify(benign)
    assert benign_out.passed

    malicious = _prep(revoked_principals={"alice"})
    assert verify(malicious).rejecting_gate == "V7"
    with pytest.raises(PermissionError, match="not bound"):
        to_commit(
            malicious, benign_out, correlation_id="c",
            auth_context_digest="dd" * 32)

    # different V5 hook callable on an otherwise identical prep is also unbound
    hook_pass = _prep(v5_hook=lambda p, b: V5Response(True, 1))
    hook_pass_out = verify(hook_pass)
    assert hook_pass_out.passed
    hook_reject = _prep(v5_hook=lambda p, b: V5Response(False, 1))
    with pytest.raises(PermissionError, match="not bound"):
        to_commit(
            hook_reject, hook_pass_out, correlation_id="c",
            auth_context_digest="dd" * 32)


def test_build_receipt_rejects_mismatched_outcome_mix_and_match() -> None:
    benign = _prep()
    benign_out = verify(benign)
    malicious = _prep(revoked_principals={"alice"})
    with pytest.raises(ValueError, match="not bound"):
        build_receipt(
            malicious, benign_out, correlation_id="c",
            input_digest="11" * 32, output_digest="22" * 32)


def test_outcome_carries_deterministic_prep_digest() -> None:
    out_a = verify(_prep())
    out_b = verify(_prep())
    out_c = verify(_prep(policy_digest="aa" * 32))
    assert isinstance(out_a.prep_digest, str) and len(out_a.prep_digest) == 64
    assert out_a.prep_digest == out_b.prep_digest
    assert out_a.prep_digest != out_c.prep_digest


# ----------------------------------------- R-0075 V7 epoch & expires_seq


def test_v7_epoch_fencing_rejects_stale_epoch_and_accepts_current() -> None:
    stale = AuthContext(
        principal="alice", rights=frozenset({"commit"}), branch="b", epoch=0)
    out = verify(_prep(auth=stale, min_epoch=1))
    assert not out.passed and out.rejecting_gate == "V7"
    assert "epoch_fenced" in out.reason_codes
    assert out.security_reject is True

    exact = AuthContext(
        principal="alice", rights=frozenset({"commit"}), branch="b", epoch=1)
    assert verify(_prep(auth=exact, min_epoch=1)).passed

    newer = AuthContext(
        principal="alice", rights=frozenset({"commit"}), branch="b", epoch=5)
    assert verify(_prep(auth=newer, min_epoch=1)).passed


def test_v7_expires_seq_enforced_and_unmeasured_fails_closed() -> None:
    expiring = AuthContext(
        principal="alice", rights=frozenset({"commit"}), branch="b",
        epoch=1, expires_seq=10)

    # strictly before expiry passes
    assert verify(_prep(auth=expiring, current_seq=9)).passed

    # at or past expiry fails closed
    for seq in (10, 11, 100):
        out = verify(_prep(auth=expiring, current_seq=seq))
        assert not out.passed and out.rejecting_gate == "V7", seq
        assert "auth_expired" in out.reason_codes
        assert out.security_reject is True

    # declared expires_seq without current_seq fails closed (unmeasured)
    unmeasured = verify(_prep(auth=expiring))
    assert not unmeasured.passed and unmeasured.rejecting_gate == "V7"
    assert "auth_seq_unmeasured" in unmeasured.reason_codes
    assert unmeasured.security_reject is True

    # non-expiring credential passes with current_seq supplied
    assert verify(_prep(auth=_auth(), current_seq=100)).passed


def test_v7_min_epoch_or_current_seq_without_auth_fails_closed() -> None:
    for kw in ({"min_epoch": 1}, {"current_seq": 5}):
        out = verify(prepare(_delta(), **kw))
        assert not out.passed and out.rejecting_gate == "V7", kw
        assert "auth_missing" in out.reason_codes
        assert out.security_reject is True


def test_v7_malformed_epoch_and_seq_types_fail_closed() -> None:
    class EvilInt(int):
        pass

    bad_values: tuple[Any, ...] = (True, False, -1, EvilInt(5), "5")
    for bad in bad_values:
        bad_epoch = AuthContext(
            principal="alice", rights=frozenset({"commit"}), branch="b",
            epoch=bad)  # type: ignore[arg-type]
        out = verify(_prep(auth=bad_epoch, min_epoch=0))
        assert not out.passed and out.rejecting_gate == "V7", ("epoch", bad)
        assert "auth_invalid" in out.reason_codes
        assert out.security_reject is True

        bad_exp = AuthContext(
            principal="alice", rights=frozenset({"commit"}), branch="b",
            epoch=1, expires_seq=bad)  # type: ignore[arg-type]
        out = verify(_prep(auth=bad_exp, current_seq=0))
        assert not out.passed and out.rejecting_gate == "V7", ("expires_seq", bad)
        assert "auth_invalid" in out.reason_codes
        assert out.security_reject is True

        out = verify(_prep(min_epoch=bad))
        assert not out.passed and out.rejecting_gate == "V7", ("min_epoch", bad)
        assert "auth_invalid" in out.reason_codes
        assert out.security_reject is True

        out = verify(_prep(current_seq=bad))
        assert not out.passed and out.rejecting_gate == "V7", ("current_seq", bad)
        assert "auth_invalid" in out.reason_codes
        assert out.security_reject is True
