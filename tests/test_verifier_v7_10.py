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
    ProvenanceCheck,
    ResourceBudget,
    ResourceUsage,
    V5Budget,
    V5Response,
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
    req = to_commit(prep, out, correlation_id="c1", auth_context_digest="cd" * 32)
    assert req["gates_passed"] == PRODUCTION_ORDER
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
        {"resource_budget": ResourceBudget()},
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


def test_v5_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    import tameru.verification.gates as gates_mod

    # Deterministic stepped monotonic clock (immune to Windows 15.6 ms tick granularity):
    # deadline = 100.0 + 0.001, pre-call check = 100.0, post-call check = 100.050.
    ticks = iter((100.0, 100.0, 100.050))
    monkeypatch.setattr(gates_mod.time, "monotonic", lambda: next(ticks))

    def slow(p: Any, b: Any) -> V5Response:
        return V5Response(True, 1)

    out = verify(_v5_prep(slow, V5Budget(timeout_ms=1)))
    assert not out.passed and out.rejecting_gate == "V5"
    assert "v5_timeout" in out.reason_codes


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
    # V7 has nothing to check and passes (production_gates stays False)
    out = verify(prepare(
        _delta(), v5_hook=lambda p, b: V5Response(True, 0)))
    assert out.passed
    v7 = next(g for g in out.gates if g.gate == "V7")
    assert v7.passed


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


# ------------------------------------------------------------------- V8


def test_v8_bounds_each_fail_closed() -> None:
    # resource_usage alone is not a pipeline trigger — the budget must be
    # present for V8 to have bounds to enforce
    cases = [
        ({"resource_budget": ResourceBudget(max_ops=0)}, "op_limit_exceeded"),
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
    assert "gates:V0,V1,V2,V3,V4,V5,V6,V7,V8,V9,V10" in receipt.reason_codes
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
    # gates that ran and passed before V7 rejected: V0..V6
    assert "gates:V0,V1,V2,V3,V4,V5,V6" in receipt.reason_codes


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
