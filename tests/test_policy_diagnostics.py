"""WP-P4-02 tests: offline policy diagnostics, sealed held-out splits (C10).

``derive_diagnostics`` mines failure receipts from a ``tuning`` split into
deterministic content-free rules and digest-only regression candidates;
``validate_on_held_out`` replays them read-only on an independent
``held_out`` split with a hard split-leakage guard. ``Receipt`` carries
no outcome field — failure detection uses ``veto`` plus the first
reason-code vocabulary only.
"""
from __future__ import annotations

import pytest

from tameru.api import (
    DIAGNOSTIC_ACTIONS,
    DiagnosticRule,
    HeldOutValidationReport,
    RegressionCandidate,
    SPLIT_ROLES,
    SplitProvenance,
    derive_diagnostics,
    validate_on_held_out,
)
from tameru.context_planner.v2 import assert_content_free_scan
from tameru.context_planner.v2.diagnostics import _classify_action
from tameru.model.records import Receipt, TokenCount


def _tc() -> TokenCount:
    return TokenCount(value=0, exact=True, source="host_counter")


def _receipt(
    codes: tuple[str, ...] = (),
    *,
    veto: bool = False,
    receipt_id: str = "r1",
) -> Receipt:
    return Receipt(
        receipt_id=receipt_id,
        correlation_id="c1",
        input_digest="i" * 64,
        output_digest="o" * 64,
        tokens_before=_tc(),
        tokens_after=_tc(),
        reason_codes=codes,
        veto=veto)


def _split(
    split_id: str,
    role: str,
    digest: str,
    sealed_at: str = "2025-01-01T00:00:00Z",
) -> SplitProvenance:
    return SplitProvenance(
        split_id=split_id, role=role,
        dataset_digest=digest, sealed_at=sealed_at)


TUNING = _split("tune-1", "tuning", "a" * 16)
HELD_OUT = _split("hold-1", "held_out", "b" * 16)


# ------------------------------------------------------------- vocabularies


def test_vocabularies_and_split_validation() -> None:
    assert SPLIT_ROLES == ("tuning", "held_out")
    assert DIAGNOSTIC_ACTIONS == (
        "tighten_budget", "add_regression", "raise_hysteresis",
        "escalate_security_review", "investigate_storage")
    with pytest.raises(ValueError):
        _split("x", "bogus", "a" * 16)
    with pytest.raises(ValueError):
        _split("x", "tuning", "A" * 16)          # uppercase hex
    with pytest.raises(ValueError):
        _split("x", "tuning", "abc")            # too short
    with pytest.raises(ValueError):
        _split("x", "tuning", "z" * 16)         # non-hex
    with pytest.raises(ValueError):
        _split("", "tuning", "a" * 16)
    with pytest.raises(ValueError):
        _split("x" * 65, "tuning", "a" * 16)    # label too long
    with pytest.raises(ValueError):
        _split("x", "tuning", "a" * 16, sealed_at="s" * 65)


# ------------------------------------------------------------- derivation


def test_derive_rules_and_candidates_from_tuning_split() -> None:
    receipts = [
        _receipt(("verification_failed",), receipt_id="f1"),
        _receipt(("verification_failed",), receipt_id="f2"),
        _receipt(("verification_failed",), receipt_id="f3"),
        _receipt(("quota_exceeded",), receipt_id="f4"),
        _receipt(("quota_exceeded",), receipt_id="f5"),
        _receipt(("budget_overflow",), receipt_id="f6"),   # single hit
        _receipt(("unauthorised",), veto=True, receipt_id="f7"),
        _receipt(("committed",), receipt_id="ok1"),        # clean
        _receipt(("planner-act", "consolidated"), receipt_id="ok2"),
        _receipt((), receipt_id="ok3"),                    # no signal
    ]
    rules, candidates = derive_diagnostics(receipts, TUNING, min_hits=2)

    by_code = {r.reason_code: r for r in rules}
    assert set(by_code) == {"verification_failed", "quota_exceeded"}
    assert by_code["verification_failed"].observed_hits == 3
    assert by_code["verification_failed"].threshold_hits == 2
    assert by_code["verification_failed"].action == "add_regression"
    assert by_code["quota_exceeded"].observed_hits == 2
    assert by_code["quota_exceeded"].action == "investigate_storage"
    for rule in rules:
        assert rule.source_split_id == "tune-1"
        assert rule.source_split_digest == "a" * 16
        assert len(rule.rule_id) == 24
        assert_content_free_scan(rule.to_dict())

    cand_codes = {c.reason_code for c in candidates}
    # every failure code yields a candidate, even single-hit ones
    assert cand_codes == {
        "verification_failed", "quota_exceeded", "budget_overflow",
        "unauthorised"}
    assert all(isinstance(c, RegressionCandidate) for c in candidates)
    unauth = next(c for c in candidates if c.reason_code == "unauthorised")
    assert unauth.veto is True
    vf = next(c for c in candidates if c.reason_code == "verification_failed")
    assert len(vf.sample_receipt_digests) == 3
    assert vf.sample_receipt_digests == tuple(sorted(vf.sample_receipt_digests))
    assert all(len(d) == 64 for d in vf.sample_receipt_digests)


def test_derive_is_deterministic_and_content_free() -> None:
    receipts = [
        _receipt(("verification_failed",), receipt_id=f"f{i}")
        for i in range(3)
    ]
    r1, c1 = derive_diagnostics(receipts, TUNING)
    r2, c2 = derive_diagnostics(receipts, TUNING)
    assert r1 == r2 and c1 == c2
    assert [r.rule_id for r in r1] == [r.rule_id for r in r2]
    # different min_hits changes rule ids (threshold is bound in)
    r3, _ = derive_diagnostics(receipts, TUNING, min_hits=3)
    assert len(r3) == len(r1) == 1
    assert r3[0].rule_id != r1[0].rule_id
    assert r3[0].threshold_hits == 3


def test_unspecified_failure_for_veto_receipt_without_codes() -> None:
    receipts = [
        _receipt((), veto=True, receipt_id="v1"),
        _receipt((), veto=True, receipt_id="v2"),
    ]
    rules, candidates = derive_diagnostics(receipts, TUNING, min_hits=2)
    assert len(rules) == 1
    rule = rules[0]
    assert rule.reason_code == "unspecified_failure"
    # has_veto escalates regardless of tokens
    assert rule.action == "escalate_security_review"
    assert candidates[0].veto is True


def test_non_failure_first_codes_are_ignored() -> None:
    receipts = [
        _receipt(("committed",), receipt_id="a"),
        _receipt(("planner-act", "consolidated"), receipt_id="b"),
        _receipt(("keep-now", "hysteresis"), receipt_id="c"),
        _receipt(("imported", "records:3"), receipt_id="d"),
        _receipt(("verification_failed",), receipt_id="e"),
    ]
    rules, candidates = derive_diagnostics(receipts, TUNING, min_hits=1)
    assert [r.reason_code for r in rules] == ["verification_failed"]
    assert [c.reason_code for c in candidates] == ["verification_failed"]


# ------------------------------------------------- split-role hard guards


def test_refuses_to_derive_from_held_out_split() -> None:
    with pytest.raises(ValueError, match="held_out"):
        derive_diagnostics([], HELD_OUT)


def test_refuses_to_validate_on_tuning_split() -> None:
    rules, _ = derive_diagnostics(
        [_receipt(("verification_failed",))], TUNING, min_hits=1)
    with pytest.raises(ValueError, match="held_out"):
        validate_on_held_out(rules, [], TUNING)


def test_split_leakage_guard_by_id_and_digest() -> None:
    rules, _ = derive_diagnostics(
        [_receipt(("verification_failed",))], TUNING, min_hits=1)
    # same split_id, different role/digest -> leakage by id
    same_id = _split("tune-1", "held_out", "c" * 16)
    with pytest.raises(ValueError, match="split leakage"):
        validate_on_held_out(rules, [], same_id)
    # different split_id, same dataset digest -> leakage by digest
    same_digest = _split("hold-2", "held_out", "a" * 16)
    with pytest.raises(ValueError, match="split leakage"):
        validate_on_held_out(rules, [], same_digest)
    # independent sealed split validates cleanly
    report = validate_on_held_out(rules, [], HELD_OUT)
    assert isinstance(report, HeldOutValidationReport)


# ------------------------------------------------------------- validation


def test_held_out_validation_exact_counts() -> None:
    tuning_receipts = [
        _receipt(("verification_failed",), receipt_id="t1"),
        _receipt(("verification_failed",), receipt_id="t2"),
        _receipt(("quota_exceeded",), receipt_id="t3"),
        _receipt(("committed",), receipt_id="t-ok"),
    ]
    rules, _ = derive_diagnostics(tuning_receipts, TUNING, min_hits=2)
    assert len(rules) == 1  # only verification_failed reaches min_hits

    held_receipts = [
        _receipt(("verification_failed", "extra"), receipt_id="h1"),
        _receipt(("verification_failed",), receipt_id="h2"),
        _receipt(("quota_exceeded",), receipt_id="h3"),   # no rule for it
        _receipt(("committed",), receipt_id="h-ok"),
        _receipt((), receipt_id="h-empty"),
    ]
    rules_before = tuple(rules)
    report = validate_on_held_out(rules, held_receipts, HELD_OUT)

    assert report.rules_evaluated == 1
    assert report.rules_triggered == 1
    assert report.total_receipts == 5
    # h1 and h2 are distinct failure receipts matched by the one rule
    assert report.matched_receipts == 2
    assert report.per_rule_hits == ((rules[0].rule_id, 2),)
    assert report.held_out_split_id == "hold-1"
    assert report.held_out_digest == "b" * 16
    assert report.tuning_split_ids == ("tune-1",)
    assert_content_free_scan(report.to_dict())
    # input rules were not mutated
    assert rules == rules_before


def test_held_out_untriggered_rules_and_multi_rule_matching() -> None:
    tuning_receipts = [
        _receipt(("verification_failed",), receipt_id="t1"),
        _receipt(("verification_failed",), receipt_id="t2"),
        _receipt(("quota_exceeded",), receipt_id="t3"),
        _receipt(("quota_exceeded",), receipt_id="t4"),
    ]
    rules, _ = derive_diagnostics(tuning_receipts, TUNING, min_hits=2)
    assert len(rules) == 2
    # one receipt carrying BOTH codes matches both rules but counts once
    held = [
        _receipt(("verification_failed", "quota_exceeded"), receipt_id="h1"),
        _receipt(("unrelated_failure",), receipt_id="h2"),
    ]
    report = validate_on_held_out(rules, held, HELD_OUT)
    assert report.rules_triggered == 2
    assert report.matched_receipts == 1  # h1 only; h2 matches nothing
    hits = dict(report.per_rule_hits)
    assert hits[rules[0].rule_id] == 1 and hits[rules[1].rule_id] == 1
    # per_rule_hits sorted by rule_id
    ids = [rid for rid, _ in report.per_rule_hits]
    assert ids == sorted(ids)


# ------------------------------------------------------------- classifier


def test_action_classification_covers_all_five() -> None:
    cases = {
        "escalate_security_review": [
            "authority-insufficient", "permission_replay", "tamper_evidence",
            "quarantine_breach", "security_hold"],
        "investigate_storage": [
            "quota_exceeded", "cas_miss", "blob_lease", "storage_full"],
        "raise_hysteresis": [
            "hysteresis_violation", "cooldown_active", "flip_flop",
            "thrash_detected"],
        "tighten_budget": [
            "budget_exceeded", "token_overflow", "size_limit",
            "window_overflow"],
        "add_regression": [
            "verification_failed", "stale_parent", "malformed",
            "unexpected_shape"],
    }
    for action, codes in cases.items():
        for code in codes:
            assert _classify_action(code, has_veto=False) == action, code
    # veto short-circuits to security even for a neutral code
    assert _classify_action("verification_failed", has_veto=True) == \
        "escalate_security_review"
    # earlier token groups win over later ones
    assert _classify_action("authority_budget_breach",
                            has_veto=False) == "escalate_security_review"
    assert _classify_action("quota_hysteresis",
                            has_veto=False) == "investigate_storage"
    assert _classify_action("hysteresis_budget",
                            has_veto=False) == "raise_hysteresis"


def test_classifier_drives_rule_actions_end_to_end() -> None:
    receipts = [
        _receipt(("authority-insufficient",), receipt_id="s1"),
        _receipt(("authority-insufficient",), receipt_id="s2"),
        _receipt(("cooldown_active",), receipt_id="h1"),
        _receipt(("cooldown_active",), receipt_id="h2"),
    ]
    rules, _ = derive_diagnostics(receipts, TUNING, min_hits=2)
    by_code = {r.reason_code: r.action for r in rules}
    assert by_code == {
        "authority-insufficient": "escalate_security_review",
        "cooldown_active": "raise_hysteresis"}


def test_report_and_rule_construction_validation() -> None:
    with pytest.raises(ValueError):
        DiagnosticRule(
            rule_id="r", reason_code="x", action="bogus",
            threshold_hits=1, observed_hits=1,
            source_split_id="s", source_split_digest="d")
    with pytest.raises(ValueError):
        DiagnosticRule(
            rule_id="r", reason_code="x", action="add_regression",
            threshold_hits=2, observed_hits=1,
            source_split_id="s", source_split_digest="d")
    with pytest.raises(ValueError):
        RegressionCandidate(
            candidate_id="c", reason_code="x",
            sample_receipt_digests=["d"], veto=False)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        HeldOutValidationReport(
            held_out_split_id="h", held_out_digest="d",
            tuning_split_ids=(), rules_evaluated=1, rules_triggered=2,
            matched_receipts=0, total_receipts=0, per_rule_hits=())
    with pytest.raises(ValueError):
        HeldOutValidationReport(
            held_out_split_id="h", held_out_digest="d",
            tuning_split_ids=(), rules_evaluated=0, rules_triggered=0,
            matched_receipts=0, total_receipts=0,
            per_rule_hits=(("b", 1), ("a", 1)))  # unsorted
