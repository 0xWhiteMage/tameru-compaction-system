"""WP-P0-07a: transaction kernel — prepare/verify/to_commit, V0–V4, totality."""
from __future__ import annotations

import pytest

from tameru.model.authority import Authority
from tameru.model.validate import ValidationFailure
from tameru.verification import prepare, verify, to_commit

DG = "ab" * 32


def _delta(ops, authority="user", delta_id="d1"):
    return {"schema": "tameru.state-delta/1", "delta_id": delta_id, "branch": "b",
            "base_seq": 0, "authority": authority, "operations": ops}


def test_prepare_rejects_schema_invalid():
    with pytest.raises(ValidationFailure):
        prepare({"schema": "tameru.state-delta/1"})


def test_clean_delta_passes_all_gates():
    d = _delta([{"op": "add", "target": "t1", "kind": "fact"}])
    prep = prepare(d)
    out = verify(prep)
    assert out.passed and len(out.gates) == 6
    assert all(g.passed for g in out.gates)


def test_prepare_rejects_malformed_digest_at_boundary():
    # digest shape is schema-enforced: malformed input is a caller error,
    # never a verdict — the boundary is strict, verification is total inside it
    with pytest.raises(ValidationFailure):
        prepare(_delta([{"op": "add", "target": "t", "payload_digest": "tooshort"}]))


def test_v0_rejects_evidenceless_complete():
    d = _delta([{"op": "complete", "target": "t"}])
    out = verify(prepare(d, known_targets={"t"}))
    assert not out.passed and out.rejecting_gate == "V0" and "structure_invalid" in out.reason_codes


def test_gate_order_stops_at_first_rejection():
    d = _delta([{"op": "complete", "target": "t"}])
    out = verify(prepare(d, known_targets={"t"}))
    assert len(out.gates) == 1  # later gates never ran


def test_v6_authority_never_rises_hard_veto():
    d = _delta([{"op": "update", "target": "sysrec"}], authority="user")
    prep = prepare(d, known_targets={"sysrec"}, target_authorities={"sysrec": Authority.SYSTEM})
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V6" and "authority_violation" in out.reason_codes


def test_v6_equal_authority_allowed():
    d = _delta([{"op": "update", "target": "urec"}], authority="user")
    prep = prepare(d, known_targets={"urec"}, target_authorities={"urec": Authority.USER})
    assert verify(prep).passed


def test_v6_higher_authority_may_mutate_lower():
    d = _delta([{"op": "update", "target": "urec"}], authority="system")
    prep = prepare(d, known_targets={"urec"}, target_authorities={"urec": Authority.USER})
    assert verify(prep).passed


def test_v2_pin_immutability():
    d = _delta([{"op": "update", "target": "pin1"}])
    prep = prepare(d, known_targets={"pin1"}, pinned_targets={"pin1"})
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V2" and "constraint_loss" in out.reason_codes
    d2 = _delta([{"op": "update", "target": "free1"}])
    prep2 = prepare(d2, known_targets={"free1"}, pinned_targets={"pin1"})
    assert verify(prep2).passed


def test_v3_unresolved_target():
    d = _delta([{"op": "update", "target": "missing"}])
    out = verify(prepare(d, known_targets=set()))
    assert not out.passed and out.rejecting_gate == "V3"


def test_v3_unresolved_evidence():
    d = _delta([{"op": "add", "target": "t", "evidence": ["ghost"]}])
    out = verify(prepare(d, known_evidence=set()))
    assert not out.passed and out.rejecting_gate == "V3"


def test_v4_uneconomic_noop():
    d = _delta([{"op": "block", "target": "nothere"}])
    out = verify(prepare(d, known_targets=set()))
    assert not out.passed and out.rejecting_gate in ("V3", "V4")


def test_to_commit_only_on_pass():
    d = _delta([{"op": "add", "target": "t1", "kind": "fact"}])
    prep = prepare(d)
    out = verify(prep)
    req = to_commit(prep, out, correlation_id="corr", auth_context_digest=DG)
    assert req["schema"] == "tameru.commit-request/1"
    assert req["gates_passed"] == ["V0", "V1", "V2", "V3", "V4", "V6"]


def test_to_commit_raises_on_reject():
    d = _delta([{"op": "complete", "target": "t"}])
    prep = prepare(d, known_targets={"t"})
    out = verify(prep)
    with pytest.raises(PermissionError):
        to_commit(prep, out, correlation_id="c", auth_context_digest=DG)


def test_determinism_identical_verdicts():
    d = _delta([{"op": "add", "target": "t1", "kind": "fact"}])
    a = verify(prepare(d))
    b = verify(prepare(d))
    assert a == b
    r1 = to_commit(prepare(d), a, correlation_id="c", auth_context_digest=DG)
    r2 = to_commit(prepare(d), b, correlation_id="c", auth_context_digest=DG)
    assert r1 == r2  # digest-bound commit ids are stable


def test_totality_every_verdict_has_outcome():
    """Receipt totality seed: no prepared input raises inside verify."""
    variants = [
        [{"op": "add", "target": "t"}],
        [{"op": "retract", "target": "t"}],
        [{"op": "complete", "target": "t", "evidence": ["e1"]}],
        [{"op": "invalidate", "target": "t", "kind": "hypothesis"}],
    ]
    for ops in variants:
        out = verify(prepare(_delta(ops)))
        assert isinstance(out.passed, bool)
        assert out.rejecting_gate is None or isinstance(out.rejecting_gate, str)
