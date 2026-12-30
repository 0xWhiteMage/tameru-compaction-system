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
    prep2 = prepare(d2, known_targets={"free1"}, pinned_targets={"pin1"},
                    target_authorities={"free1": Authority.USER})
    assert verify(prep2).passed


def test_v2_readd_of_existing_pinned_target_is_a_mutation():
    # V6 models a duplicate add as a mutation, never a fresh create; the V2
    # `add` exemption covers genuine creation only, so re-adding an existing
    # pinned record is pin mutation even though the op is spelled `add`.
    d = _delta([{"op": "add", "target": "pin1", "kind": "fact", "payload_digest": "aa" * 32}])
    prep = prepare(d, known_targets={"pin1"}, pinned_targets={"pin1"},
                   target_authorities={"pin1": Authority.USER},
                   current_payloads={"pin1": "bb" * 32}, current_kinds={"pin1": "fact"})
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V2" and "constraint_loss" in out.reason_codes
    # genuine creation of a pre-pinned target id stays legal
    d2 = _delta([{"op": "add", "target": "pin9", "kind": "fact"}], delta_id="d2")
    assert verify(prepare(d2, pinned_targets={"pin9"})).passed


def test_v2_second_add_of_delta_created_pinned_target_is_a_mutation():
    # V6's created-set mirrored: a target this delta already added exists for
    # the rest of the delta, so a second `add` on a pinned id mutates it —
    # equal-authority metadata keeps V6 out of the way, so V2 is provably the
    # rejecting gate.
    ops = [{"op": "add", "target": "pin9", "kind": "fact"},
           {"op": "add", "target": "pin9", "kind": "fact"}]
    prep = prepare(_delta(ops, delta_id="d2"), pinned_targets={"pin9"},
                   target_authorities={"pin9": Authority.USER})
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V2" \
        and "constraint_loss" in out.reason_codes
    # a single genuine create of the same pinned id still passes
    assert verify(prepare(_delta(ops[:1], delta_id="d3"),
                          pinned_targets={"pin9"})).passed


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


def test_v4_rejects_true_noop_after_v0_v3_pass():
    # update proposing the payload the record already holds: V0-V3 pass,
    # V4 must be the gate that rejects it
    d = _delta([{"op": "update", "target": "t1", "payload_digest": DG}])
    prep = prepare(d, known_targets={"t1"}, current_payloads={"t1": DG},
                   target_authorities={"t1": Authority.USER})
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V4" and "uneconomic" in out.reason_codes
    assert [g.gate for g in out.gates] == ["V0", "V1", "V2", "V3", "V4"]
    assert all(g.passed for g in out.gates[:-1])


def test_v4_noop_mixed_with_effective_op_passes():
    d = _delta([
        {"op": "update", "target": "t1", "payload_digest": DG},
        {"op": "update", "target": "t2", "payload_digest": "cd" * 32},
    ])
    prep = prepare(d, known_targets={"t1", "t2"}, current_payloads={"t1": DG},
                   target_authorities={"t1": Authority.USER, "t2": Authority.USER})
    assert verify(prep).passed


def test_v4_add_duplicate_same_payload_is_noop():
    d = _delta([{"op": "add", "target": "t1", "kind": "fact", "payload_digest": DG}])
    prep = prepare(d, known_targets={"t1"}, current_payloads={"t1": DG},
                   current_kinds={"t1": "fact"},
                   target_authorities={"t1": Authority.USER})
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V4"


def test_v4_kind_mismatch_is_not_a_noop():
    # same payload but a different kind assertion is a real change: V4 passes
    d = _delta([{"op": "update", "target": "t1", "kind": "task", "payload_digest": DG}])
    prep = prepare(d, known_targets={"t1"}, current_payloads={"t1": DG},
                   current_kinds={"t1": "fact"},
                   target_authorities={"t1": Authority.USER})
    assert verify(prep).passed


def test_v6_rejects_mutation_without_authority_metadata():
    d = _delta([{"op": "update", "target": "t1"}])
    prep = prepare(d, known_targets={"t1"})
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V6" and "authority_violation" in out.reason_codes


def test_v6_rejects_ambiguous_authority_metadata():
    d = _delta([{"op": "update", "target": "t1"}])
    prep = prepare(d, known_targets={"t1"}, target_authorities={"t1": None})
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V6"


def test_v6_add_on_existing_target_faces_authority_check():
    d = _delta([{"op": "add", "target": "sysrec", "kind": "fact"}], authority="user")
    prep = prepare(d, known_targets={"sysrec"},
                   target_authorities={"sysrec": Authority.SYSTEM})
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V6"


def test_v6_add_on_existing_target_with_sufficient_authority_passes():
    # treated as a mutation, not exempted: equal authority may proceed
    d = _delta([{"op": "add", "target": "urec", "kind": "fact"}], authority="user")
    prep = prepare(d, known_targets={"urec"},
                   target_authorities={"urec": Authority.USER})
    assert verify(prep).passed


def test_v6_duplicate_add_in_one_delta_is_mutation():
    d = _delta([{"op": "add", "target": "t1", "kind": "fact"},
                {"op": "add", "target": "t1", "kind": "fact"}])
    prep = prepare(d)  # t1 is new pre-state; the second add mutates the first
    out = verify(prep)
    assert not out.passed and out.rejecting_gate == "V6"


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


def test_commit_id_binds_full_delta_not_just_id():
    # delta_id is branch-scoped: identical ids on different branches, or with
    # different content, must never share a commit id
    d = _delta([{"op": "add", "target": "t1", "kind": "fact"}], delta_id="shared-id")
    prep = prepare(d)
    r1 = to_commit(prep, verify(prep), correlation_id="c", auth_context_digest=DG)

    p2 = prepare(dict(d, branch="release"))
    r2 = to_commit(p2, verify(p2), correlation_id="c", auth_context_digest=DG)
    assert r2["commit_id"] != r1["commit_id"]

    p3 = prepare(_delta([{"op": "add", "target": "t1", "kind": "task"}], delta_id="shared-id"))
    r3 = to_commit(p3, verify(p3), correlation_id="c", auth_context_digest=DG)
    assert r3["commit_id"] != r1["commit_id"]

    p4 = prepare(dict(d, authority="system"))
    r4 = to_commit(p4, verify(p4), correlation_id="c", auth_context_digest=DG)
    assert r4["commit_id"] != r1["commit_id"]

    # identical decision -> identical commit id (determinism charter)
    p5 = prepare(d)
    r5 = to_commit(p5, verify(p5), correlation_id="c", auth_context_digest=DG)
    assert r5["commit_id"] == r1["commit_id"]


def test_commit_id_binds_verification_context():
    # same delta verified under different frozen contexts or auth digests
    # is a different decision and must get a different commit id
    d = _delta([{"op": "add", "target": "t1", "kind": "fact"}], delta_id="ctx")
    prep_a = prepare(d, pinned_targets={"pin-a"})
    prep_b = prepare(d, pinned_targets={"pin-b"})
    r_a = to_commit(prep_a, verify(prep_a), correlation_id="c", auth_context_digest=DG)
    r_b = to_commit(prep_b, verify(prep_b), correlation_id="c", auth_context_digest=DG)
    assert r_b["commit_id"] != r_a["commit_id"]
    r_c = to_commit(prep_a, verify(prep_a), correlation_id="c", auth_context_digest="cd" * 32)
    assert r_c["commit_id"] != r_a["commit_id"]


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
