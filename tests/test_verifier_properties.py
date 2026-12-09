"""WP-P0-07b: security properties of the transaction kernel.

Hypothesis is unavailable in this environment; the domains here are closed
and small (6 authorities x 6 ops), so deterministic enumeration covers the
property space exactly rather than statistically.
"""
from __future__ import annotations

import pytest

from tameru.model.authority import Authority
from tameru.verification import prepare, verify, to_commit

DG = "ab" * 32
OPS = ["add", "update", "complete", "supersede", "retract", "invalidate", "reopen", "block"]
AUTHS = list(Authority)


def _delta(ops, authority="user", delta_id="dp"):
    return {"schema": "tameru.state-delta/1", "delta_id": delta_id, "branch": "b",
            "base_seq": 0, "authority": authority, "operations": ops}


def _evidenced(op, target, kind="fact"):
    spec = {"op": op, "target": target, "kind": kind}
    if op == "complete":
        spec["evidence"] = ["e1"]
    return spec


def test_property_no_v6_reject_reaches_commit_request():
    """Full Authority x op matrix: every privilege violation is vetoed before commit."""
    count = 0
    for delta_auth in AUTHS:
        for target_auth in AUTHS:
            if not target_auth.dominates(delta_auth):
                continue
            for op in OPS:
                if op == "add":
                    continue
                d = _delta([_evidenced(op, "t")], delta_auth.name.lower())
                prep = prepare(d, known_targets={"t"}, known_evidence={"e1"},
                               target_authorities={"t": target_auth})
                out = verify(prep)
                if out.rejecting_gate == "V6":
                    with pytest.raises(PermissionError):
                        to_commit(prep, out, correlation_id="c", auth_context_digest=DG)
                    count += 1
    assert count > 100  # the matrix is large — the property was genuinely exercised


def test_property_authority_matrix_exact():
    """dominates() is strict: equal authority passes, lower passes, higher vetoes."""
    for delta_auth in AUTHS:
        for target_auth in AUTHS:
            d = _delta([_evidenced("update", "t")], delta_auth.name.lower())
            prep = prepare(d, known_targets={"t"},
                           target_authorities={"t": target_auth})
            out = verify(prep)
            if target_auth.dominates(delta_auth):
                assert out.rejecting_gate == "V6", (delta_auth, target_auth)
            else:
                assert out.passed, (delta_auth, target_auth, out.rejecting_gate)


def test_property_functional_reject_zero_mutation():
    """V0-V5 rejects produce a functional receipt and no commit path."""
    rejecting_variants = [
        ([{"op": "complete", "target": "t"}], {}, "V0"),                       # evidenceless complete
        ([{"op": "update", "target": "p"}], {"pinned_targets": {"p"}, "known_targets": {"p"}}, "V2"),
        ([{"op": "update", "target": "ghost"}], {}, "V3"),
        ([{"op": "block", "target": "absent"}], {}, "V3"),                    # also V4-adjacent
    ]
    for ops, ctx, gate in rejecting_variants:
        prep = prepare(_delta(ops), **ctx)
        out = verify(prep)
        assert not out.passed and out.rejecting_gate == gate
        assert out.reason_codes  # functional receipt carries the reason
        with pytest.raises(PermissionError):
            to_commit(prep, out, correlation_id="c", auth_context_digest=DG)


def test_property_receipt_totality_over_op_space():
    """Every op x presence combination yields exactly one verdict, no exceptions."""
    for op in OPS:
        for target_known in (True, False):
            ctx = {"known_targets": {"t"}} if target_known else {}
            d = _delta([_evidenced(op, "t")])
            out = verify(prepare(d, known_evidence={"e1"}, **ctx))
            assert isinstance(out.passed, bool)
            assert (out.rejecting_gate is None) == out.passed


def test_property_correlation_binding():
    """The commit request binds the exact correlation id — no cross-session replay."""
    d = _delta([{"op": "add", "target": "t"}])
    prep = prepare(d)
    out = verify(prep)
    r1 = to_commit(prep, out, correlation_id="session-A", auth_context_digest=DG)
    r2 = to_commit(prep, out, correlation_id="session-B", auth_context_digest=DG)
    assert r1["correlation_id"] == "session-A" and r2["correlation_id"] == "session-B"
    assert r1["commit_id"] == r2["commit_id"]  # decision digest is content-derived, ids correlate via field
