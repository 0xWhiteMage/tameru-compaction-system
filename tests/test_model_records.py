"""WP-P0-02 part 2: frozen dataclass bindings round-trip through schemas."""
from __future__ import annotations

import pytest

from tameru.foundation.canonical_json import canonical_dumps
from tameru.model.authority import Authority
from tameru.model.records import (
    AuthContext, Checkpoint, DeltaOperation, Receipt, StateDelta, TokenCount,
)
from tameru.model.validate import load_schema, validate, ValidationFailure

DG = "ab" * 32


def test_checkpoint_roundtrip():
    cp = Checkpoint(checkpoint_id="cp", branch="b", state_digest=DG, created_seq=1,
                    record_count=5, parent="root", authority_floor=Authority.USER)
    validate(cp.to_dict(), load_schema("checkpoint/1"))
    assert Checkpoint.from_dict(cp.to_dict()) == cp


def test_checkpoint_immutable():
    cp = Checkpoint(checkpoint_id="cp", branch="b", state_digest=DG, created_seq=1, record_count=5)
    with pytest.raises(AttributeError):
        cp.branch = "other"  # type: ignore[misc]


def test_state_delta_roundtrip_and_wire_spelling():
    d = StateDelta(delta_id="d", branch="b", base_seq=0, authority=Authority.USER_PIN,
                   operations=(DeltaOperation(op="supersede", target="t", kind="fact",
                                              payload_digest=DG, evidence=("e1",)),))
    out = d.to_dict()
    assert out["authority"] == "user_pin"
    validate(out, load_schema("state-delta/1"))
    assert StateDelta.from_dict(out) == d


def test_state_delta_rejects_empty_operations():
    # state-delta/1 requires minItems 1; the constructor must not emit a record
    # that from_dict would refuse.
    with pytest.raises(ValidationFailure):
        StateDelta(delta_id="d", branch="b", base_seq=0, authority=Authority.USER,
                   operations=())


def test_delta_rejects_bad_op_via_schema():
    d = StateDelta(delta_id="d", branch="b", base_seq=0, authority=Authority.USER,
                   operations=(DeltaOperation(op="add", target="t"),))
    out = d.to_dict()
    out["operations"][0]["op"] = "transmute"
    with pytest.raises(ValidationFailure):
        validate(out, load_schema("state-delta/1"))


def test_receipt_zero_llm_calls_by_construction():
    r = Receipt(receipt_id="r", correlation_id="c", input_digest=DG, output_digest=DG,
                tokens_before=TokenCount(10, True, "tokenizer"),
                tokens_after=TokenCount(5, True, "tokenizer"))
    out = r.to_dict()
    assert out["additional_llm_calls"] == 0
    validate(out, load_schema("receipt/2"))
    assert Receipt.from_dict(out) == r


def test_receipt_canonical_bytes_stable():
    r = Receipt(receipt_id="r", correlation_id="c", input_digest=DG, output_digest=DG,
                tokens_before=TokenCount(10, True, "tokenizer"),
                tokens_after=TokenCount(5, True, "tokenizer"),
                selected=("a", "b"), reason_codes=("ok",))
    assert canonical_dumps(r.to_dict()) == canonical_dumps(Receipt.from_dict(r.to_dict()).to_dict())


def test_auth_context_rights_and_permits():
    ac = AuthContext(principal="p", rights=frozenset({"read", "export"}), branch="b", epoch=3,
                     tenant="t", expires_seq=99)
    out = ac.to_dict()
    assert out["rights"] == ["export", "read"]  # sorted for canonical stability
    validate(out, load_schema("auth-context/1"))
    assert AuthContext.from_dict(out) == ac
    assert ac.permits("read") and not ac.permits("admin")


def test_authority_lattice_total_order():
    order = [Authority.SYSTEM, Authority.DEVELOPER, Authority.USER_PIN, Authority.USER,
             Authority.ASSISTANT, Authority.TOOL, Authority.OBSERVATION, Authority.OBSERVATION_UNTRUSTED]
    for higher, lower in zip(order, order[1:]):
        assert higher.dominates(lower)
        assert not lower.dominates(higher)
