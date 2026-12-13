"""WP-P1-06 tests: protocol v4 negotiation, mixed v3/v4 matrix, session ops.

Covers the four client/worker version combinations, the fixed v4 error
vocabulary (never echoing request content), v4 compress extensions, raw-JSON
lone-surrogate frame preservation, end-to-end ``delta_id`` idempotency,
opaque restore handles, wire-auth rejection and full session-op parity.
"""
from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from tameru.model.records import AuthContext
from tameru.model.validate import load_schema, validate
from tameru.protocol.schema import PROTOCOL_VERSION, ProtocolError
from tameru.protocol.v4 import (
    CAPABILITIES_SCHEMA,
    PROTOCOL_V4_VERSION,
    NegotiatedProtocol,
    capabilities_response,
    decode_raw_json_frame,
    encode_raw_json_frame,
    negotiate_protocol,
    validate_v4_request,
)
from tameru.protocol.worker import WorkerV3, WorkerV4
from tameru.runtime.session import (
    ContextSession,
    PolicySnapshot as RuntimePolicy,
)
from tameru.storage.memory import MemoryStore
from tameru.storage.port import STORAGE_RIGHTS
from support.auth import mint_auth


def _auth(principal: str = "alice") -> AuthContext:
    return mint_auth(principal, STORAGE_RIGHTS)


def _session(store: MemoryStore | None = None) -> ContextSession:
    return ContextSession(
        store if store is not None else MemoryStore(),
        _auth(),
        RuntimePolicy("extract", 200_000, 0),
    )


def _worker(
    session: ContextSession | None = None,
    auth: AuthContext | None = None,
    **kw: Any,
) -> WorkerV4:
    return WorkerV4(
        session if session is not None else _session(),
        auth if auth is not None else _auth(), **kw)


def _v4(op: str, req_id: int = 1, **fields: Any) -> dict[str, Any]:
    return {"id": req_id, "op": op, "protocol": PROTOCOL_V4_VERSION, **fields}


def _ingest_req(delta_id: str = "d1", text: str = "hello", **kw: Any) -> dict[str, Any]:
    return _v4("ingest", delta_id=delta_id, text=text,
               **{"kind": "task", **kw})


PLAN_V3 = {
    "op": "plan", "protocol": 3, "event": "trigger", "host_mode": "prune",
    "prompt_tokens": 1000, "trigger_tokens": 500, "items": [],
    "cache": {"warm": False, "n_eff": 1.0}, "policy": {},
}

COMPRESS_V3 = {
    "op": "compress", "text": "alpha\nbeta\ngamma\n" * 60, "query": "beta",
    "mode": "fixed", "budget_ratio": 0.4,
}


# ------------------------------------------------------- version matrix


def test_v4_client_v4_worker_negotiates_and_runs() -> None:
    w = _worker()
    neg = negotiate_protocol(w.handle_request)
    assert neg.version == PROTOCOL_V4_VERSION
    assert neg.capabilities is not None
    assert neg.capabilities["schema"] == CAPABILITIES_SCHEMA
    assert PROTOCOL_V4_VERSION in neg.capabilities["protocol_versions"]

    r = w.handle_request(_ingest_req("d1", "ship it"))
    assert r["ok"] is True and r["committed"] is True and r["revision"] == 1
    assert isinstance(r["handle"], str) and r["handle"].startswith("v4h1.")
    assert r["idempotent_replay"] is False


def test_v4_client_v3_worker_falls_back_cleanly() -> None:
    w3 = WorkerV3()
    neg = negotiate_protocol(w3.handle_request)
    assert neg == NegotiatedProtocol(version=3, capabilities=None)
    # after fallback the client speaks plain v3 and succeeds
    r = w3.handle_request(COMPRESS_V3)
    assert r["ok"] is True and r["result_schema"] == 5
    r = w3.handle_request(PLAN_V3)
    assert r["ok"] is True and r["acted"] in (True, False)


def test_v3_client_v4_worker_is_byte_identical_to_v3() -> None:
    w3, w4 = WorkerV3(), _worker()
    for req in (COMPRESS_V3, {**COMPRESS_V3, "id": 7}, PLAN_V3):
        assert w4.handle_request(req) == w3.handle_request(req)
    s3, s4 = w3.handle_request({"op": "stats", "protocol": 3}), \
        w4.handle_request({"op": "stats", "protocol": 3})
    assert s4 == s3


def test_v3_client_v3_worker_baseline() -> None:
    w3 = WorkerV3()
    assert w3.handle_request(COMPRESS_V3)["ok"] is True
    assert w3.handle_request(PLAN_V3)["ok"] is True
    assert w3.handle_request({"op": "stats", "protocol": 3})["ok"] is True


# ------------------------------------------------------------ error codes


def test_unknown_op_and_unknown_field_fixed_codes() -> None:
    w = _worker()
    assert w.handle_request(_v4("teleport"))["error"] == "unknown_kind"
    assert w.handle_request(
        _v4("ingest", delta_id="d", text="t", surprise=1))["error"] \
        == "unknown_field"
    assert w.handle_request(
        {"op": "capabilities", "protocol": 4, "extra": 1})["error"] \
        == "unknown_field"
    assert w.handle_request({"op": "ingest"})["error"] == "unsupported_protocol"
    assert w.handle_request([1, 2, 3])["error"] == "bad_request"


def test_error_replies_never_echo_request_content() -> None:
    marker = "CANARY-9f3a1c"
    w = _worker()
    cases = [
        _v4("ingest", delta_id="d", text=marker, evil=marker),
        _v4("ingest", delta_id=marker * 20, text="t"),
        {"op": marker, "protocol": 4},
        _v4("restore", handle="forged." + marker),
    ]
    for req in cases:
        reply = w.handle_request(req)
        assert reply["ok"] is False
        assert set(reply) == {"id", "ok", "error"}
        assert marker not in json.dumps(reply)
        assert reply["error"] in {
            "unknown_kind", "unknown_field", "unsupported_protocol",
            "invalid_request", "invalid_idempotency_key",
            "invalid_opaque_handle", "invalid_auth_context",
        }


def test_v4_validator_direct() -> None:
    with pytest.raises(ProtocolError) as e:
        validate_v4_request([1])
    assert e.value.code == "invalid_request"
    with pytest.raises(ProtocolError) as e:
        validate_v4_request(_v4("bogus"))
    assert e.value.code == "unknown_kind"
    # plan/stats validate through the v3 rules inside v4 too
    got = validate_v4_request(PLAN_V3)
    assert got["op"] == "plan" and got["params"]["plan_input"] is not None
    got = validate_v4_request({"op": "stats", "protocol": 3})
    assert got["op"] == "stats"
    # a v4-only op without protocol:4 is unsupported
    with pytest.raises(ProtocolError) as e:
        validate_v4_request({"op": "receipts"})
    assert e.value.code == "unsupported_protocol"


# ------------------------------------------------------- v4 compress fields


def test_v4_compress_extensions() -> None:
    w = _worker()
    r = w.handle_request(_v4(
        "compress", text="keep\n" + "noise\n" * 80, query="keep",
        pinned_lines=["keep"], protected_errors=["ERROR 500"],
        delta_id="c1", correlation_id="corr-1"))
    assert r["ok"] is True
    assert r["delta_id"] == "c1" and r["correlation_id"] == "corr-1"


def test_v4_compress_field_bounds() -> None:
    w = _worker()
    base = {"op": "compress", "protocol": 4, "text": "t\n" * 40}
    for field, code in [
        ({"pinned_lines": "not-a-list"}, "invalid_pinned_lines"),
        ({"pinned_lines": ["x"] * 257}, "invalid_pinned_lines"),
        ({"pinned_lines": [""]}, "invalid_pinned_lines"),
        ({"protected_errors": [3]}, "invalid_protected_errors"),
        ({"protected_errors": ["x"] * 257}, "invalid_protected_errors"),
        ({"delta_id": "x" * 129}, "invalid_idempotency_key"),
        ({"correlation_id": 5}, "invalid_idempotency_key"),
        ({"auth_context": 5}, "invalid_auth_context"),
    ]:
        reply = w.handle_request({**base, **field})
        assert reply["ok"] is False and reply["error"] == code, field
    # v4 fields on a non-v4 compress declaration fail closed
    reply = w.handle_request(
        {"op": "compress", "protocol": 3, "text": "t", "pinned_lines": ["x"]})
    assert reply["error"] == "unsupported_protocol"


# --------------------------------------------------------- raw JSON frames


def test_raw_json_frame_preserves_lone_surrogates() -> None:
    frame = encode_raw_json_frame(
        {"op": "ingest", "protocol": 4, "delta_id": "surr", "text": "bad\ud800char"})
    assert b"\\ud800" in frame          # escape survives as ASCII bytes
    assert b"\xed\xa0\x80" not in frame  # never raw WTF-8 bytes
    decoded = decode_raw_json_frame(frame)
    assert decoded["text"] == "bad\ud800char"   # no U+FFFD replacement
    assert "\ufffd" not in decoded["text"]
    assert encode_raw_json_frame(decoded) == frame  # byte-exact round trip


def test_raw_json_frame_rejects_malformed() -> None:
    for bad in (b"", b"not json", b'{"a":1}\n{"b":2}', b'{"a":NaN}',
                b"\xff\xfe{}"):
        with pytest.raises(ProtocolError) as e:
            decode_raw_json_frame(bad)
        assert e.value.code == "raw_json_invalid"


def test_handle_raw_frame_round_trip_with_surrogate() -> None:
    w = _worker()
    frame = encode_raw_json_frame(_ingest_req("surv", "clean\ud800text"))
    reply = decode_raw_json_frame(w.handle_raw_frame(frame))
    assert reply["ok"] is True and reply["committed"] is True
    # malformed frames get a closed error reply, never an exception
    bad = decode_raw_json_frame(w.handle_raw_frame(b"garbage"))
    assert bad == {"id": None, "ok": False, "error": "raw_json_invalid"}


# ------------------------------------------------------------- idempotency


def test_end_to_end_idempotency_over_raw_frames() -> None:
    w = _worker()
    req = _ingest_req("dup-1", "same payload")
    r1 = decode_raw_json_frame(w.handle_raw_frame(encode_raw_json_frame(req)))
    r2 = decode_raw_json_frame(w.handle_raw_frame(encode_raw_json_frame(req)))
    assert r1["committed"] is True and r1["idempotent_replay"] is False
    assert r2["committed"] is True and r2["idempotent_replay"] is True
    assert r1["revision"] == r2["revision"] == 1
    assert r1["state_digest"] == r2["state_digest"]
    # and the state really did not duplicate the record
    state = decode_raw_json_frame(w.handle_raw_frame(
        encode_raw_json_frame(_v4("session_state"))))["state"]
    assert len(state["records"]) == 1


# ------------------------------------------------------------- auth discipline


def test_wire_auth_context_rejected_by_default() -> None:
    w = _worker()
    valid_auth = _auth("mallory").to_dict()
    for bad in (valid_auth, {"not": "auth"}, 42):
        reply = w.handle_request(_ingest_req("a1", "t", auth_context=bad))
        assert reply["ok"] is False and reply["error"] == "invalid_auth_context"


def test_wire_auth_context_accepted_in_trusted_mode() -> None:
    session = _session()
    bob = _auth("bob")
    w = WorkerV4(session, _auth(), trust_wire_auth=True)
    reply = w.handle_request(_ingest_req(
        "b1", "trusted write", auth_context=bob.to_dict()))
    assert reply["ok"] is True and reply["committed"] is True
    # malformed auth_context still fails closed even in trusted mode
    reply = w.handle_request(_ingest_req(
        "b2", "bad auth", auth_context={"bogus": True}))
    assert reply["error"] == "invalid_auth_context"


# ------------------------------------------------------- opaque restore handles


def test_restore_via_opaque_handle_and_tamper() -> None:
    w = _worker()
    ing = w.handle_request(_ingest_req("r1", "restore me please"))
    handle = ing["handle"]
    r = w.handle_request(_v4("restore", handle=handle))
    assert r["ok"] is True
    assert base64.b64decode(r["data_b64"]) == b"restore me please"
    assert r["lines"] and r["lines"][0]["authority"] in (
        "observation", "observation_untrusted")
    # tampered handle → fixed error, never content
    forged = handle[:-2] + ("AA" if not handle.endswith("AA") else "BB")
    assert w.handle_request(_v4("restore", handle=forged))[
        "error"] == "invalid_opaque_handle"
    assert w.handle_request(_v4("restore", handle="not-a-handle"))[
        "error"] == "invalid_opaque_handle"
    # a handle minted by a different worker/session does not resolve here
    other = _worker()
    other_ing = other.handle_request(_ingest_req("r1", "restore me please"))
    assert w.handle_request(_v4("restore", handle=other_ing["handle"]))[
        "error"] == "invalid_opaque_handle"
    # raw ref_id path still works and stays auth-scoped
    export = w.handle_request(_v4("export_manifest"))
    ref = export["bundle"]["refs"][0]["ref_id"]
    assert w.handle_request(_v4("restore", ref_id=ref))["ok"] is True


def test_restore_requires_exactly_one_locator() -> None:
    w = _worker()
    assert w.handle_request(_v4("restore"))["error"] == "invalid_request"
    assert w.handle_request(
        _v4("restore", handle="h", ref_id="r"))["error"] == "invalid_request"


# ------------------------------------------------------------- full parity


def test_full_session_op_parity() -> None:
    store = MemoryStore()
    w = _worker(session=ContextSession(
        store, _auth(), RuntimePolicy("extract", 200_000, 0)))
    w.handle_request(_ingest_req("i1", "first fact"))
    w.handle_request(_ingest_req("i2", "second fact"))
    step = w.handle_request(_v4("step", event_kind="turn"))
    assert step["ok"] is True and "revision" in step
    state = w.handle_request(_v4("session_state"))
    assert state["ok"] is True
    assert state["state"]["revision"] >= 2
    assert len(state["state"]["records"]) >= 2
    receipts = w.handle_request(_v4("receipts"))
    assert receipts["ok"] is True and len(receipts["receipts"]) >= 3
    export = w.handle_request(_v4("export_manifest"))
    assert export["ok"] is True and export["bundle"]["manifest"][
        "schema"] == "tameru.context-manifest/1"
    assert all(r["kind"] != "permission_ref" for r in export["bundle"]["records"])

    # a fresh session on the same store cannot claim the committed head —
    # the fenced commit refuses it as stale_parent (fail closed, receipted)
    session2 = ContextSession(store, _auth(), RuntimePolicy("extract", 200_000, 0))
    w2 = WorkerV4(session2, _auth())
    stale = w2.handle_request(_v4("import_manifest", bundle=export["bundle"]))
    assert stale["ok"] is True and stale["committed"] is False
    assert stale["reject_reason"] == "stale_parent"

    # the exporting session itself imports the bundle (the P1-05 semantic)
    imp = w.handle_request(_v4("import_manifest", bundle=export["bundle"]))
    assert imp["ok"] is True and imp["committed"] is True
    st = w.handle_request(_v4("session_state"))
    imported = [r for r in st["state"]["records"]
                if r["authority"] == "observation_untrusted"]
    assert imported, "imported records must arrive downgraded"
    # replay of the same manifest is refused
    replay = w.handle_request(_v4("import_manifest", bundle=export["bundle"]))
    assert replay["committed"] is False
    assert replay["reject_reason"] == "manifest_replay"


def test_session_ops_reject_unknown_fields() -> None:
    w = _worker()
    for op in ("session_state", "receipts", "export_manifest"):
        assert w.handle_request(_v4(op, bogus=1))["error"] == "unknown_field"
    assert w.handle_request(_v4(
        "import_manifest", bundle={}, extra=1))["error"] == "unknown_field"
    assert w.handle_request(_v4(
        "import_manifest", bundle="not-a-dict"))["error"] == "invalid_request"


def test_capabilities_response_schema_valid() -> None:
    body = capabilities_response()
    validate(body, load_schema("capabilities/1"))
    assert body["supports_raw_json_surrogates"] is True
    assert body["supports_idempotency"] is True
    assert PROTOCOL_VERSION in body["protocol_versions"]
    assert PROTOCOL_V4_VERSION in body["protocol_versions"]
    assert "ingest" in body["supported_ops"] and "capabilities" in body["supported_ops"]


def test_domain_reject_is_a_decision_not_a_protocol_error() -> None:
    """A wire-valid request the session refuses comes back as a committed=False
    decision (ok=True), distinct from a protocol-level error reply."""
    w = _worker()
    reply = w.handle_request(_ingest_req("bad-kind", "x", kind="not_a_kind"))
    assert reply["ok"] is True and reply["committed"] is False
    assert reply["reject_reason"] == "unknown_kind"
    assert reply["security_reject"] is False
