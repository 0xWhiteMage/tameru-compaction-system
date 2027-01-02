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

from tameru.foundation.canonical_json import canonical_bytes
from tameru.foundation.digest import sha256_canonical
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
        session_id="sess-v4",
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


def test_v4_pin_lines_bounded_by_engine_pattern_limit() -> None:
    w = _worker()
    base = {"op": "compress", "protocol": 4, "text": "t\n" * 40}
    # pins compile as escaped literals bounded at 200 chars: a line whose
    # ESCAPED form exceeds that must be rejected on the wire instead of
    # being accepted and then failing open as unsafe_pin_patterns
    over = "." * 195   # 195 raw chars, 390 escaped
    for field, code in [
        ({"pinned_lines": [over]}, "invalid_pinned_lines"),
        ({"protected_errors": [over]}, "invalid_protected_errors"),
        ({"pinned_lines": ["x" * 4097]}, "invalid_pinned_lines"),
    ]:
        reply = w.handle_request({**base, **field})
        assert reply["ok"] is False and reply["error"] == code, field
    # boundary: 100 escaped pairs land exactly on the bound and pass
    ok = w.handle_request({**base, "pinned_lines": ["." * 100]})
    assert ok["ok"] is True


def test_v4_compress_rejects_overlong_escaped_pin_literal() -> None:
    """Legacy parity: a raw ``{"literal": ...}`` inside the 200-char cap
    may escape past the engine's compiled-pattern bound — v2/v3 requests
    fail OPEN (``unsafe_pin_patterns``, input unchanged) while the
    stricter v4 envelope refuses the same pin as ``bad_pin_patterns``."""
    literal = {"literal": "." * 101}  # 101 raw chars → 202 escaped
    text = "noise line\n" * 200
    v3_req = {"id": 1, "op": "compress", "text": text,
              "query": "noise", "pin_patterns": [literal]}
    for w in (WorkerV3(), _worker()):
        r = w.handle_request(v3_req)
        assert r["ok"] is True and r["fail_open"] is True, r
        assert r["text"] == text
        assert "unsafe_pin_patterns" in r["reasons"]
    r4 = _worker().handle_request(_v4(
        "compress", text=text, query="noise", pin_patterns=[literal]))
    assert r4["ok"] is False and r4["error"] == "bad_pin_patterns"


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
        store, _auth(), RuntimePolicy("extract", 200_000, 0),
        session_id="sess-v4-parity"))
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

    # a fresh pristine session on the same store now meets the moved
    # head: the exported checkpoint is no longer the branch head, so the
    # fenced commit still refuses it as stale_parent (fail closed,
    # receipted) — a pristine receiver whose head DOES still match the
    # manifest completes the import through the public API instead.
    session2 = ContextSession(
        store, _auth(), RuntimePolicy("extract", 200_000, 0),
        session_id="sess-v4-parity-2")
    w2 = WorkerV4(session2, _auth())
    stale = w2.handle_request(_v4("import_manifest", bundle=export["bundle"]))
    assert stale["ok"] is True and stale["committed"] is False
    assert stale["reject_reason"] == "stale_parent"


def test_ingest_reply_withholds_projection_without_read() -> None:
    """Commit rights alone must not serve session content: a caller with
    ``blob_write``/``commit`` but no ``read`` gets the honest committed
    decision with the projection withheld — and a read-capable caller on
    the same session still receives it."""
    session = _session()
    w_full = _worker(session=session)
    w_writer = _worker(session=session, auth=mint_auth(
        "bob", STORAGE_RIGHTS - {"read"}))
    seeded = w_full.handle_request(_ingest_req("d1", "seed fact"))
    assert "projection" in seeded
    reply = w_writer.handle_request(_ingest_req("d2", "writer fact"))
    assert reply["ok"] is True and reply["committed"] is True
    assert reply["revision"] == seeded["revision"] + 1
    assert "projection" not in reply
    control = w_full.handle_request(_ingest_req("d3", "read fact"))
    assert control["committed"] is True and "projection" in control


def _refs_free(bundle: dict[str, Any]) -> dict[str, Any]:
    """Drop blob refs and re-seal integrity — a no-read caller never
    reaches ``read_range``, so the import commit path stays reachable."""
    bundle["refs"] = []
    bundle["integrity_digest"] = sha256_canonical({
        "manifest": bundle["manifest"],
        "records": bundle["records"],
        "refs": bundle["refs"],
        "lineage": bundle["lineage"],
        "parents": bundle["parents"],
        "workspace_fingerprint": bundle["workspace_fingerprint"],
        "source_tenant": bundle["source_tenant"],
        "source_branch": bundle["source_branch"],
    })
    return bundle


def test_import_reply_withholds_projection_without_read() -> None:
    """Same gate on the import path: a refs-free bundle lets a no-read
    caller reach the commit (``read_range`` is never called), but the
    decision reply still withholds the projection; a read-capable import
    of a fresh bundle receives it."""
    session = _session()
    w_full = _worker(session=session)
    w_writer = _worker(session=session, auth=mint_auth(
        "bob", STORAGE_RIGHTS - {"read"}))
    w_full.handle_request(_ingest_req("i1", "seed fact"))
    bundle = _refs_free(
        w_full.handle_request(_v4("export_manifest"))["bundle"])
    imp = w_writer.handle_request(_v4("import_manifest", bundle=bundle))
    assert imp["ok"] is True and imp["committed"] is True
    assert "projection" not in imp
    # positive control: the post-import export carries a new manifest_id,
    # so a read-capable import commits and serves the projection
    bundle2 = _refs_free(
        w_full.handle_request(_v4("export_manifest"))["bundle"])
    imp2 = w_full.handle_request(_v4("import_manifest", bundle=bundle2))
    assert imp2["committed"] is True and "projection" in imp2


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


# ------------------------------------------------- identity-field hygiene


def test_identity_fields_reject_lone_surrogates() -> None:
    """Lone surrogates in CONTROL identities are rejected, never
    U+FFFD-collapsed: two distinct wire ids must not merge into one."""
    w = _worker()
    surr = "ev\ud800il"
    cases = [
        (_ingest_req("d1", "t", event_id=surr), "invalid_request"),
        (_v4("ingest", delta_id=surr, text="t"), "invalid_idempotency_key"),
        (_ingest_req("d1", "t", correlation_id=surr),
         "invalid_idempotency_key"),
        (_ingest_req("d1", "t", role=surr), "invalid_request"),
        (_ingest_req("d1", "t", kind=surr), "invalid_request"),
        (_ingest_req("d1", "t", record_id=surr), "invalid_request"),
        (_ingest_req("d1", "t", evidence_refs=[surr]), "invalid_request"),
        (_v4("step", event_kind=surr), "invalid_request"),
        (_v4("step", cache_state=surr), "invalid_request"),
        (_v4("step", correlation_id=surr), "invalid_idempotency_key"),
        (_v4("session_state", correlation_id=surr), "invalid_idempotency_key"),
        (_v4("receipts", correlation_id=surr), "invalid_idempotency_key"),
    ]
    for req, code in cases:
        reply = w.handle_request(req)
        assert reply["ok"] is False and reply["error"] == code, (req, reply)


def test_surrogate_identities_never_collapse() -> None:
    """Regression: pre-fix, ``a\\ud800`` and ``a\\ud801`` delta_ids both
    cleaned to ``a\\ufffd`` — the second request would have replayed the
    first. Now both are refused before any state is touched."""
    w = _worker()
    for did in ("a\ud800", "a\ud801"):
        reply = w.handle_request(_ingest_req(did, "payload"))
        assert reply["ok"] is False
        assert reply["error"] == "invalid_idempotency_key"
    state = w.handle_request(_v4("session_state"))
    assert state["state"]["records"] == []


def test_payload_text_keeps_explicit_fffd_replacement() -> None:
    """Payload is content, not identity: the v3 U+FFFD rule still applies
    and the ingest commits normally."""
    w = _worker()
    reply = w.handle_request(_ingest_req("p1", "bad\ud800char"))
    assert reply["ok"] is True and reply["committed"] is True


def test_wire_surrogate_payload_stores_fffd_bytes() -> None:
    """The wire contract normalises lone surrogates to U+FFFD before the
    session sees them: the stored blob is the replacement character's
    UTF-8, and restore returns exactly those bytes. The in-process
    ``surrogatepass`` storage path is a host-side affordance only."""
    w = _worker()
    reply = w.handle_request(_ingest_req("p2", "bad\ud800char"))
    assert reply["ok"] is True and reply["committed"] is True
    r = w.handle_request(_v4("restore", handle=reply["handle"]))
    assert r["ok"] is True
    assert base64.b64decode(r["data_b64"]) == "bad\ufffdchar".encode("utf-8")


# ------------------------------------------------------------- wire bounds


def test_raw_frame_size_and_depth_bounds() -> None:
    oversized = (b'{"op":"ingest","protocol":4,"delta_id":"d","text":"'
                 + b"x" * (2 * 1024 * 1024) + b'"}')
    with pytest.raises(ProtocolError) as e:
        decode_raw_json_frame(oversized)
    assert e.value.code == "raw_json_invalid"
    deep = b"[" * 65 + b"1" + b"]" * 65
    with pytest.raises(ProtocolError) as e:
        decode_raw_json_frame(deep)
    assert e.value.code == "raw_json_invalid"
    # boundary: depth exactly at the cap still parses
    edge = b"[" * 64 + b"1" + b"]" * 64
    assert decode_raw_json_frame(edge) is not None
    # and the worker surfaces the same closed code over the wire
    w = _worker()
    reply = decode_raw_json_frame(w.handle_raw_frame(oversized))
    assert reply == {"id": None, "ok": False, "error": "raw_json_invalid"}


def test_text_payload_size_bounds() -> None:
    w = _worker()
    over = "x" * (1_048_577)
    for req in (
        _ingest_req("big", over),
        _v4("step", original_input=over),
        _v4("step", query=over),
    ):
        reply = w.handle_request(req)
        assert reply["ok"] is False and reply["error"] == "invalid_request"
    # at the cap the validator accepts; downstream decides the outcome
    edge = w.handle_request(_ingest_req("edge", "x" * 1_048_576))
    assert edge.get("error") != "invalid_request"


def test_import_bundle_structural_bounds() -> None:
    w = _worker()
    too_many_records = {"records": [{}] * 1025, "refs": []}
    assert w.handle_request(
        _v4("import_manifest", bundle=too_many_records))["error"] \
        == "invalid_request"
    too_many_refs = {"records": [], "refs": [{}] * 4097}
    assert w.handle_request(
        _v4("import_manifest", bundle=too_many_refs))["error"] \
        == "invalid_request"
    # boundary sizes pass wire validation; the session then answers with a
    # domain decision, not a protocol error
    edge = {"records": [{}] * 1024, "refs": [{}] * 4096}
    reply = w.handle_request(_v4("import_manifest", bundle=edge))
    assert reply["ok"] is True and reply["committed"] is False


def test_export_manifest_enforces_import_size_contract() -> None:
    """One size contract: export never returns a successful bundle the
    import validator would reject — record and ref caps fail closed."""
    from types import SimpleNamespace

    from tameru.storage.port import ScopeKey

    class _StubSession:
        scope = ScopeKey(tenant=None, branch="main", session="s")

        def __init__(self, bundle: dict[str, Any]) -> None:
            self._bundle = bundle

        def state(self) -> Any:
            return SimpleNamespace(branch="main")

        def export_manifest(self, auth: AuthContext) -> dict[str, Any]:
            return self._bundle

    def _export(bundle: dict[str, Any]) -> dict[str, Any]:
        return WorkerV4(_StubSession(bundle), _auth()).handle_request(
            _v4("export_manifest", 9))

    base = {"manifest": {}, "records": [], "refs": []}
    for records, refs in ((1025, 0), (0, 4097)):
        reply = _export({**base, "records": [{}] * records,
                         "refs": [{}] * refs})
        assert reply["ok"] is False and reply["error"] == "manifest_too_large"
    # at the caps the bundle round-trips the worker untouched
    ok = _export({**base, "records": [{}] * 1024, "refs": [{}] * 4096})
    assert ok["ok"] is True and ok["id"] == 9
    assert len(ok["bundle"]["records"]) == 1024


def test_export_manifest_real_session_over_record_cap() -> None:
    """End-to-end: a session whose export exceeds the record cap gets an
    honest error, not a successful-but-unimportable bundle."""
    from dataclasses import replace

    from tameru.intent.state import IntentRecord

    session = _session()
    records = tuple(
        IntentRecord(
            record_id=f"bulk-{i}", kind="task", status="active",
            authority="user", payload_digest=f"{i:064x}",
            valid_from_revision=1, branch="main", provenance="host")
        for i in range(1025))
    session._state = replace(  # type: ignore[attr-defined]
        session._state, records=session._state.records + records)
    reply = _worker(session=session).handle_request(_v4("export_manifest"))
    assert reply["ok"] is False and reply["error"] == "manifest_too_large"


def test_oversized_reply_fails_closed_reply_too_large() -> None:
    """A successful reply that would exceed the decoder's frame cap is
    never emitted: ``handle_raw_frame`` swaps it for an honest
    ``reply_too_large`` error frame the decoder accepts."""
    from types import SimpleNamespace

    from tameru.storage.port import ScopeKey

    class _StubSession:
        scope = ScopeKey(tenant=None, branch="main", session="s")

        def state(self) -> Any:
            return SimpleNamespace(branch="main")

        def export_manifest(self, auth: AuthContext) -> dict[str, Any]:
            # under the record/ref caps but far over the 2 MiB frame cap —
            # the count contract alone cannot bound reply bytes
            return {"manifest": {}, "refs": [],
                    "records": [{"payload_digest": "x" * 3_000_000}]}

    worker = WorkerV4(_StubSession(), _auth())
    raw = worker.handle_raw_frame(
        encode_raw_json_frame(_v4("export_manifest", "big-1")))
    reply = decode_raw_json_frame(raw)  # must itself stay decodable
    assert reply["ok"] is False
    assert reply["error"] == "reply_too_large"
    assert reply["id"] == "big-1"


def test_import_expected_workspace_is_not_a_wire_field() -> None:
    """Workspace validation is receiver-bound: the caller cannot assert an
    expectation, so the field left the wire contract entirely."""
    w = _worker()
    reply = w.handle_request(_v4(
        "import_manifest", bundle={}, expected_workspace="ws-a"))
    assert reply["error"] == "unknown_field"


# ------------------------------------------------------ protected reads


def test_read_ops_require_current_rights_scope_and_revocation() -> None:
    store = MemoryStore()
    session = _session(store=store)
    w = _worker(session=session)
    # positive: full rights read everything
    for op in ("session_state", "receipts", "projection"):
        assert w.handle_request(_v4(op))["ok"] is True, op

    no_read = mint_auth(
        "alice", [r for r in STORAGE_RIGHTS if r != "read"])
    w_nr = WorkerV4(session, no_read)
    for op in ("session_state", "projection"):
        assert w_nr.handle_request(_v4(op))["error"] == "unauthorised", op
    # receipts is journal-tier: still served without "read"
    assert w_nr.handle_request(_v4("receipts"))["ok"] is True

    no_journal = mint_auth(
        "alice", [r for r in STORAGE_RIGHTS if r != "journal"])
    w_nj = WorkerV4(session, no_journal)
    assert w_nj.handle_request(_v4("receipts"))["error"] == "unauthorised"
    assert w_nj.handle_request(_v4("session_state"))["ok"] is True

    # a revoked principal loses every protected read immediately
    store.revoke_principal("alice")
    for op in ("session_state", "receipts", "projection"):
        assert w.handle_request(_v4(op))["error"] == "unauthorised", op
    store._revoked_principals.discard("alice")  # restore for next cases

    # foreign scope: an auth minted for another tenant/branch cannot read
    foreign = mint_auth("alice", STORAGE_RIGHTS, tenant="t2")
    w_f = WorkerV4(session, foreign)
    assert w_f.handle_request(_v4("session_state"))["error"] == "unauthorised"
    foreign_b = mint_auth("alice", STORAGE_RIGHTS, branch="dev")
    w_fb = WorkerV4(session, foreign_b)
    assert w_fb.handle_request(_v4("receipts"))["error"] == "unauthorised"

    # epoch revocation: the store's own fencing reaches the read path
    scope_id = canonical_bytes([None, "main"]).decode("utf-8")
    store.revoke_epoch(scope_id, 2)
    assert w.handle_request(_v4("session_state"))["error"] == "unauthorised"
    assert w.handle_request(_v4("projection"))["error"] == "unauthorised"


def test_read_ops_honour_trusted_wire_auth() -> None:
    """In trusted-forwarding mode the per-request auth_context is the
    authority — a wire auth without the right is denied even though the
    worker credential holds it."""
    session = _session()
    w = WorkerV4(session, _auth(), trust_wire_auth=True)
    bob_full = mint_auth("bob", STORAGE_RIGHTS).to_dict()
    assert w.handle_request(
        _v4("session_state", auth_context=bob_full))["ok"] is True
    bob_no_read = mint_auth(
        "bob", [r for r in STORAGE_RIGHTS if r != "read"]).to_dict()
    assert w.handle_request(
        _v4("session_state", auth_context=bob_no_read))[
        "error"] == "unauthorised"
    # and without trusted-forwarding mode the same field fails closed
    w_closed = WorkerV4(session, _auth())
    assert w_closed.handle_request(
        _v4("session_state", auth_context=bob_full))[
        "error"] == "invalid_auth_context"


# ------------------------------------------------------------- projection


def test_step_reply_serves_rendered_projection() -> None:
    w = _worker()
    w.handle_request(_ingest_req("s1", "seed fact"))
    original = "KEEP-THIS unique anchor\n" + "filler noise line\n" * 300
    reply = w.handle_request(_v4(
        "step", event_kind="turn", lossy_compress=True,
        original_input=original, query="filler"))
    assert reply["ok"] is True
    proj = reply["projection"]
    # the step's rendered result — including the transient compacted
    # input — is served, and its digest is the receipt's output digest
    assert proj["digest"] == reply["state_digest"]
    joined = "\n".join(
        p["text"] or "" for m in proj["messages"] for p in m["parts"])
    assert "KEEP-THIS" in joined
    assert original not in joined


def test_projection_op_serves_committed_context() -> None:
    from tameru.model.authority import Authority
    from tameru.runtime.session import TrustedIngestMeta

    session = _session()
    # USER-authority ingest: representable on the provider wire — the
    # default OBSERVATION source lands as standalone untrusted tool
    # output, which the projection honestly omits (no tool pairing).
    w = _worker(session=session, trusted_meta=TrustedIngestMeta(
        source_authority=Authority.USER, branch="main"))
    w.handle_request(_ingest_req("p1", "a fact to project"))
    step = w.handle_request(_v4("step", event_kind="turn"))
    assert step["ok"] is True
    reply = w.handle_request(_v4("projection"))
    assert reply["ok"] is True
    proj = reply["projection"]
    assert proj["truncated"] is False
    assert proj["digest"] == session.render_committed().digest
    assert proj["messages"], "committed state renders at least one message"
    doc = proj["messages"][0]
    assert isinstance(doc["role"], str) and doc["role"]
    assert all("kind" in p and "text" in p for p in doc["parts"])
    # a rejected op leaves the committed projection untouched
    bad = w.handle_request(_ingest_req("bad", "x", kind="not_a_kind"))
    assert bad["committed"] is False
    again = w.handle_request(_v4("projection"))
    assert again["projection"]["digest"] == proj["digest"]


def test_projection_op_is_bounded() -> None:
    """The wire form caps messages and text; ``truncated`` marks an
    incomplete prefix while ``digest`` still names the full projection."""
    session = _session()
    w = _worker(session=session)
    for i in range(3):
        w.handle_request(_ingest_req(f"b{i}", f"fact number {i} " + "x" * 100))
    reply = w.handle_request(_v4("projection"))
    proj = reply["projection"]
    assert proj["truncated"] is False
    total = sum(
        len(p["text"] or "")
        for m in proj["messages"] for p in m["parts"])
    assert total <= 1_048_576
    assert len(proj["messages"]) <= 1024


def test_projection_reply_frame_survives_escape_expansion() -> None:
    """``ensure_ascii`` expands one char to a 12-byte surrogate pair, so a
    char-capped reply can still overflow the frame codec. The reply is
    bounded in wire bytes: the frame must decode and ``truncated`` marks
    the cut prefix."""
    from tameru.model.authority import Authority
    from tameru.runtime.session import TrustedIngestMeta

    # USER-authority ingest: OBSERVATION content is honestly omitted from
    # the provider projection, leaving nothing to bound here. v2 caps
    # ingest payloads, so the oversized history entry is placed directly.
    from tameru.transcript.envelope import Message, Part

    session = _session()
    w = _worker(session=session, trusted_meta=TrustedIngestMeta(
        source_authority=Authority.USER, branch="main"))
    w.handle_request(_ingest_req("d1", "hello"))
    # ~2.4 MB of escaped wire bytes from 400K chars — over the frame cap
    session._recent_messages.append(  # type: ignore[attr-defined]
        Message("user", (Part.text_part(
            "€" * 400_000, provenance="user_authored",
            authority="user"),)))
    reply_raw = w.handle_raw_frame(encode_raw_json_frame(_v4("projection", 2)))
    reply = decode_raw_json_frame(reply_raw)  # must not raise raw_json_invalid
    assert reply["ok"] is True
    assert reply["projection"]["truncated"] is True
    assert reply["projection"]["messages"]


def test_step_result_budgets_ahead_of_history_on_the_wire() -> None:
    """Raw-frame regression: history beyond the wire budget must not
    crowd out the transient compacted input — the step result is
    budgeted first, so the reply still carries it with ``truncated``
    honestly marking the cut history."""
    from tameru.model.authority import Authority
    from tameru.runtime.session import TrustedIngestMeta
    from tameru.transcript.envelope import Message, Part

    session = _session()
    w = _worker(session=session, trusted_meta=TrustedIngestMeta(
        source_authority=Authority.USER, branch="main"))
    w.handle_request(_ingest_req("d1", "hello"))
    # ~2.4 MB of escaped wire bytes — over the reply cap on its own
    session._recent_messages.append(  # type: ignore[attr-defined]
        Message("user", (Part.text_part(
            "€" * 400_000, provenance="user_authored",
            authority="user"),)))
    original = "KEEP-THIS unique anchor\n" + "filler noise line\n" * 300
    reply_raw = w.handle_raw_frame(encode_raw_json_frame(_v4(
        "step", 2, event_kind="turn", lossy_compress=True,
        original_input=original, query="filler")))
    reply = decode_raw_json_frame(reply_raw)
    assert reply["ok"] is True
    proj = reply["projection"]
    assert proj["truncated"] is True
    joined = "\n".join(
        p["text"] or "" for m in proj["messages"] for p in m["parts"])
    assert "KEEP-THIS" in joined
    assert original not in joined


def test_projection_dict_fails_open_when_step_result_cannot_fit() -> None:
    """A transient step result larger than every reply cap has no honest
    bounded form — ``_projection_dict`` declines so the worker can fail
    open instead of reporting success on history alone."""
    from tameru.projection import PrefixInputs, Projection, RenderTarget
    from tameru.protocol.worker import (
        _MAX_PROJECTION_TEXT_CHARS,
        _projection_dict,
    )
    from tameru.transcript.envelope import Message, Part

    target = RenderTarget(
        provider="prov-a", model="m", chat_template_id="t",
        tokenizer_id="tok")
    prefix = PrefixInputs(
        system_prompt="", tool_schemas=(),
        chat_template_id="t", tokenizer_id="tok")
    oversized = Message("user", (Part.text_part(
        "x" * (_MAX_PROJECTION_TEXT_CHARS + 1),
        provenance="user_authored", authority="user",
        wire_meta=(("tameru.step_result", "1"),)),))
    proj = Projection(
        messages=(oversized,), digest="ab" * 32, layout_map=(),
        prefix_inputs=prefix, target=target,
        checkpoint_id="cp", branch="main", consolidated_revision=0)
    assert _projection_dict(proj) is None


def test_step_reply_protects_notes_and_transient_over_history(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Tiny message cap: a step reply budgets REQUIRED messages first —
    the constraint's sparse note and the transient step result both
    survive while the redundant history-window copy is cut and
    ``truncated`` stays honest."""
    import tameru.protocol.worker as worker_mod
    from tameru.model.authority import Authority
    from tameru.runtime.session import TrustedIngestMeta

    monkeypatch.setattr(worker_mod, "_MAX_PROJECTION_MESSAGES", 2)
    session = _session()
    w = _worker(session=session, trusted_meta=TrustedIngestMeta(
        source_authority=Authority.USER, branch="main"))
    w.handle_request(_ingest_req(
        "d-constraint", "Never round 17.09 EUR.", kind="constraint"))
    original = "KEEP-THIS unique anchor\n" + "noise line\n" * 50
    reply_raw = w.handle_raw_frame(encode_raw_json_frame(_v4(
        "step", 2, event_kind="turn", lossy_compress=True,
        original_input=original, query="noise")))
    reply = decode_raw_json_frame(reply_raw)
    assert reply["ok"] is True
    proj = reply["projection"]
    assert proj["truncated"] is True
    # exactly the two required messages: transient result + sparse note
    assert len(proj["messages"]) == 2
    joined = "\n".join(
        p["text"] or "" for m in proj["messages"] for p in m["parts"])
    assert "Never round 17.09 EUR." in joined
    assert "KEEP-THIS" in joined
    assert original not in joined


def test_step_reply_refuses_when_required_cannot_fit(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """If the cap cannot hold the protected note AND the transient
    together, the step is refused BEFORE the original is pinned — no
    new ``_blob_refs``, storage stays neutral."""
    import tameru.protocol.worker as worker_mod
    from tameru.model.authority import Authority
    from tameru.runtime.session import TrustedIngestMeta

    monkeypatch.setattr(worker_mod, "_MAX_PROJECTION_MESSAGES", 1)
    session = _session()
    w = _worker(session=session, trusted_meta=TrustedIngestMeta(
        source_authority=Authority.USER, branch="main"))
    w.handle_request(_ingest_req(
        "d-constraint", "Never round 17.09 EUR.", kind="constraint"))
    pins_before = len(session._blob_refs)  # type: ignore[attr-defined]
    reply_raw = w.handle_raw_frame(encode_raw_json_frame(_v4(
        "step", 2, event_kind="turn", lossy_compress=True,
        original_input="compress me please", query="compress")))
    reply = decode_raw_json_frame(reply_raw)
    assert reply["ok"] is False
    assert reply["error"] == "projection_too_large"
    assert len(session._blob_refs) == pins_before  # type: ignore[attr-defined]


def test_rejected_step_leaves_no_hard_pin() -> None:
    """Raw-frame regression: a lossy step whose rendered result exceeds
    the reply budget fails with ``projection_too_large`` BEFORE the
    session pins the original or caches the projection — the rejection
    stays storage-neutral instead of leaking quota on every retry."""
    session = _session()
    w = _worker(session=session)
    pins_before = len(session._blob_refs)  # type: ignore[attr-defined]
    # 174K emoji escape to ~2.09 MB of ASCII wire bytes — inside the 2 MiB
    # request frame but over the projection reply cap; compression returns
    # them unchanged, so the transient step result alone cannot fit.
    original = "😀" * 174_000
    reply_raw = w.handle_raw_frame(encode_raw_json_frame(_v4(
        "step", 2, event_kind="turn", lossy_compress=True,
        original_input=original, query="filler")))
    reply = decode_raw_json_frame(reply_raw)
    assert reply["ok"] is False and reply["error"] == "projection_too_large"
    assert len(session._blob_refs) == pins_before  # type: ignore[attr-defined]


def test_step_reply_mints_opaque_handle_for_pinned_original() -> None:
    """A served lossy step returns an opaque restore handle over the
    pinned screened original — resolved by ``restore`` under the
    caller's own rights, never exposing the raw ref."""
    auth = mint_auth("alice", ("read", "blob_write", "restore"))
    w = _worker(auth=auth)
    original = "KEEP-THIS unique anchor\n" + "filler noise line\n" * 60
    reply_raw = w.handle_raw_frame(encode_raw_json_frame(_v4(
        "step", 2, event_kind="turn", lossy_compress=True,
        original_input=original, query="filler")))
    reply = decode_raw_json_frame(reply_raw)
    assert reply["ok"] is True
    handle = reply["handle"]
    assert isinstance(handle, str) and handle.startswith("v4h1.")
    restored = w.handle_request(_v4("restore", handle=handle))
    assert restored["ok"] is True
    assert b"KEEP-THIS" in base64.b64decode(restored["data_b64"])
    # journal-tier reads stay denied for this principal
    assert w.handle_request(_v4("receipts"))["error"] == "unauthorised"
    # a non-lossy step pins nothing → no handle
    plain_raw = w.handle_raw_frame(encode_raw_json_frame(_v4(
        "step", 3, event_kind="turn")))
    plain = decode_raw_json_frame(plain_raw)
    assert plain["ok"] is True and "handle" not in plain
    # a rejected step mints nothing either
    tiny = ContextSession(
        MemoryStore(), auth, RuntimePolicy("extract", 1, 0),
        session_id="sess-tiny")
    w_tiny = _worker(session=tiny, auth=auth)
    denied = w_tiny.handle_request(_v4(
        "step", event_kind="turn", lossy_compress=True,
        original_input="compress me", query="compress"))
    assert denied["ok"] is True and denied["reject_reason"] == "budget_exceeded"
    assert "handle" not in denied


# ------------------------------------------------------- negotiation schema


def test_negotiate_protocol_schema_validates_reply() -> None:
    w = _worker()
    neg = negotiate_protocol(w.handle_request)
    assert neg.version == PROTOCOL_V4_VERSION
    assert neg.capabilities is not None
    assert set(neg.capabilities) == {
        "schema", "protocol_versions", "supported_ops", "engine_version",
        "python_version", "unidata_version",
        "supports_raw_json_surrogates", "supports_idempotency"}

    good = capabilities_response()

    def send_reply(**over: Any) -> Any:
        def send(_payload: dict[str, Any]) -> dict[str, Any]:
            body = {"id": 1, "ok": True, **good, **over}
            return body
        return send

    # an extra field outside the closed schema fails negotiation
    with pytest.raises(ProtocolError) as e:
        negotiate_protocol(send_reply(surprise=1))
    assert e.value.code == "negotiation_failed"
    # a missing required field fails
    def send_missing(_payload: dict[str, Any]) -> dict[str, Any]:
        body = {k: v for k, v in good.items() if k != "supports_idempotency"}
        return {"id": 1, "ok": True, **body}
    with pytest.raises(ProtocolError) as e:
        negotiate_protocol(send_missing)
    assert e.value.code == "negotiation_failed"
    # wrong field types fail
    with pytest.raises(ProtocolError) as e:
        negotiate_protocol(send_reply(protocol_versions="4"))
    assert e.value.code == "negotiation_failed"
    with pytest.raises(ProtocolError) as e:
        negotiate_protocol(send_reply(supports_idempotency="yes"))
    assert e.value.code == "negotiation_failed"
    # a well-formed reply that does not offer v4 fails closed
    with pytest.raises(ProtocolError) as e:
        negotiate_protocol(send_reply(protocol_versions=[1, 2, 3]))
    assert e.value.code == "negotiation_failed"
    # a non-object reply fails closed
    with pytest.raises(ProtocolError) as e:
        negotiate_protocol(lambda _p: ["not", "a", "mapping"])
    assert e.value.code == "negotiation_failed"


def test_projection_reply_reports_omitted_count() -> None:
    """The wire projection carries the omission count — observation
    content with no wire form is counted, never silently dropped."""
    session = _session()
    w = _worker(session=session)  # default trusted_meta = OBSERVATION
    w.handle_request(_ingest_req("o1", "observation text"))
    reply = w.handle_request(_v4("projection"))
    assert reply["ok"] is True
    assert reply["projection"]["omitted"] == 1


def test_ingest_role_only_lowers_the_host_ceiling() -> None:
    """The wire ``role`` is a ceiling, never a grant: the effective source
    authority is the WEAKER of the host-minted ceiling and the role's own
    level. Under a USER ceiling a ``tool``-roled payload must not pose as
    a user instruction, and no role can exceed the ceiling."""
    from tameru.model.authority import Authority
    from tameru.runtime.session import TrustedIngestMeta

    session = _session()
    w = _worker(session=session, trusted_meta=TrustedIngestMeta(
        source_authority=Authority.USER, branch="main"))
    cases = {
        "system": "user",        # the ceiling caps the stronger role
        "developer": "user",
        "user": "user",
        "assistant": "assistant",
        "tool": "tool",
        "function": "tool",
        "unlisted_role": "observation",
        "user_pin": "observation",  # the wire can never mint the pin
    }
    for role in cases:
        reply = w.handle_request(_ingest_req(
            f"d-{role}", f"payload for {role}", role=role))
        assert reply["ok"] is True and reply["committed"] is True, reply
    records = {r.record_id: r for r in session.state().records}
    for role, expected in cases.items():
        assert records[f"d-{role}"].authority == expected, role

    # The lowered authority is what the projection honestly renders:
    # the user instruction appears with role ``user`` while the tool
    # payload has no wire form and is counted as omitted.
    w.handle_request(_ingest_req("d-user2", "the real user instruction",
                                 role="user"))
    w.handle_request(_ingest_req("d-tool2", "tool output text",
                                 role="tool"))
    reply = w.handle_request(_v4("projection"))
    assert reply["ok"] is True
    proj = reply["projection"]
    joined = "\n".join(
        p["text"] or "" for m in proj["messages"] for p in m["parts"])
    roles = {m["role"] for m in proj["messages"]}
    assert "the real user instruction" in joined
    assert "tool output text" not in joined
    assert "user" in roles
    assert proj["omitted"] >= 1


def test_ingest_role_never_raises_the_default_observation_ceiling() -> None:
    """With the default OBSERVATION trusted_meta every role — however
    privileged it claims to be — still screens at OBSERVATION."""
    session = _session()
    w = _worker(session=session)
    for role in ("system", "developer", "user", "user_pin",
                 "assistant", "tool", "function", "root"):
        reply = w.handle_request(_ingest_req(
            f"o-{role}", f"payload for {role}", role=role))
        assert reply["ok"] is True and reply["committed"] is True, reply
    records = {r.record_id: r for r in session.state().records}
    for role in ("system", "developer", "user", "user_pin",
                 "assistant", "tool", "function", "root"):
        assert records[f"o-{role}"].authority == "observation", role


def test_v4_capabilities_advertises_all_new_ops() -> None:
    reply = _worker().handle_request(_v4("capabilities"))
    assert reply["ok"] is True
    for op in (
        "projection", "recall", "search", "fit", "fit_admit",
        "export_handoff", "import_handoff", "measure", "stats",
    ):
        assert op in reply["supported_ops"], op


def test_v4_recall_and_search_roundtrip_and_auth() -> None:
    session = _session()
    w = _worker(session=session)
    # Pin an evidence blob via lossy step so recall & search can hit it.
    long_log = "\n".join(
        f"line {i}: worker heartbeat ok" if i != 42
        else "line 42: ERROR database connection timeout on shard-7"
        for i in range(1, 220)
    )
    step = w.handle_request(_v4(
        "step",
        event_kind="turn",
        cache_state="cold",
        lossy_compress=True,
        original_input=long_log,
        query="database connection timeout",
    ))
    assert step["ok"] is True and "handle" in step, step

    # Recall finds the pinned blob and mints an opaque handle.
    rec = w.handle_request(_v4("recall", query="database timeout", limit=5))
    assert rec["ok"] is True, rec
    assert len(rec["hits"]) >= 1
    hit = rec["hits"][0]
    assert hit["ref_id"] and hit["handle"]

    # Search by opaque handle finds line 42.
    srch = w.handle_request(_v4(
        "search",
        handle=hit["handle"],
        pattern="shard-7",
        context_lines=1,
    ))
    assert srch["ok"] is True, srch
    assert srch["total_matches"] == 1
    assert any(h["line_number"] == 42 and h["matched"] for h in srch["hits"])

    # Search rejects both handle and ref_id supplied together.
    bad = w.handle_request(_v4(
        "search", handle=hit["handle"], ref_id=hit["ref_id"], pattern="shard-7"))
    assert bad["ok"] is False and bad["error"] == "invalid_request"

    # Recall and search refuse unknown fields and unauthorised callers.
    assert w.handle_request(_v4("recall", query="x", extra=1))["error"] == "unknown_field"
    denied = _worker(
        session=session,
        auth=AuthContext(principal="nobody", rights=frozenset(), branch="main", epoch=1),
    )
    assert denied.handle_request(_v4("recall", query="shard-7"))["ok"] is False
    assert denied.handle_request(
        _v4("search", ref_id=hit["ref_id"], pattern="shard-7"))["ok"] is False


def test_v4_fit_and_fit_admit_roundtrip() -> None:
    w = _worker()
    big_text = "\n".join(f"item {i}: telemetry record value={i * 7}" for i in range(400))
    res = w.handle_request(_v4(
        "fit",
        parts=[
            200,
            {
                "key": "t1",
                "text": big_text,
                "ref": "ref-t1",
                "tool": "read_file",
                "label": "telemetry.log",
                "query": "telemetry",
                "age": 3,
            },
        ],
        window=800,
        cold=True,
        policy={"activation": 0.1, "target": 0.05},
        notes={"read_back": ["read_file"], "usage": {"estimated": 500, "actual": 520}},
    ))
    assert res["ok"] is True, res
    assert res["before"] > 0 and res["after"] <= res["before"]
    assert "t1" in res["shown"]

    admit = w.handle_request(_v4(
        "fit_admit",
        result={
            "key": "t2",
            "text": big_text,
            "ref": "ref-t2",
            "tool": "read_file",
            "label": "telemetry2.log",
        },
        policy={"admit_max_chars": 200},
    ))
    assert admit["ok"] is True and admit["admitted"] is True
    assert admit["shown"]["level"] != "raw"

    # Closed schema & duplicate key validation.
    assert w.handle_request(_v4("fit", parts=[], window=100, bogus=1))["error"] == "unknown_field"
    assert w.handle_request(_v4(
        "fit",
        parts=[
            {"key": "dup", "text": "a", "ref": "r1"},
            {"key": "dup", "text": "b", "ref": "r2"},
        ],
        window=100,
    ))["error"] == "invalid_request"


def test_v4_export_and_import_handoff_roundtrip() -> None:
    store = MemoryStore()
    src_session = _session(store=store)
    w_src = _worker(session=src_session)
    ing = w_src.handle_request(_ingest_req("h-1", "goal: migrate storage"))
    assert ing["ok"] is True and ing["committed"] is True

    exp = w_src.handle_request(_v4(
        "export_handoff",
        pending_effects=[{
            "effect_id": "eff-1",
            "kind": "deploy",
            "status": "unknown",
            "target_record_id": "h-1",
        }],
        workspace_refs=["src/tameru/protocol/v4.py"],
    ))
    assert exp["ok"] is True, exp
    bundle = exp["bundle"]
    assert isinstance(bundle["handoff_digest"], str) and len(bundle["handoff_digest"]) == 64

    # Without effect receipt, import into a session in the same scope
    # blocks on the unconfirmed effect.
    dst_session = ContextSession(
        store, _auth(), src_session.policy,
        session_id=src_session.scope.session, scope=src_session.scope,
    )
    w_dst = _worker(session=dst_session)
    blocked = w_dst.handle_request(_v4(
        "import_handoff",
        bundle=bundle,
        host_capabilities=["git"],
        required_capabilities=["git"],
    ))
    assert blocked["ok"] is True
    assert blocked["accepted"] is False
    assert "eff-1" in blocked["blocked_effects"]

    # With confirmed effect receipt, import succeeds and commits.
    accepted = w_dst.handle_request(_v4(
        "import_handoff",
        bundle=bundle,
        host_capabilities=["git"],
        required_capabilities=["git"],
        effect_receipts=[{
            "effect_id": "eff-1",
            "observed_status": "completed",
            "host_confirmation_id": "conf-42",
        }],
        policy={"max_workspace_refs": 16, "min_handoff_interval_turns": 0},
        turns_since_last_handoff=5,
    ))
    assert accepted["ok"] is True, accepted
    assert accepted["accepted"] is True
    assert accepted["committed"] is True
    assert accepted["revision"] >= 1
    assert accepted["state_digest"] is not None


def test_v4_measure_and_stats_and_v3_stats_compat() -> None:
    session = _session()
    w = _worker(session=session)
    w.handle_request(_ingest_req("m-1", "remember: keep deterministic"))

    meas = w.handle_request(_v4(
        "measure",
        text="extra prompt text",
        messages=[{"role": "user", "content": "check budget"}],
        budget_tokens=4000,
    ))
    assert meas["ok"] is True, meas
    assert meas["budget_tokens"] == 4000
    assert meas["session"]["record_count"] >= 1
    assert meas["input"]["item_count"] == 2
    assert meas["total_tokens"] >= meas["input"]["total_tokens"] > 0

    # v4 stats (protocol: 4) returns session metrics + receipts when journal right present.
    st4 = w.handle_request(_v4("stats"))
    assert st4["ok"] is True, st4
    assert st4["revision"] >= 1
    assert st4["record_count"] >= 1
    assert "receipts" in st4 and "cache" in st4

    # Read-only caller without journal right gets redacted receipts.
    ro_auth = AuthContext(
        principal="reader", rights=frozenset({"read"}), branch="main", epoch=1)
    st4_ro = _worker(session=session, auth=ro_auth).handle_request(_v4("stats"))
    assert st4_ro["ok"] is True
    assert "receipts" not in st4_ro and st4_ro["receipts_redacted"] is True

    # v3 stats (no protocol: 4) stays 100% v3-compatible.
    st3 = w.handle_request({"id": 7, "op": "stats"})
    assert st3["ok"] is True and st3["id"] == 7
    assert "stats" in st3 and "content" in st3["stats"] and "scope" not in st3
