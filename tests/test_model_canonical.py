"""WP-P0-02 conformance: canonical-JSON vectors + strict parser + validator."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tameru.foundation.canonical_json import canonical_dumps
from tameru.model.canonical import CanonicalJSONError, strict_loads
from tameru.model.validate import SchemaError, load_schema, validate, ValidationFailure


def _vectors():
    import tameru.model

    ref = Path(tameru.model.__file__).with_name("conformance") / "canonical-json" / "vectors.json"
    return json.loads(ref.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", _vectors(), ids=lambda c: c["id"])
def test_canonical_json_vector(case):
    if case["expect"] == "reject":
        with pytest.raises(CanonicalJSONError) as exc:
            strict_loads(case["input"])
        assert str(exc.value) == case["rule"]
    else:
        parsed = strict_loads(case["input"])
        assert canonical_dumps(parsed) == case["output"]


SCHEMAS = ["checkpoint/1", "state-delta/1", "receipt/2", "evidence-ref/1", "context-manifest/1",
           "policy-snapshot/1", "auth-context/1", "commit-request/1", "deployment-manifest/1",
           "vendor-manifest/1"]


@pytest.mark.parametrize("name", SCHEMAS)
def test_schema_loads_and_is_object(name):
    doc = load_schema(name)
    assert doc["type"] == "object"
    assert doc["additionalProperties"] is False
    assert "schema" in doc["required"]


def test_receipt_rejects_extra_llm_calls():
    s = load_schema("receipt/2")
    receipt = {"schema": "tameru.receipt/2", "receipt_id": "r", "correlation_id": "c",
               "input_digest": "a" * 64, "output_digest": "b" * 64,
               "tokens_before": {"value": 100, "exact": False, "source": "estimate:v1"},
               "tokens_after": {"value": 50, "exact": False, "source": "estimate:v1"},
               "additional_llm_calls": 1, "selected": [], "considered": [], "realised": [],
               "reason_codes": [], "veto": False}
    with pytest.raises(ValidationFailure):
        validate(receipt, s)
    receipt["additional_llm_calls"] = 0
    validate(receipt, s)


def test_auth_context_rights_enum_closed():
    s = load_schema("auth-context/1")
    base = {"schema": "tameru.auth-context/1", "principal": "p", "rights": ["read"],
            "scope": {"branch": "b"}, "epoch": 0}
    validate(base, s)
    base["rights"] = ["read", "transmute"]
    with pytest.raises(ValidationFailure):
        validate(base, s)


def _vendor_manifest(files):
    return {
        "schema": "tameru.vendor-manifest/1",
        "engine": {
            "repository": "0xWhiteMage/tameru-compaction-system",
            "commit": "0" * 40,
            "version": "0.0.0",
            "protocol_version": "1",
            "export_profile": "full",
            "provenance_label": "test",
            "manifest_digest": "0" * 64,
        },
        "files": files,
    }


def test_vendor_manifest_engine_file_requires_hash_and_size():
    s = load_schema("vendor-manifest/1")
    entry = {"path": "a.py", "owner": "engine", "sha256": "0" * 64, "size": 3}
    validate(_vendor_manifest([entry]), s)
    for missing in ("sha256", "size"):
        bad = _vendor_manifest([dict(entry)])
        del bad["files"][0][missing]
        with pytest.raises(ValidationFailure):
            validate(bad, s)


def test_vendor_manifest_host_file_needs_no_hash_or_size():
    s = load_schema("vendor-manifest/1")
    manifest = _vendor_manifest([{"path": "host_plugin.py", "owner": "host"}])
    validate(manifest, s)
    manifest["files"][0]["owner"] = "engine"
    with pytest.raises(ValidationFailure):
        validate(manifest, s)


def test_validate_rejects_unsupported_keywords():
    with pytest.raises(SchemaError):
        validate({}, {"type": "object", "patternProperties": {"^x": {}}})
    with pytest.raises(SchemaError):
        validate({}, {"type": "object", "additionalProperties": True})
    with pytest.raises(SchemaError):
        validate({}, {"then": {"required": ["a"]}})
    with pytest.raises(SchemaError):
        validate({}, {"$ref": "#/$defs/thing"})
    with pytest.raises(SchemaError):
        validate({}, {"items": True})


def test_strict_loads_rejects_oversized_integer():
    # CPython caps int<->str digits; the rejection must stay inside the
    # CanonicalJSONError contract rather than escape as a bare ValueError.
    with pytest.raises(CanonicalJSONError):
        strict_loads("9" * 5000)


def test_pattern_end_anchor_rejects_trailing_newline():
    # ECMA-262 `$` matches only at the very end; Python's also matches before
    # a trailing newline, which would diverge from every other implementation.
    s = load_schema("checkpoint/1")
    good = {"schema": "tameru.checkpoint/1", "checkpoint_id": "c", "branch": "b",
            "state_digest": "a" * 64, "created_seq": 0, "record_count": 0}
    validate(good, s)
    bad = dict(good, state_digest="a" * 64 + "\n")
    with pytest.raises(ValidationFailure):
        validate(bad, s)
    escaped = {"type": "string", "pattern": "a\\$b$"}
    validate("a$b", escaped)
    with pytest.raises(ValidationFailure):
        validate("a$b\n", escaped)
