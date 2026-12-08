"""Unit coverage for the S1.0 foundation additions."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from tameru.foundation.canonical_json import canonical_bytes, canonical_dumps  # noqa: E402
from tameru.foundation.digest import sha256_bytes, sha256_canonical, sha256_text  # noqa: E402
from tameru.foundation.state_registry import clear_all, entries, register  # noqa: E402


def test_canonical_dumps_is_sorted_compact_ascii():
    assert canonical_dumps({"b": 1, "a": {"d": 2, "c": 3}}) == '{"a":{"c":3,"d":2},"b":1}'


def test_canonical_dumps_rejects_nan():
    import pytest
    with pytest.raises(ValueError):
        canonical_dumps(float("nan"))


def test_canonical_bytes_is_utf8_of_dumps():
    obj = {"x": "y"}
    assert canonical_bytes(obj) == canonical_dumps(obj).encode("utf-8")


def test_digest_helpers_are_deterministic():
    assert sha256_text("abc") == sha256_bytes(b"abc")
    assert sha256_canonical({"a": 1}) == sha256_canonical({"a": 1})
    assert len(sha256_canonical({})) == 64


def test_state_registry_register_clear_cycle():
    cleared = []
    register("test-entry", "test.owner", "plain", clear=lambda: cleared.append(1))
    names = [e.name for e in entries()]
    assert "test-entry" in names
    n = clear_all()
    assert n >= 1
    assert cleared == [1]


def test_duplicate_registration_rejected():
    import pytest
    register("dup-entry", "test.owner", "plain", clear=lambda: None)
    with pytest.raises(ValueError):
        register("dup-entry", "test.owner", "plain", clear=lambda: None)


def test_unknown_kind_rejected():
    import pytest
    with pytest.raises(ValueError):
        register("bad-kind", "test.owner", "mystery", clear=lambda: None)
