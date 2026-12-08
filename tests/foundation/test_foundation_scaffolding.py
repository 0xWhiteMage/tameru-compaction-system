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


def test_identical_duplicate_registration_is_idempotent():
    register("dup-entry", "test.owner", "plain", clear=lambda: None)
    again = register("dup-entry", "test.owner", "plain", clear=lambda: None)
    assert again.name == "dup-entry"


def test_conflicting_duplicate_registration_rejected():
    import pytest
    register("conflict-entry", "test.owner", "plain", clear=lambda: None)
    with pytest.raises(ValueError):
        register("conflict-entry", "other.owner", "plain", clear=lambda: None)


def test_unknown_kind_rejected():
    import pytest
    with pytest.raises(ValueError):
        register("bad-kind", "test.owner", "mystery", clear=lambda: None)


def test_clear_memos_does_not_sweep_regex_cache():
    """Pin: cached_compile joined the state registry as a census entry in S1.2,
    but it was never part of the engine's memo sweep — registration must not
    change what _clear_memos clears."""
    from tameru import compress_context as cc
    from tameru.foundation import regex_cache as pkg

    pkg.cached_compile("pin-test-pattern-s12")
    assert pkg.cached_compile.cache_info().currsize >= 1
    cc._clear_memos()
    assert pkg.cached_compile.cache_info().currsize >= 1


def test_regex_cache_shim_identity():
    """The flat module is a pure shim: same object, same cache."""
    import tameru.regex_cache as shim
    from tameru.foundation import regex_cache as pkg

    assert shim.cached_compile is pkg.cached_compile
    assert shim.cached_compile("shim-pin-x") is pkg.cached_compile("shim-pin-x")


def test_regex_cache_registered_as_lru():
    from tameru.foundation.state_registry import entries

    entry = next((e for e in entries() if e.name == "regex_cache.compiled_patterns"), None)
    assert entry is not None
    assert entry.kind == "lru_cache"
    assert entry.owner_module == "tameru.foundation.regex_cache"
