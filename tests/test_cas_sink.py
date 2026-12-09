"""cas_sink: content-addressing properties the verifier binding relies on."""
from __future__ import annotations

import pytest

from cas_sink import CasSink


def test_same_content_same_key():
    s = CasSink()
    assert s.put(b"alpha") == s.put(b"alpha")
    assert len(s) == 1


def test_distinct_content_distinct_keys():
    s = CasSink()
    assert s.put(b"alpha") != s.put(b"beta")
    assert len(s) == 2


def test_roundtrip():
    s = CasSink()
    k = s.put(b"payload")
    assert s.get(k) == b"payload" and s.has(k)


def test_missing_key_raises():
    with pytest.raises(KeyError):
        CasSink().get("0" * 64)
