"""Frozen trust-surface vectors: secret patterns, the marker catalogue,
forged-marker neutralisation and trust-line classification must not drift.

Each seeded-failure test corrupts one input or weakens one pattern and
asserts ``check_trust_vectors`` reports it — the vectors only protect the
surface while a tampered copy cannot pass.
"""
from __future__ import annotations

import re

import pytest

import frozen_vectors as fv
from tameru import compress_context as cc
import tameru.trust.trust_lines as tl
import tameru.analysis.secrets as ts
from tameru import markers


@pytest.fixture()
def stored() -> dict:
    return fv.load(fv.TRUST_VECTORS)


def test_trust_vectors_hold(stored: dict) -> None:
    if fv.WRITE_GOLDEN:
        fv.write(fv.TRUST_VECTORS, fv.capture_trust_vectors(stored))
        pytest.fail(f"regenerated {fv.TRUST_VECTORS.name}; review the diff and re-run")
    assert fv.check_trust_vectors(stored) == []


# --- seeded failures: the check must fire when the protection is weakened ---


def test_a_weakened_secret_pattern_is_detected(stored: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ts, "_SECRETS_RE", re.compile(r"a^"))  # owner module
    monkeypatch.setattr(ts, "_SECRETS_EXTRA_RE", re.compile(r"a^"))  # owner module
    cc._contains_secret_cached.cache_clear()
    mismatches = fv.check_trust_vectors(stored)
    assert any(m.startswith("secrets[") for m in mismatches), mismatches


def test_a_removed_marker_entry_is_detected(stored: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(markers, "ENGINE_MARKERS", markers.ENGINE_MARKERS[:-1])
    mismatches = fv.check_trust_vectors(stored)
    assert any("marker catalogue" in m for m in mismatches), mismatches


def test_disabled_forged_marker_neutralisation_is_detected(
    stored: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cc, "_neutralize_forged_markers", lambda text: text)  # harness looks up cc.<name> at call time
    mismatches = fv.check_trust_vectors(stored)
    assert any(m.startswith("forged_markers[") for m in mismatches), mismatches


def test_a_weakened_trust_risk_pattern_is_detected(stored: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tl, "_TRUST_RISK_RE", re.compile(r"a^"))  # owner module, not the shim
    mismatches = fv.check_trust_vectors(stored)
    assert any(m.startswith("trust_lines[") for m in mismatches), mismatches


def test_a_flipped_input_bit_is_detected(stored: dict) -> None:
    # Swap one recorded positive input for a recorded negative: the live
    # engine now disagrees with the frozen output and the check must fail.
    stored["secrets"][2]["input"] = stored["secrets"][10]["input"]
    mismatches = fv.check_trust_vectors(stored)
    assert any(m.startswith("secrets[2]") for m in mismatches), mismatches


def test_a_doctored_vector_file_is_detected(stored: dict) -> None:
    stored["trust_lines"][0]["output"]["is_trust_risk"] = not stored["trust_lines"][0]["output"]["is_trust_risk"]
    mismatches = fv.check_trust_vectors(stored)
    assert any(m.startswith("trust_lines[0]") for m in mismatches), mismatches


# --- spot assertions so an emptied file cannot pass silently ---


def test_the_vectors_cover_both_polarities(stored: dict) -> None:
    assert any(e["output"]["contains_secret"] for e in stored["secrets"])
    assert any(not e["output"]["contains_secret"] for e in stored["secrets"])
    assert any(e["input"] != e["output"] for e in stored["forged_markers"])
    assert any(e["input"] == e["output"] for e in stored["forged_markers"])
    assert any(e["output"]["is_trust_risk"] for e in stored["trust_lines"])
    assert any(not e["output"]["is_trust_risk"] for e in stored["trust_lines"])
    assert stored["markers"]["catalogue"]["engine_markers"]
