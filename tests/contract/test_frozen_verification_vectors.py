"""Frozen verification-surface vectors: critical-line recall, error
retention and fingerprints, protected facts, ``verify_compression``,
filler-query classification, scope/version supersession outcomes, and the
CCR screen-before-persist ordering must not drift.

Each seeded-failure test corrupts one input or weakens one pattern and
asserts the check reports it.
"""
from __future__ import annotations

import json

import pytest

import frozen_vectors as fv
from tameru import compress_context as cc
import tameru.core.fingerprints as cfp
import tameru.trust.trust_lines as tl
from tameru.analysis import fingerprints as afp
import tameru.core.legacy_ccr as ccr
from tameru.core import supersession

SECRET_TEXT = "DB_PASSWORD=correct_horse_battery_staple\n"
BENIGN_TEXT = "2025-03-14T02:00:01Z INFO worker picked job id=aa1\n" * 3


@pytest.fixture()
def stored() -> dict:
    return fv.load(fv.VERIFICATION_VECTORS)


def test_verification_vectors_hold(stored: dict) -> None:
    if fv.WRITE_GOLDEN:
        fv.write(fv.VERIFICATION_VECTORS, fv.capture_verification_vectors(stored))
        pytest.fail(f"regenerated {fv.VERIFICATION_VECTORS.name}; review the diff and re-run")
    assert fv.check_verification_vectors(stored) == []


# --- screen-before-persist ordering (a behaviour pin, not a data vector) ---


def test_the_secret_screen_runs_before_any_persist(tmp_path) -> None:
    result, writes, files = fv.ccr_persist_attempt(tmp_path / "ccr", SECRET_TEXT)
    assert result is None
    assert writes == []
    assert files == []


def test_the_unwrapped_payload_is_screened_before_persist(tmp_path) -> None:
    # Inside a tool envelope a line-start credential is escaped as ``\nX``,
    # invisible to the line-anchored rules on the raw envelope text.
    inner = ("ordinary log line\n" * 20) + SECRET_TEXT + ("tail line\n" * 5)
    envelope = json.dumps({"exit_code": 0, "output": inner})
    result, writes, files = fv.ccr_persist_attempt(tmp_path / "ccr", envelope)
    assert result is None
    assert writes == []
    assert files == []


def test_a_clean_text_still_persists(tmp_path) -> None:
    result, writes, files = fv.ccr_persist_attempt(tmp_path / "ccr", BENIGN_TEXT)
    assert result is not None and result["hash"]
    assert writes == [result["path"]]


def test_a_removed_ccr_secret_screen_is_detected(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Seeded mutation: with the screen weakened to always-pass, the
    # screen-before-persist check above must fail (a write is attempted).
    # The screen is two-layered — whole-text ``_contains_secret`` plus the
    # per-line ``_ccr_line_hit`` parity pass — so both must be weakened for
    # the mutation to model a fully removed screen.
    monkeypatch.setattr(ccr, "_contains_secret", lambda text: False)  # owner module: internal callers resolve here
    monkeypatch.setattr(ccr, "_ccr_line_hit", lambda line: False)
    result, writes, files = fv.ccr_persist_attempt(tmp_path / "ccr", SECRET_TEXT)
    assert not (result is None and not writes and not files)


# --- seeded failures on the frozen surfaces ---


def test_a_weakened_error_line_detector_is_detected(
    stored: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(afp, "_is_error_line", lambda line: False)
    mismatches = fv.check_verification_vectors(stored)
    assert any(m.startswith("error_fingerprints[") for m in mismatches), mismatches


def test_a_weakened_protected_fact_shape_is_detected(
    stored: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cfp, "_fact_parts", lambda line: None)  # owner module: internal callers resolve here
    cc._CONTENT.clear()  # the fact summary is memoised across calls
    mismatches = fv.check_verification_vectors(stored)
    assert any(m.startswith("protected_facts[") for m in mismatches), mismatches


def test_a_weakened_supersession_marker_set_is_detected(
    stored: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(supersession, "_SUPERSESSION_MARKERS", frozenset())
    monkeypatch.setattr(supersession, "_reassigns", lambda *a, **k: False)
    mismatches = fv.check_verification_vectors(stored)
    assert any(m.startswith("supersession[") for m in mismatches), mismatches


def test_a_flipped_input_bit_is_detected(stored: dict) -> None:
    # Replace one recorded kept set with the full set: a lost supersession
    # looks identical to a weakened engine, and the check must report it.
    entry = stored["supersession"][0]
    entry["output"]["kept"] = list(range(len(entry["blocks"])))
    mismatches = fv.check_verification_vectors(stored)
    assert any(m.startswith("supersession[0]") for m in mismatches), mismatches


def test_a_doctored_vector_file_is_detected(stored: dict) -> None:
    stored["verify_compression"][0]["output"]["risk"] = "low" if stored["verify_compression"][0]["output"]["risk"] != "low" else "high"
    mismatches = fv.check_verification_vectors(stored)
    assert any(m.startswith("verify_compression[0]") for m in mismatches), mismatches


# --- spot assertions so an emptied file cannot pass silently ---


def test_the_vectors_cover_the_surface(stored: dict) -> None:
    assert any(e["output"] for e in stored["critical_lines"])
    assert any(e["output"] != [0, 0] for e in stored["error_retention"])
    assert any(e["output"] for e in stored["protected_facts"])
    assert {e["output"]["risk"] for e in stored["verify_compression"]} >= {"low", "high"}
    assert any(e["status_rows"] is False for e in stored["error_fingerprints"])
    assert any(e["compressed_subset_of_original"] for e in stored["fingerprint_pairs"])
    assert any(not e["selectors"] for e in stored["filler_queries"])
    assert any(e["selectors"] for e in stored["filler_queries"])
    kinds = {e["kind"] for e in stored["supersession"]}
    assert "reassignment" in kinds and "scope_vs_version" in kinds
    # Both precedence directions are pinned: a later lower "version" in the
    # same scope still wins, and the same key in a different scope never does.
    outcomes = {tuple(e["output"]["kept"]) for e in stored["supersession"]}
    assert outcomes - {tuple(range(len(e["blocks"]))) for e in stored["supersession"]}
