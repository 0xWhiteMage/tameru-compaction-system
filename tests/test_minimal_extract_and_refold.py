"""Tests for source-bound minimal evidence extraction (C07) and ReFold inter-turn folding (C02)."""
from __future__ import annotations

import json

import pytest

from tameru.evidence.minimal_extract import extract_minimal_evidence
from tameru.formats.refold import (
    DisplayTurn,
    fold_repeated_displays,
    restore_folded_turn,
)


def test_minimal_extract_byte_spans_verify_losslessly_against_utf8_source() -> None:
    lines = [f"2026-12-10 10:00:{i:02d} INFO compile_unit_{i}.cc ok" for i in range(60)]
    err_line = "2026-12-10 10:05:00 ERROR linker ld.lld failed: .rodata overflowed by 4192 bytes (exit_code=137)"
    lines.insert(30, err_line)
    text = "\n".join(lines)
    raw_bytes = text.encode("utf-8")

    ext = extract_minimal_evidence(text, ref_id="ev-build-1")
    assert len(ext.facts) >= 1
    assert any("4192 bytes" in f.text and "exit_code=137" in f.text for f in ext.facts)
    assert ext.omitted_lines == ext.total_lines - len(ext.facts)
    assert ext.omitted_chars > 0
    assert "[omitted " in ext.rendered
    assert "restore via ev-build-1" in ext.rendered

    # Every extracted byte span must slice the exact source line losslessly
    for fact in ext.facts:
        sliced = raw_bytes[fact.byte_start:fact.byte_end].decode("utf-8").rstrip("\r\n").strip()
        assert sliced == fact.text


def test_minimal_extract_surfaces_rare_json_authoritative_record_without_query() -> None:
    rows = [
        {"period": f"2025-Q{(i % 4) + 1}-{i:03d}", "revenue": round(10.0 + i * 0.1, 2), "status": "archived"}
        for i in range(60)
    ]
    rows.insert(
        30,
        {
            "period": "2026-Q4-FINAL",
            "revenue": 42.387,
            "margin_bps": -145,
            "rounding_policy": "exact-3dp-do-not-round",
            "status": "authoritative",
        },
    )
    raw = json.dumps({"schema": "metrics/1", "rows": rows}, indent=2)
    ext = extract_minimal_evidence(raw, ref_id="ev-json-1", query="")
    for req in ("2026-Q4-FINAL", "42.387", "-145", "exact-3dp-do-not-round"):
        assert req in ext.rendered


def test_minimal_extract_suppresses_repetitive_warnings_but_keeps_cve_and_prohibitions() -> None:
    lines = [f"WARN [lint] line_too_long in gen_{i}.py:88" for i in range(80)]
    lines.insert(40, "CRITICAL [sec-scan] CVE-2026-44102 hardcoded HMAC secret in auth.py:77")
    lines.insert(55, "POLICY_CONSTRAINT [PINNED]: DO NOT modify migrations/0042_ledger.sql")
    ext = extract_minimal_evidence("\n".join(lines), ref_id="ev-ci-1")
    assert "CVE-2026-44102" in ext.rendered
    assert "migrations/0042_ledger.sql" in ext.rendered
    assert len(ext.facts) <= 4  # repetitive lint warnings suppressed


def test_minimal_extract_handles_empty_and_validates_inputs() -> None:
    empty = extract_minimal_evidence("", ref_id="ev-empty")
    assert empty.facts == ()
    assert empty.omitted_chars == 0
    with pytest.raises(ValueError):
        extract_minimal_evidence("abc", ref_id="")
    with pytest.raises(ValueError):
        extract_minimal_evidence("abc", ref_id="ev-1", max_facts=0)
    with pytest.raises(ValueError):
        extract_minimal_evidence("abc", ref_id="ev-1", max_chars=10)


def test_refold_folds_identical_and_superseded_displays_and_restores_losslessly() -> None:
    file_v1 = "\n".join(f"line_{i} = {i}  # v1 implementation body" for i in range(50))
    file_v2 = "\n".join(f"line_{i} = {i * 2}  # v2 updated implementation body" for i in range(50))
    pin_txt = "PINNED CONSTRAINT: " + ("x" * 700)

    turns = [
        DisplayTurn("t1", file_v1, ref_id="ref-1", source_key="file:src/app.py"),
        DisplayTurn("t2", pin_txt, ref_id="ref-pin", source_key="file:src/policy.md", pinned=True),
        DisplayTurn("t3", file_v1, ref_id="ref-3", source_key="file:src/app.py"),  # identical to t1
        DisplayTurn("t4", pin_txt, ref_id="ref-pin2", source_key="file:src/policy.md", pinned=True),
        DisplayTurn("t5", file_v2, ref_id="ref-5", source_key="file:src/app.py"),  # supersedes t1 & t3
    ]
    archive = {t.ref_id: t.content for t in turns}

    res = fold_repeated_displays(turns)
    assert res.folded_count == 2
    assert res.chars_freed > len(file_v1)
    # t1 identical to t3 (or superseded) -> folded; t3 superseded by t5 -> folded; t5 survives intact
    assert res.turns[0].folded is True
    assert res.turns[0].fold_reason == "identical_later"
    assert res.turns[2].folded is True
    assert res.turns[2].fold_reason == "superseded_source"
    assert res.turns[2].superseded_by == "t5"
    assert res.turns[4].folded is False
    assert res.turns[4].content == file_v2
    # Pinned turns are NEVER folded even when duplicated
    assert res.turns[1].folded is False
    assert res.turns[3].folded is False

    # Lossless reversibility + fail-closed SHA-256 tamper rejection
    assert restore_folded_turn(res.turns[0], archive) == file_v1
    assert restore_folded_turn(res.turns[2], archive) == file_v1
    with pytest.raises(ValueError, match="digest mismatch"):
        restore_folded_turn(res.turns[0], {"ref-1": file_v1 + "TAMPERED"})
    with pytest.raises(KeyError):
        restore_folded_turn(res.turns[0], {})

    # Strict idempotency on second pass
    again = fold_repeated_displays([
        DisplayTurn(ft.turn_id, ft.content, ref_id=ft.ref_id, source_key=turns[i].source_key, pinned=turns[i].pinned)
        for i, ft in enumerate(res.turns)
    ])
    assert again.folded_count == 0
    assert [t.content for t in again.turns] == [t.content for t in res.turns]
