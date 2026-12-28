"""Tests for opt-in dense TSV/KV record renderer and estimate:v2 tokenizer."""
from __future__ import annotations

from tameru.core.tokenizer import (
    DEFAULT_TOKENIZER,
    ESTIMATE_V1,
    ESTIMATE_V2,
    EstimateV2Tokenizer,
    TokenizerPort,
    estimate_tokens_v2,
)
from tameru.formats.dense_records import (
    parse_dense_records,
    render_dense_records,
)


def test_auto_mode_picks_kv_for_single_and_tsv_for_batch() -> None:
    one = [{"service": "checkout", "status": 504, "msg": "timeout"}]
    r1 = render_dense_records(one, mode="auto")
    assert r1.applied and r1.format == "kv_space"
    assert parse_dense_records(r1.text, mode="kv_space") == [
        {"service": "checkout", "status": "504", "msg": "timeout"}
    ]

    two = [
        {"service": "checkout", "status": 504, "msg": "timeout"},
        {"service": "billing", "status": 200, "msg": "ok"},
    ]
    r2 = render_dense_records(two, mode="auto")
    assert r2.applied and r2.format == "tsv"
    assert parse_dense_records(r2.text, mode="tsv") == [
        {"service": "checkout", "status": "504", "msg": "timeout"},
        {"service": "billing", "status": "200", "msg": "ok"},
    ]


def test_round_trip_escapes_delimiters_null_missing_and_unicode() -> None:
    records = [
        {
            "k|=": "a|b=c\td\ne\rf\\g",
            "null_col": None,
            "lit_null": r"\N",
            "lit_missing": r"\M",
            "lit_bs_null": r"\\N",
            "uni": "日本語 خطأ 한국어",
            "empty": "",
        },
        {
            "k|=": "simple",
            "null_col": "present",
            # Missing keys omit cleanly on round-trip.
            "extra": "only-row-2",
        },
    ]
    expected = [
        {
            "k|=": "a|b=c\td\ne\rf\\g",
            "null_col": None,
            "lit_null": r"\N",
            "lit_missing": r"\M",
            "lit_bs_null": r"\\N",
            "uni": "日本語 خطأ 한국어",
            "empty": "",
        },
        {
            "k|=": "simple",
            "null_col": "present",
            "extra": "only-row-2",
        },
    ]
    for mode in ("kv", "kv_space", "tsv"):
        res = render_dense_records(records, mode=mode)
        assert res.applied and res.format == mode
        assert parse_dense_records(res.text, mode=mode) == expected


def test_kv_space_round_trips_spaces_trailing_backslash_and_delimiters() -> None:
    records = [
        {"k 1": "hello world", "eq=k": "a=b c|d\\", "empty": "", "null": None},
        {"k 1": "single", "eq=k": "end\\", "empty": "  leading trailing  "},
    ]
    res = render_dense_records(records, mode="kv_space")
    assert res.applied and res.format == "kv_space"
    assert parse_dense_records(res.text, mode="kv_space") == records


def test_render_dense_records_fails_open_on_unsupported_inputs() -> None:
    assert not render_dense_records([]).applied
    assert not render_dense_records([{"a": {"nested": 1}}]).applied
    assert not render_dense_records([{"a": [1, 2]}]).applied
    assert not render_dense_records(["not-a-dict"]).applied  # type: ignore[list-item]
    assert not render_dense_records([{"a\tb": 1}]).applied
    assert not render_dense_records([{"a": 1}], mode="xml").applied  # type: ignore[arg-type]
    assert not render_dense_records([{"a": 1}], columns=("a", "a")).applied


def test_estimate_v2_port_is_opt_in_and_handles_multilingual_text() -> None:
    assert DEFAULT_TOKENIZER.source == ESTIMATE_V1
    port = EstimateV2Tokenizer()
    assert isinstance(port, TokenizerPort)
    assert port.source == ESTIMATE_V2
    assert port.count("").value == 0
    assert port.count("").exact is False
    assert estimate_tokens_v2("src/tameru/formats/dense_records.py") >= 4
    # Lone surrogate must not raise.
    assert estimate_tokens_v2("ERROR \ud800 target 中文 خطأ 한국어") > 0
