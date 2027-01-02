import json

import pytest

from tameru.compress_context import compress_context
from tameru.format_adapters import FormatLimits, adapt_format


def test_ndjson_field_limit_is_enforced_without_report_routing():
    text = '{"needle":1,"a":2}\n{"quiet":2,"b":3}'
    result = adapt_format(text, "needle", FormatLimits(max_fields=1), format_name="ndjson", allow_reports=False)
    assert not result.applied
    assert not result.structurally_valid
    assert result.text == text


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_ndjson_rejects_nonfinite_constants_without_report_routing(constant):
    text = '{"needle":' + constant + '}\n{"quiet":2}'
    result = adapt_format(text, "needle", format_name="ndjson", allow_reports=False)
    assert not result.applied
    assert not result.structurally_valid
    assert result.text == text


def test_ndjson_nested_objects_obey_field_limits():
    text = '{"needle":{"a":1,"b":2}}\n{"quiet":2}'
    assert not adapt_format(text, "needle", FormatLimits(max_fields=1), format_name="ndjson", allow_reports=False).applied


def test_ndjson_exact_field_limit_preserves_record_bytes():
    text = '{"needle": 1, "a":2}\n{"quiet":2}'
    result = adapt_format(text, "needle", FormatLimits(max_fields=2), format_name="ndjson", allow_reports=False)
    assert result.text == '{"needle": 1, "a":2}'
    assert result.applied


def test_empty_ndjson_is_unchanged():
    assert adapt_format("", "needle", format_name="ndjson", allow_reports=False).text == ""


def test_null_records_keep_the_existing_safe_decline():
    text = 'null\n{"needle":1}\n{"quiet":2}'
    result = adapt_format(text, "needle", format_name="ndjson", allow_reports=False)
    assert not result.applied
    assert result.text == text


def test_ndjson_duplicate_keys_preserve_the_original_stream():
    text = '{"quiet":1}\n{"needle":1,"needle":2}\n{"quiet":3}'
    for allow_reports in (True, False):
        result = adapt_format(text, "needle", format_name="ndjson", allow_reports=allow_reports)
        assert not result.applied
        assert not result.structurally_valid
        assert result.text == text


@pytest.mark.parametrize("separator", ["\x85", "\u2028", "\u2029"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_ndjson_keeps_unicode_separators_inside_exact_records(separator, newline):
    rows = [json.dumps({"id": f"ordinary-{i:03}", "status": "steady"}) for i in range(40)]
    target = json.dumps({"id": "signal-012", "detail": f"before{separator}after"},
                        ensure_ascii=False)
    rows[17] = target
    source = newline.join(rows)
    result = adapt_format(source, "signal-012", FormatLimits(max_records=len(rows)))
    assert result.applied and result.structurally_valid and result.format == "ndjson"
    assert (result.total_records, result.kept_records) == (len(rows), 1)
    assert result.text == target


def test_compression_handles_ndjson_with_embedded_unicode_line_separator():
    target = '{"id":"signal-012","detail":"before\u2028after"}'
    rows = [f'{{"id":"ordinary-{i:03}","detail":"routine telemetry"}}' for i in range(40)]
    rows[17] = target
    source = "\n".join(rows)
    result = compress_context(source, "signal-012", ccr=False, citations=False)
    assert not result.fail_open
    assert target in result.compressed_text
    assert "ordinary-018" not in result.compressed_text

def test_ndjson_allows_record_limit_larger_than_platform_index():
    target = '{"needle": 1}'
    result = adapt_format('{"quiet": 2}\n' + target, 'needle', FormatLimits(max_records=10**30))
    assert result.applied and result.text == target


@pytest.mark.parametrize('separator', ['\x85', '\u2028', '\u2029'])
def test_compression_preserves_malformed_unicode_delimited_json_records(separator):
    rows = [f'{{"id":"ordinary-{i:03}","detail":"routine telemetry"}}' for i in range(40)]
    rows[16] = '{"id":"signal-012","detail":"routine telemetry"}'
    rows[35] = '{"id":"reading-035","id":"duplicate-035"}'
    source = '\n'.join(separator.join(rows[i:i + 2]) for i in range(0, len(rows), 2))
    result = compress_context(source, 'signal-012', ccr=False, citations=False)
    assert result.fail_open
    assert result.compressed_text == source


def test_unicode_separated_log_tag_rows_use_csv_adapter():
    separator = "\u2028"
    rows = [f"[42]{separator}[INFO],routine telemetry {i}" for i in range(40)]
    target = f"[42]{separator}[INFO],signal-012"
    rows[17] = target
    source = "\n".join(["row,detail", *rows])
    result = adapt_format(source, "signal-012", allow_reports=False)
    assert result.applied and result.structurally_valid
    assert result.format == "csv"
    assert result.text == "row,detail\n" + target

    compressed = compress_context(source, "signal-012", ccr=False, citations=False)
    assert not compressed.fail_open
    assert target in compressed.compressed_text
    assert "routine telemetry 18" not in compressed.compressed_text


def test_malformed_array_after_unicode_separator_preserves_entire_stream():
    rows = [
        f'["ordinary-{i:03}", "routine telemetry"]\u2028["retry",]'
        for i in range(40)
    ]
    rows[17] = '["signal-012", "routine telemetry"]\u2028["retry",]'
    source = "\n".join(rows)
    result = compress_context(source, "signal-012", ccr=False, citations=False)
    assert result.fail_open
    assert result.compressed_text == source


def test_unterminated_trailing_number_record_declines_extraction():
    # `987654` reaches EOF without a terminator: it may be a clipped
    # `9876543`. Re-emitting it with a synthesized LF would let `jq --seq`
    # read the truncated value as complete, so the adapter declines.
    text = '\x1e{"alpha": 1}\n\x1e987654'
    result = adapt_format(text, "987654", format_name="ndjson", allow_reports=False)
    assert not result.applied
    assert not result.structurally_valid
    assert result.text == text


def test_unterminated_trailing_number_not_selected_still_extracts():
    # The clipped tail is dropped by selection anyway, so keeping the
    # earlier records is faithful: the emitted last record was terminated
    # in the source and gets its RFC 7464 LF back.
    text = '\x1e{"needle": 1}\n\x1e999999'
    result = adapt_format(text, "needle", format_name="ndjson", allow_reports=False)
    assert result.applied
    assert result.text == '\x1e{"needle": 1}\n'


def test_terminated_trailing_number_record_still_extracts():
    text = '\x1e{"alpha": 1}\n\x1e987654\n'
    result = adapt_format(text, "987654", format_name="ndjson", allow_reports=False)
    assert result.applied
    assert result.text == '\x1e987654\n'


def test_compress_context_preserves_unterminated_seq_tail():
    # End to end: the synthesized LF must not appear after a caller-clipped
    # final record, or `jq --seq` would accept a value the source never
    # completed.
    text = '\x1e{"alpha": 1}\n\x1e987654'
    result = compress_context(text, "987654", ccr=False, citations=False)
    assert not result.compressed_text.endswith("987654\n")
    assert "987654" in result.compressed_text


def test_compress_context_preserves_unterminated_seq_decimal_tail():
    # `987654.` is not a syntactically complete bare number, but it is still
    # an ambiguous EOF payload — a clipped `987654.567` looks exactly like
    # this — so the finalizer must not append LF on the text fallback path.
    text = '\x1e{"alpha": 1}\n\x1e987654.'
    result = compress_context(text, "987654", ccr=False, citations=False)
    assert "987654." in result.compressed_text
    assert "987654.\n" not in result.compressed_text


def test_compress_context_deeply_nested_seq_tail_stays_unterminated():
    # A tail nested past the interpreter recursion limit is ambiguous like
    # any other unparseable EOF payload: the completeness probe must treat
    # RecursionError as "not provably complete" instead of crashing out of
    # compress_context on the text fallback path.
    # 5000-deep nesting exceeds the interpreter limit on every supported
    # Python (3.12 raises RecursionError already near 1100; 3.13's scanner
    # goes iterative further), so the probe is version-proof.
    text = ("job output\n" * 100 + '\x1e{"alpha": 1}\n\x1e'
            + "[" * 5000 + "987654")
    result = compress_context(text, "987654", ccr=False, citations=False)
    assert "987654" in result.compressed_text
    assert "987654\n" not in result.compressed_text


def test_unframed_jsonl_trailing_number_still_extracts():
    # Plain JSON Lines need no record terminator: a final `987654` at EOF is
    # a complete value, so the RFC 7464 truncation guard must not decline it.
    text = '{"alpha": 1}\n987654'
    result = adapt_format(text, "987654", format_name="ndjson", allow_reports=False)
    assert result.applied
    assert result.text == "987654"


def test_seq_trailing_number_with_trailing_space_still_extracts():
    # `987654 ` ends in JSON whitespace, which proves the number already
    # ended — it cannot be a clipped `9876543` — so extraction proceeds.
    text = '\x1e{"alpha": 1}\n\x1e987654 '
    result = adapt_format(text, "987654", format_name="ndjson", allow_reports=False)
    assert result.applied
    assert result.text == '\x1e987654 \n'


def test_seq_cr_terminated_tail_before_blank_line_still_extracts():
    # The record ended at CR; the whitespace-only tail is a separate blank
    # physical line, not part of the number.
    text = '\x1e{"alpha": 1}\n\x1e987654\r   '
    result = adapt_format(text, "987654", format_name="ndjson", allow_reports=False)
    assert result.applied
    assert result.text == '\x1e987654\n'


def test_compress_context_restores_lf_after_complete_seq_object():
    # A complete final object is not a clipped number: the adapter's RFC 7464
    # terminator must survive so `jq --seq` still reads the record.
    text = '\x1e{"alpha": 1}\n\x1e{"id":"signal-012"}'
    result = compress_context(text, "signal-012", ccr=False, citations=False)
    assert not result.fail_open
    assert result.compressed_text.endswith("\n")
    assert '\x1e{"id":"signal-012"}' in result.compressed_text


def test_compress_context_seq_tail_scan_handles_long_records():
    # Regression: the caller-tail lookup must not rescan a long non-final
    # record from every character (quadratic). 48 KiB keeps the old suffix
    # regex in multi-second territory while the fixed path is instant.
    big = '{"pad":"' + "x" * 48000 + '"}'
    text = "\x1e" + big + '\n\x1e{"id":"signal-012"}'
    result = compress_context(text, "signal-012", ccr=False, citations=False)
    assert not result.fail_open
    assert "signal-012" in result.compressed_text


def test_seq_eof_probe_rejects_nonfinite_constants():
    # ``NaN``/``Infinity``/``-Infinity`` are not JSON texts: the NDJSON
    # parser rejects them via ``parse_constant``, so the EOF completeness
    # probe must too — even whitespace-closed, a non-finite literal is
    # ambiguous rather than provably complete and earns no synthesized LF.
    from tameru.compress_context import _seq_eof_payload_complete

    for tail in ("NaN ", "Infinity ", "-Infinity ", "NaN"):
        assert not _seq_eof_payload_complete("\x1e" + tail)
    assert _seq_eof_payload_complete("\x1e123 ")
    assert not _seq_eof_payload_complete("\x1e123")
    assert _seq_eof_payload_complete('\x1e{"a": 1}')


def test_compress_context_nonfinite_seq_tail_stays_unterminated():
    # End to end on the text path: the same strictness keeps ``NaN`` from
    # earning the RFC 7464 LF that a complete whitespace-closed number
    # (``123 ``) still gets.
    lines = ["ERROR build needle failure code 42"] * 60
    text = "\n".join(lines) + "\n\x1eNaN "
    result = compress_context(text, "needle", ccr=False, citations=False)
    assert not result.fail_open
    assert result.compressed_text.endswith("\x1eNaN ")
    assert not result.compressed_text.endswith("\x1eNaN \n")

    closed = compress_context(
        "\n".join(lines) + "\n\x1e123 ", "needle", ccr=False, citations=False
    )
    assert not closed.fail_open
    assert closed.compressed_text.endswith("\x1e123 \n")
