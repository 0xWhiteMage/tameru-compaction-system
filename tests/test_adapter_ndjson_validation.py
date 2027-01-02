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


def test_ndjson_matches_escaped_slash_mixed_and_all_escaped():
    unescaped = '{"id":1,"path":"src/app.py"}'
    escaped = '{"id":2,"path":"src\\/app.py"}'
    other = '{"id":3,"path":"other.py"}'

    mixed = adapt_format(
        "\n".join((unescaped, escaped, other)),
        "src/app.py",
        format_name="ndjson",
        allow_reports=False,
    )
    assert mixed.applied and mixed.structurally_valid
    assert (mixed.total_records, mixed.kept_records) == (3, 2)
    assert mixed.text == f"{unescaped}\n{escaped}"

    all_escaped = adapt_format(
        "\n".join((escaped, other)),
        "src/app.py",
        format_name="ndjson",
        allow_reports=False,
    )
    assert all_escaped.applied and all_escaped.structurally_valid
    assert (all_escaped.total_records, all_escaped.kept_records) == (2, 1)
    assert all_escaped.text == escaped


def test_ndjson_matches_unicode_escaped_values_keys_and_rfc7464():
    ascii_escaped = '{"id":1,"msg":"\\u0066orbidden"}'
    key_escaped = '{"\\u0066orbidden":2}'
    other = '{"id":3,"msg":"ordinary"}'
    result = adapt_format(
        "\n".join((ascii_escaped, key_escaped, other)),
        "forbidden",
        format_name="ndjson",
        allow_reports=False,
    )
    assert result.applied and result.structurally_valid
    assert (result.total_records, result.kept_records) == (3, 2)
    assert result.text == f"{ascii_escaped}\n{key_escaped}"

    for ensure_ascii in (False, True):
        target = json.dumps({"id": 1, "msg": "café"}, ensure_ascii=ensure_ascii)
        quiet = json.dumps({"id": 2, "msg": "ordinary"}, ensure_ascii=ensure_ascii)
        res = adapt_format(f"{target}\n{quiet}", "café", format_name="ndjson", allow_reports=False)
        assert res.applied and res.kept_records == 1
        assert res.text == target

    framed_target = '\x1e{"id":1,"nested":[{"path":"src\\/app.py"}]}'
    framed_other = '\x1e{"id":2,"nested":[{"path":"other.py"}]}'
    framed = adapt_format(
        f"{framed_target}\n{framed_other}\n",
        "src/app.py",
        format_name="ndjson",
        allow_reports=False,
    )
    assert framed.applied and framed.kept_records == 1
    assert framed.text == f"{framed_target}\n"


def test_ndjson_matches_control_escapes_and_deep_nesting():
    newline_escaped = '{"id":1,"msg":"first\\nneedle"}'
    tab_escaped = '{"id":2,"msg":"first\\tneedle"}'
    other = '{"id":3,"msg":"ordinary"}'
    res = adapt_format(
        "\n".join((newline_escaped, tab_escaped, other)),
        "needle",
        format_name="ndjson",
        allow_reports=False,
    )
    assert res.applied and res.kept_records == 2
    assert res.text == f"{newline_escaped}\n{tab_escaped}"

    deep_target = "[" * 600 + '"\\u0066orbidden"' + "]" * 600
    deep_res = adapt_format(
        f'{deep_target}\n{{"id":2,"msg":"ordinary"}}',
        "forbidden",
        format_name="ndjson",
        allow_reports=False,
    )
    assert deep_res.applied and deep_res.kept_records == 1
    assert deep_res.text == deep_target


def test_ndjson_escaped_negative_and_end_to_end_compression():
    unrelated_escaped = '{"id":1,"path":"src\\/other.py"}\n{"id":2,"msg":"\\u0061lpha"}'
    declined = adapt_format(
        unrelated_escaped,
        "src/app.py",
        format_name="ndjson",
        allow_reports=False,
    )
    assert not declined.applied
    assert declined.text == unrelated_escaped

    rows = [f'{{"id":{i},"path":"pkg/mod_{i:02}.py"}}' for i in range(40)]
    rows[10] = '{"id":10,"path":"src/app.py"}'
    rows[25] = '{"id":25,"path":"src\\/app.py"}'
    source = "\n".join(rows)
    compressed = compress_context(source, "src/app.py", ccr=False, citations=False)
    assert not compressed.fail_open
    assert rows[10] in compressed.compressed_text
    assert rows[25] in compressed.compressed_text
    assert "pkg/mod_15.py" not in compressed.compressed_text
