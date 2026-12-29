"""Regression tests for multiline YAML flow collections ([...] and {...})."""
from __future__ import annotations

from tameru.compress_context import compress_context
from tameru.format_adapters import FormatLimits, adapt_format


def _doc_with_flow_sequence() -> str:
    return (
        "regions: [\n"
        "  tokyo,\n"
        "  osaka\n"
        "]\n"
        "config:\n"
        "  option: enabled\n"
        + "".join(f"spare{i}: unneeded setting\n" for i in range(50))
    )


def test_adapt_yaml_keeps_complete_multiline_flow_sequence_on_inner_match():
    source = _doc_with_flow_sequence()
    result = adapt_format(source, "tokyo", FormatLimits(), format_name="yaml")
    assert result.applied
    assert result.structurally_valid
    assert result.text == "regions: [\n  tokyo,\n  osaka\n]"


def test_adapt_yaml_keeps_complete_multiline_flow_sequence_on_key_match():
    source = _doc_with_flow_sequence()
    result = adapt_format(source, "regions", FormatLimits(), format_name="yaml")
    assert result.applied
    assert result.structurally_valid
    assert result.text == "regions: [\n  tokyo,\n  osaka\n]"


def test_compress_context_keeps_complete_multiline_flow_sequence():
    source = _doc_with_flow_sequence()
    result = compress_context(source, "tokyo", ccr=False, citations=False)
    assert not result.fail_open
    assert result.compressed_text == "regions: [\n  tokyo,\n  osaka\n]"


def test_compress_context_does_not_restore_unclosed_flow_opener_on_unrelated_query():
    source = _doc_with_flow_sequence()
    result = compress_context(source, "option", ccr=False, citations=False)
    assert not result.fail_open
    assert result.compressed_text == "config:\n  option: enabled"


def test_adapt_yaml_keeps_complete_multiline_flow_mapping():
    source = (
        "endpoint: {\n"
        "  host: tokyo,\n"
        "  port: 8080\n"
        "}\n"
        "config:\n"
        "  option: enabled\n"
        + "".join(f"spare{i}: unneeded setting\n" for i in range(20))
    )
    for query in ("tokyo", "endpoint"):
        result = adapt_format(source, query, FormatLimits(), format_name="yaml")
        assert result.applied
        assert result.structurally_valid
        assert result.text == "endpoint: {\n  host: tokyo,\n  port: 8080\n}"


def test_adapt_yaml_handles_nested_flow_collections_strings_and_comments():
    source = (
        "matrix: [ # comment with ]\n"
        "  \"quoted ] bracket\",\n"
        "  'don''t ] break',\n"
        "  plain don't break,\n"
        "  {\n"
        "    region: tokyo,\n"
        "    replicas: 2\n"
        "  }\n"
        "]\n"
        "config:\n"
        "  option: enabled\n"
        + "".join(f"spare{i}: unneeded setting\n" for i in range(20))
    )
    result = adapt_format(source, "tokyo", FormatLimits(), format_name="yaml")
    assert result.applied
    assert result.structurally_valid
    assert result.text.startswith("matrix: [ # comment with ]\n")
    assert result.text.endswith("\n]")
    assert "region: tokyo," in result.text


def test_adapt_yaml_keeps_sequence_item_multiline_flow_collection():
    source = (
        "clusters:\n"
        "  - [\n"
        "    tokyo,\n"
        "    osaka\n"
        "  ]\n"
        "  - [\n"
        "    london\n"
        "  ]\n"
        "other:\n"
        "  enabled: true\n"
    )
    result = adapt_format(source, "tokyo", FormatLimits(), format_name="yaml")
    assert result.applied
    assert result.structurally_valid
    assert result.text == "clusters:\n  - [\n    tokyo,\n    osaka\n  ]"


def test_adapt_yaml_ignores_bracket_in_plain_scalar():
    source = (
        "message: error [unclosed\n"
        "config:\n"
        "  option: enabled\n"
        "  needle: target-val\n"
        "other:\n"
        "  unused: 1\n"
    )
    result = adapt_format(source, "target-val", FormatLimits(), format_name="yaml")
    assert result.applied
    assert result.structurally_valid
    assert result.text == "config:\n  option: enabled\n  needle: target-val"


def test_adapt_yaml_fails_open_on_unbalanced_flow_collection():
    source = (
        "regions: [\n"
        "  tokyo,\n"
        "  osaka\n"
        "config:\n"
        "  option: enabled\n"
        + "".join(f"spare{i}: unneeded setting\n" for i in range(20))
    )
    result = adapt_format(source, "tokyo", FormatLimits(), format_name="yaml")
    assert not result.applied
    assert not result.structurally_valid
    assert result.text == source

    compressed = compress_context(source, "tokyo", ccr=False, citations=False)
    assert compressed.fail_open
    assert compressed.compressed_text == source
