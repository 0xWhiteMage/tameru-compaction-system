"""Regression tests for format detection when profile sampling truncates large inputs."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET

import pytest

from tameru import format_adapters
from tameru.compress_context import compress_context
from tameru.industrial import IndustrialLimits, industrial_preprocess, profile_input


def _large_json_object() -> str:
    payload = {
        "env": "prod",
        "items": [
            {"id": f"item-{i:04d}", "payload": "x" * 90}
            for i in range(320)
        ],
    }
    text = json.dumps(payload, indent=2)
    assert len(text) > 32_768
    return text


def _large_json_array() -> str:
    text = json.dumps(
        [{"id": i, "service": f"svc-{i:04d}", "note": "y" * 90} for i in range(350)],
        indent=2,
    )
    assert len(text) > 32_768
    return text


def _large_line_oriented_xml() -> str:
    children = [
        f'  <service name="svc-{i:04d}" port="8080" host="svc-{i:04d}.example.com" region="us-east-1"/>'
        for i in range(225)
    ]
    children.append(
        '  <service name="target-svc" port="9999" host="target.internal" region="us-east-1"/>'
    )
    children.extend(
        f'  <service name="svc-{i:04d}" port="8080" host="svc-{i:04d}.example.com" region="us-east-1"/>'
        for i in range(225, 450)
    )
    text = "<config>\n" + "\n".join(children) + "\n</config>"
    assert len(text) > 32_768
    return text


def _large_multiline_child_xml() -> str:
    blocks = ["<config>"]
    for i in range(300):
        blocks.append(f'  <service id="s{i:04d}">')
        blocks.append(f"    <host>node-{i:04d}.internal.example.com</host>")
        blocks.append(f"    <desc>{'x' * 60}</desc>")
        blocks.append("  </service>")
    blocks.append('  <service id="target-svc">\n    <host>target.internal</host>\n  </service>')
    blocks.append("</config>")
    text = "\n".join(blocks)
    assert len(text) > 32_768
    return text


def test_large_json_object_profile_detects_json():
    text = _large_json_object()
    profile = profile_input(text)
    assert profile.profile_truncated is True
    assert profile.sampled_chars == 32_768
    assert profile.format == "json"


def test_large_json_array_and_whitespace_wrapped_json_detect_json():
    text = "  \n" + _large_json_array() + "\n  "
    profile = profile_input(text)
    assert profile.profile_truncated is True
    assert profile.format == "json"


def test_large_single_line_json_detects_json():
    text = json.dumps({"records": [{"id": i, "v": "z" * 100} for i in range(350)]})
    assert len(text) > 32_768
    profile = profile_input(text)
    assert profile.profile_truncated is True
    assert profile.format == "json"


def test_large_line_oriented_xml_uses_xml_adapter_and_stays_valid():
    text = _large_line_oriented_xml()
    profile = profile_input(text)
    assert profile.profile_truncated is True
    assert profile.sampled_chars == 32_768
    assert profile.format == "xml"

    preprocessed = industrial_preprocess(text, "target-svc")
    assert preprocessed.applied is True
    assert preprocessed.format_result is not None
    assert preprocessed.format_result.format == "xml"
    assert preprocessed.format_result.kept_records == 1

    result = compress_context(text, "target-svc", ccr=False, citations=False)
    assert result.fail_open is False
    assert result.content_type == "xml"
    assert "[×" not in result.compressed_text
    assert "[last]" not in result.compressed_text
    root = ET.fromstring(result.compressed_text)
    assert root.tag == "config"
    assert [child.attrib.get("name") for child in root] == ["target-svc"]


def test_large_multiline_child_xml_profile_detects_xml():
    text = _large_multiline_child_xml()
    profile = profile_input(text)
    assert profile.profile_truncated is True
    assert profile.format == "xml"

    preprocessed = industrial_preprocess(text, "target-svc")
    assert preprocessed.applied is False
    assert preprocessed.format_result is not None
    assert preprocessed.format_result.format == "xml"
    assert preprocessed.format_result.reason == "child spans multiple lines"


def test_large_xml_with_late_dtd_detects_xml_without_parsing(monkeypatch):
    head_pad = "<!-- " + ("a" * 18_000) + " -->\n"
    tail_pad = "\n".join(f"  <item id='{i}'>{'b' * 80}</item>" for i in range(250))
    text = f"<?xml version='1.0'?>\n{head_pad}<!DOCTYPE root>\n<root>\n{tail_pad}\n  <item>needle</item>\n</root>"
    assert len(text) > 32_768

    def unexpected_parser(_value):
        raise AssertionError("XML with a DTD must not reach ET.fromstring")

    monkeypatch.setattr(format_adapters.ET, "fromstring", unexpected_parser)
    profile = profile_input(text)
    assert profile.format == "xml"

    preprocessed = industrial_preprocess(text, "needle", allow_reports=False)
    assert preprocessed.hard_fail_open is True
    assert "DTD/entity" in preprocessed.reason


def test_large_html_stays_html_not_xml():
    rows = [f"<div>row-{i:04d} {'h' * 80}</div>" for i in range(450)]
    text = "<!doctype html>\n<html>\n<body>\n" + "\n".join(rows) + "\n</body>\n</html>"
    assert len(text) > 32_768
    assert profile_input(text).format == "html"


def test_large_ndjson_stays_ndjson_not_json():
    text = "\n".join(
        json.dumps({"id": i, "payload": "n" * 90})
        for i in range(400)
    )
    assert len(text) > 32_768
    assert profile_input(text).format == "ndjson"


def test_json_array_splice_with_comma_free_final_object_stays_json():
    rows = [
        json.dumps({"id": i, "payload": "x" * 90}, separators=(",", ":"))
        for i in range(120)
    ]
    rows[60] = json.dumps({"id": 60, "payload": "splice-hit"}, separators=(",", ":"))
    text = "[\n" + ",\n".join(rows) + "\n]"
    limits = IndustrialLimits(max_profile_chars=64)
    sample = text[:64] + text[-64:]
    # The head+tail splice misclassifies as NDJSON, while the full valid
    # JSON array does not.
    assert format_adapters._looks_ndjson(sample)
    assert not format_adapters._looks_ndjson(text)
    profile = profile_input(text, limits)
    assert profile.profile_truncated is True
    assert profile.format == "json"
    preprocessed = industrial_preprocess(text, "splice-hit", limits)
    assert preprocessed.hard_fail_open is False
    assert preprocessed.format_result is not None
    assert preprocessed.format_result.format == "json"


def test_large_malformed_json_and_xml_are_not_misclassified():
    bad_json = '{"items": [' + ",".join(f'{{"id": {i}, "v": "{"x" * 80}"}}' for i in range(400)) + " BROKEN}"
    assert len(bad_json) > 32_768
    assert profile_input(bad_json).format != "json"

    bad_xml = "<root>\n" + "\n".join(f"  <item id='{i}'>{'x' * 80}</item>" for i in range(400)) + "\n<unclosed>\n</root>"
    assert len(bad_xml) > 32_768
    assert profile_input(bad_xml).format != "xml"


def test_over_limit_input_skips_full_document_parse(monkeypatch):
    text = _large_json_object()
    full_len = len(text)
    orig_loads = format_adapters._json_loads

    def guarded_loads(value: str):
        if len(value) == full_len:
            raise AssertionError("over-limit input must not trigger full-document JSON parse")
        return orig_loads(value)

    monkeypatch.setattr(format_adapters, "_json_loads", guarded_loads)
    limits = IndustrialLimits(max_input_chars=1024, max_profile_chars=64)
    profile = profile_input(text, limits)
    assert "character limit exceeded" in profile.limit_reason


def test_custom_small_profile_window_still_detects_json_and_xml():
    limits = IndustrialLimits(max_profile_chars=64)

    small_json = json.dumps({"items": [{"id": i, "val": "a" * 30} for i in range(20)]}, indent=2)
    assert len(small_json) > 128
    p_json = profile_input(small_json, limits)
    assert p_json.profile_truncated is True
    assert p_json.sampled_chars == 128
    assert p_json.format == "json"

    small_xml = "<root>\n" + "\n".join(f"  <item id='{i}'>{'b' * 30}</item>" for i in range(15)) + "\n</root>"
    assert len(small_xml) > 128
    p_xml = profile_input(small_xml, limits)
    assert p_xml.profile_truncated is True
    assert p_xml.sampled_chars == 128
    assert p_xml.format == "xml"
