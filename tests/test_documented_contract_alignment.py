import json
import re

import pytest

from tameru.compress_context import (
    _compact_progress_lines,
    _count_pin_block_occurrences,
    _count_pin_block_occurrences_many,
    _PIN_VERIFY_MAX_STATES,
    _fold_repeated_sentences,
    _fold_trace_run,
    compress_context,
    preprocess_logs,
    route_content_type,
)
from tameru.transcript import apply_extractive_tool_prune


@pytest.mark.parametrize("ensure_ascii", [False, True])
def test_unicode_json_is_routed_as_json_and_preserves_related_value(ensure_ascii):
    data = {"项目": [{"名称": f"サービス{i}", "ポート": i} for i in range(20)]}
    data["项目"][12] = {"名称": "本番データベース", "ポート": 5432}
    text = json.dumps(data, indent=2, ensure_ascii=ensure_ascii)

    assert route_content_type(text.split("\n")) == "json"
    result = compress_context(
        text,
        "本番データベース のポートは何ですか？",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    assert "本番データベース" in result.compressed_text
    assert "5432" in result.compressed_text


def test_possessive_attribute_term_cannot_select_the_wrong_record():
    cities = [
        {"name": f"city-{i}", "population": 1000 + i, "notes": "ordinary notes"}
        for i in range(40)
    ]
    cities[8] = {"name": "Paris", "population": 2140000, "notes": "ordinary notes"}
    cities[20] = {"name": "Lyon", "population": 520000, "notes": "人口密度のメモ"}
    text = json.dumps({"cities": cities}, indent=2)

    result = compress_context(
        text,
        "巴黎的人口是多少？",
        ccr=False,
        citations=False,
    )

    assert result.fail_open or (
        "Paris" in result.compressed_text and "2140000" in result.compressed_text
    )


def test_nested_json_record_keeps_the_values_it_identifies():
    services = {f"host-{i}": {"port": 1000 + i, "enabled": False} for i in range(200)}
    services["db-prod-01"] = {"port": 5432, "enabled": True}
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    assert '"db-prod-01"' in result.compressed_text
    assert '"port": 5432' in result.compressed_text
    assert '"enabled": true' in result.compressed_text


def test_small_json_record_catalog_preserves_the_selected_record_body():
    services = {
        "host-a": {"port": 1001, "enabled": False},
        "db-prod-01": {"port": 5432, "enabled": True},
        "host-z": {"port": 1999, "enabled": False},
    }
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    assert '"db-prod-01"' in result.compressed_text
    assert '"port": 5432' in result.compressed_text
    assert '"enabled": true' in result.compressed_text


def test_json_catalog_keeps_value_matched_record_when_key_match_is_incomplete():
    services = {
        "db-prod-01-backup": {"port": 15432},
        "primary": {"service": "db-prod-01", "port": 5432},
    }
    services.update({f"host-{i}": {"port": 1000 + i} for i in range(100)})
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    assert '"db-prod-01-backup"' in result.compressed_text
    assert '"primary"' in result.compressed_text
    assert '"service": "db-prod-01"' in result.compressed_text
    assert '"port": 5432' in result.compressed_text


@pytest.mark.parametrize("nested", [False, True])
def test_json_field_lookup_keeps_scalar_record_unit(nested):
    record = {
        "timeout_ms": 5,
        "unit": "milliseconds",
        "service": "api",
        "note": "x" * 300,
    }
    if nested:
        record["options"] = {"retries": 3}
    text = json.dumps(record, indent=2)

    result = compress_context(
        text,
        "What timeout_ms is configured?",
        ccr=False,
        citations=False,
    )

    assert '"timeout_ms": 5' in result.compressed_text
    assert '"unit": "milliseconds"' in result.compressed_text


def test_fixed_budget_json_record_too_large_fails_open():
    matching_record = {
        "port": 5432,
        **{f"field_{i}": f"value_{i}_" + "x" * 20 for i in range(100)},
    }
    services = {"db-prod-01": matching_record}
    services.update({f"host-{i}": {"port": 1000 + i} for i in range(30)})
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        mode="fixed",
        budget_ratio=0.1,
        ccr=False,
        citations=False,
    )

    assert result.fail_open
    assert result.compressed_text == text


def test_fixed_budget_json_record_that_fits_still_compresses():
    services = {
        f"host-{i}": {"port": 1000 + i, "enabled": False}
        for i in range(200)
    }
    services["db-prod-01"] = {"port": 5432, "enabled": True}
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        mode="fixed",
        budget_ratio=0.1,
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    assert '"port": 5432' in result.compressed_text


def test_wide_json_record_selected_by_nested_name_keeps_all_fields():
    services = {
        f"service-{i}": {
            "identity": {"name": f"service-{i}"},
            "timeout": {"seconds": i},
        }
        for i in range(20)
    }
    services["service-7"] = {
        "identity": {"name": "db-prod-01"},
        "timeout": {"seconds": 30},
        **{f"section-{i}": {"value": i} for i in range(10)},
    }
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What timeout does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert result.fail_open or (
        "db-prod-01" in result.compressed_text
        and '"seconds": 30' in result.compressed_text
        and '"section-9"' in result.compressed_text
    )


def test_selected_json_record_is_retained_complete():
    record = {
        "port": 5432,
        "details": [
            {"name": "db-prod-01-detail", "value": 1},
            {"name": "unrelated-detail", "value": 2},
        ],
        "nullable": None,
        "empty": [],
        "enabled": True,
    }
    services = {"db-prod-01": record}
    services.update({f"host-{i}": {"port": 1000 + i} for i in range(30)})
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]["db-prod-01"]
    assert retained == record


def test_json_catalog_records_stay_complete_when_every_entry_matches():
    records = {
        "db-prod-01-a": {
            "port": 5432,
            "nullable": None,
            "empty": [],
            "details": [{"name": "first"}],
        },
        "db-prod-01-b": {
            "port": 5433,
            "nullable": None,
            "empty": [],
            "details": [{"name": "second"}],
        },
    }
    text = json.dumps({"services": records}, indent=2)

    result = compress_context(text, "db-prod-01", ccr=False, citations=False)

    assert not result.fail_open
    assert json.loads(result.compressed_text)["services"] == records


def test_json_catalog_checks_value_matches_for_every_requested_selector():
    key_record = {
        "port": 5432,
        "nullable": None,
        "empty": [],
        "details": [{"name": "key-detail"}],
    }
    value_record = {
        "port": 6379,
        "primary": "cache-redis-01",
        "nullable": None,
        "empty": [],
        "details": [{"name": "value-detail"}],
    }
    records = {"db-prod-01": key_record, "analytics": value_record}
    records.update({f"host-{i}": {"port": 1000 + i} for i in range(30)})
    text = json.dumps({"services": records}, indent=2)

    result = compress_context(
        text,
        "What ports do db-prod-01 and cache-redis-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["db-prod-01"] == key_record
    assert retained["analytics"] == value_record


def test_json_catalog_retains_value_only_matched_record_complete():
    selected = {
        "service": "db-prod-01",
        "port": 5432,
        "nullable": None,
        "empty": [],
        "details": [{"name": "detail"}],
    }
    records = {"primary": selected}
    records.update(
        {
            f"host-{i}": {
                "port": 1000 + i,
                "note": "ordinary padding words " * 20,
            }
            for i in range(30)
        }
    )
    text = json.dumps({"services": records}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["primary"] == selected


def test_json_catalog_shared_attribute_key_does_not_select_every_sibling():
    selected = {
        "tls_version": "1.3",
        "port": 5432,
        "nullable": None,
        "empty": [],
    }
    records = {"db-prod-01": selected}
    records.update(
        {
            f"host-{i}": {"tls_version": "1.2", "port": 1000 + i}
            for i in range(30)
        }
    )
    text = json.dumps({"services": records}, indent=2)

    result = compress_context(
        text,
        "What tls_version does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["db-prod-01"] == selected
    assert "host-0" not in retained


def test_json_catalog_retains_outer_and_nested_record_key_matches():
    outer_record = {
        "port": 5432,
        "nullable": None,
        "empty": [],
    }
    nested_record = {
        "port": 6379,
        "nullable": None,
        "empty": [],
    }
    group = {"nodes": {"cache-redis-01": nested_record}}
    records = {"db-prod-01": outer_record, "group-a": group}
    records.update({f"host-{i}": {"port": 1000 + i} for i in range(30)})
    text = json.dumps({"services": records}, indent=2)

    result = compress_context(
        text,
        "What ports do db-prod-01 and cache-redis-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["db-prod-01"] == outer_record
    assert retained["group-a"] == group


def test_json_record_sections_are_not_split_as_a_catalogue():
    record = {
        "metadata": {
            "name": "db-prod-01",
            "note": "ordinary padding words " * 20,
        },
        "spec": {
            "replicas": 3,
            "note": "ordinary padding words " * 20,
        },
    }
    text = json.dumps(record, indent=2)

    result = compress_context(
        text,
        "How many replicas does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)
    assert retained["spec"]["replicas"] == 3


def test_uncertain_json_catalog_scan_preserves_the_complete_selected_record():
    selected = {
        "port": 5432,
        "nullable": None,
        "empty": [],
        "details": [{"name": "detail"}],
    }
    sibling = {
        f"field-{i}": "ordinary padding words " * 20
        for i in range(2100)
    }
    text = json.dumps(
        {"services": {"db-prod-01": selected, "sibling": sibling}},
        indent=2,
    )

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    retained = json.loads(result.compressed_text)["services"]["db-prod-01"]
    assert retained == selected


def test_json_catalog_preserves_a_pinned_record_while_compressing():
    pinned_record = {
        "port": 1007,
        "token": "pinned-token",
        "nullable": None,
        "empty": [],
    }
    services = {"db-prod-01": {"port": 5432}}
    services.update({f"host-{i}": {"port": 1000 + i, "token": "x"} for i in range(30)})
    services["host-7"] = pinned_record
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-token"],
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert "db-prod-01" in retained
    assert retained["host-7"] == pinned_record
    assert "host-0" not in retained


@pytest.mark.parametrize(
    "pin_pattern", ['"host-7"', '1007,\\s{0,8}"token"', "null", "true"]
)
def test_json_catalog_preserves_source_spelling_pins(pin_pattern):
    pinned_record = {"port": 1007, "token": "pinned-token", "nullable": None, "enabled": True}
    services = {"db-prod-01": {"port": 5432}}
    services.update({f"host-{i}": {"port": 1000 + i, "token": "x"} for i in range(30)})
    services["host-7"] = pinned_record
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
        pin_patterns=[pin_pattern],
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["host-7"] == pinned_record
    assert "host-0" not in retained


@pytest.mark.parametrize("pin_kind", ["pattern", "recent"])
def test_repeated_log_preprocessing_does_not_fold_pinned_blocks(pin_kind):
    blocks = []
    for i in range(30):
        blocks.append(
            f"BLOCK{i} start\n"
            + "\n".join(f"BLOCK{i} detail {j} routine output text" for j in range(8))
        )
    text = "\n\n".join(blocks)
    kwargs = {"pin_patterns": ["BLOCK0 start"]} if pin_kind == "pattern" else {"pin_recent": 1}

    result = compress_context(
        text,
        "What happened in BLOCK7?",
        ccr=False,
        citations=False,
        **kwargs,
    )

    assert not result.fail_open
    assert blocks[0] in result.compressed_text
    assert blocks[7] in result.compressed_text
    if pin_kind == "recent":
        assert blocks[-1] in result.compressed_text
    assert "BLOCK1 start" not in result.compressed_text


@pytest.mark.parametrize("pin_kind", ["pattern", "recent"])
def test_pinned_log_preprocessing_keeps_unpinned_repeat_counts(pin_kind):
    parts = []
    for group in range(8):
        rows = [
            f"INFO connection db-1 disconnect event seq={group * 10 + i}"
            for i in range(10)
        ]
        if group == 7:
            rows.append("INFO connection db-1 recovered after retry")
        parts.append("\n".join(rows))
    text = "monitor start\n\n" + "\n\n".join(parts)
    kwargs = {"pin_patterns": ["monitor start"]} if pin_kind == "pattern" else {"pin_recent": 1}

    result = compress_context(
        text,
        "How many disconnect events did db-1 have?",
        ccr=False,
        citations=False,
        **kwargs,
    )

    assert not result.fail_open
    assert "[×80] INFO connection db-1 disconnect event" in result.compressed_text
    assert "recovered after retry" in result.compressed_text


@pytest.mark.parametrize("pin_kind", ["pattern", "recent"])
def test_csv_pins_survive_structured_row_reduction(pin_kind):
    text = "id,name,amount,region\n" + "\n".join(
        f'{i},cust{i},{i * 3.5:.2f},{["eu", "us", "ap"][i % 3]}'
        for i in range(300)
    )
    kwargs = {"pin_patterns": ["299,cust299"]} if pin_kind == "pattern" else {"pin_recent": 1}

    result = compress_context(
        text,
        "customer cust42 amount",
        ccr=False,
        citations=False,
        **kwargs,
    )

    assert not result.fail_open
    assert "42,cust42,147.00,eu" in result.compressed_text
    assert "299,cust299,1046.50,ap" in result.compressed_text
    if pin_kind == "recent":
        assert "0,cust0,0.00,eu" in result.compressed_text
    assert len(result.compressed_text) < len(text)


def test_pinned_repeat_copy_is_verbatim_and_not_counted():
    lines = ["INFO repeated event value"] * 6

    assert preprocess_logs(lines, "", pinned_source_indices=frozenset({2})) == [
        "[×5] INFO repeated event value",
        "INFO repeated event value",
    ]


def test_progress_compaction_skips_only_pinned_lines():
    pinned = "." * 50
    unpinned = "F" + "." * 49

    got = _compact_progress_lines([pinned, unpinned], frozenset({0}))

    assert got[0] == pinned
    assert got[1].startswith("[progress x50:")


def test_pinned_trace_frame_and_repeated_prose_line_are_not_folded():
    trace = ["Traceback (most recent call last):"]
    trace.extend(f'  File "app{i}.py", line {i}, in worker' for i in range(6))
    trace.append("RuntimeError: boom")
    got = preprocess_logs(trace, "", pinned_source_indices=frozenset({4}))
    assert '  File "app3.py", line 3, in worker' in got

    repeated = "alpha beta gamma delta " * 5
    assert _fold_repeated_sentences([repeated], frozenset({0})) == [repeated]


def test_multiline_csv_record_fails_open_with_pins():
    rows = ["id,note", '1,"start alpha\n\nmiddle beta\nend gamma"']
    rows.extend(f"{i + 2},routine{i}" for i in range(20))
    text = "\n".join(rows) + "\n"

    result = compress_context(
        text,
        "find beta in note",
        pin_patterns=["id,note"],
        ccr=False,
        citations=False,
    )

    assert result.fail_open
    assert result.compressed_text == text
    assert "pinned multiline delimited records" in result.reasons[0]


def test_trace_pins_do_not_consume_query_frame_slots():
    run = [
        f'  File "/x/site-packages/fw{i}.py", line {i}, in fw'
        for i in range(12)
    ]

    folded, _ = _fold_trace_run(
        run,
        list(range(12)),
        list(range(12)),
        {5},
        pinned_src=frozenset({2, 3}),
    )

    assert '  File "/x/site-packages/fw5.py", line 5, in fw' in folded
    assert '  File "/x/site-packages/fw2.py", line 2, in fw' in folded


def test_progress_compaction_preserves_toml_multiline_value_lines():
    divider = "." * 50
    lines = ['key = """', divider, '"""', divider]

    got = _compact_progress_lines(lines)

    assert got[1] == divider
    assert got[3].startswith("[progress x50:")


def test_pin_occurrence_count_requires_whole_line_blocks():
    assert _count_pin_block_occurrences("xab\nab", "ab") == 1
    assert _count_pin_block_occurrences("abx\nab", "ab") == 1
    assert _count_pin_block_occurrences("ab\nab", "ab") == 2
    # The first ``a\na`` in ``xa\na`` is a partial mid-line lookalike;
    # skipping past it must not hide the intact pinned block after it.
    assert _count_pin_block_occurrences("xa\na\na", "a\na") == 1
    # Valid whole-line occurrences may overlap: the first ``a\na`` ends on
    # the middle line, and the second starts there. Counting must not consume
    # the first match in a way that hides the second line-aligned start.
    assert _count_pin_block_occurrences("a\na\na", "a\na") == 2


def test_pin_verification_counts_overlaps_within_combined_work_bound():
    counts = _count_pin_block_occurrences_many("a\na\na", ("a\na",), 1000, 100)

    assert counts == {"a\na": 2}
    assert _count_pin_block_occurrences_many("a\na\na", ("a\na",), 3, 100) is None


def test_pin_verifier_budget_covers_matcher_construction():
    assert _count_pin_block_occurrences_many("", ("abcdef",), 3, 100) is None
    assert _count_pin_block_occurrences_many("ab", ("ab",), 100, 3) == {"ab": 1}
    assert _count_pin_block_occurrences_many("abc", ("abc",), 100, 3) is None


def test_pin_verifier_memory_cap_precedes_matcher_allocation():
    import tracemalloc

    tracemalloc.start()
    try:
        result = _count_pin_block_occurrences_many("x", ("a" * 4096,), 100000, 4)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result is None
    assert peak < 100_000


def test_pin_verifier_peak_memory_at_state_cap():
    import tracemalloc

    part = "a" * (_PIN_VERIFY_MAX_STATES - 1)
    tracemalloc.start()
    try:
        result = _count_pin_block_occurrences_many(
            "", (part,), 10_000_000, _PIN_VERIFY_MAX_STATES
        )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result == {part: 0}
    assert peak < 32 * 1024 * 1024


def test_pin_verification_end_to_end_at_and_above_state_cap():
    rest = "\n\n".join(
        f"B{i} start\n"
        + "\n".join(f"B{i} detail {j} routine output text" for j in range(8))
        for i in range(400)
    )

    outcomes = []
    for width in (_PIN_VERIFY_MAX_STATES - 1, _PIN_VERIFY_MAX_STATES):
        pinned = "P" + "x" * (width - 1)
        text = pinned + "\n\n" + rest
        result = compress_context(
            text,
            "What happened in B7?",
            ccr=False,
            citations=False,
            pin_patterns=["Pxxx"],
            min_savings_ratio=0.0,
        )
        outcomes.append((result, text, pinned))

    at_cap, _, at_cap_pin = outcomes[0]
    above_cap, above_text, _ = outcomes[1]
    assert not at_cap.fail_open
    assert at_cap_pin in at_cap.compressed_text
    assert above_cap.fail_open
    assert above_cap.compressed_text == above_text


def test_pin_verification_end_to_end_at_and_above_work_cap(monkeypatch):
    blocks = []
    for i in range(30):
        blocks.append(
            f"BLOCK{i} start\n"
            + "\n".join(f"BLOCK{i} detail {j} routine output text" for j in range(8))
        )
    text = "\n\n".join(blocks)
    kwargs = {
        "ccr": False,
        "citations": False,
        "pin_patterns": ["BLOCK0 start"],
    }
    control = compress_context(text, "What happened in BLOCK7?", **kwargs)
    assert not control.fail_open

    low, high = 0, 100_000
    while low < high:
        middle = (low + high) // 2
        if _count_pin_block_occurrences_many(
            control.compressed_text, (blocks[0],), middle, 1000
        ) is None:
            low = middle + 1
        else:
            high = middle

    monkeypatch.setattr("tameru.compress_context._PIN_VERIFY_MAX_WORK", low)
    at_cap = compress_context(text, "What happened in BLOCK7?", **kwargs)
    assert not at_cap.fail_open
    assert at_cap.compressed_text == control.compressed_text

    monkeypatch.setattr("tameru.compress_context._PIN_VERIFY_MAX_WORK", low - 1)
    above_cap = compress_context(text, "What happened in BLOCK7?", **kwargs)
    assert above_cap.fail_open
    assert above_cap.compressed_text == text


def test_pin_verification_work_bound_fails_open(monkeypatch):
    blocks = []
    for i in range(30):
        blocks.append(
            f"BLOCK{i} start\n"
            + "\n".join(f"BLOCK{i} detail {j} routine output text" for j in range(8))
        )
    text = "\n\n".join(blocks)
    kwargs = {
        "ccr": False,
        "citations": False,
        "pin_patterns": ["BLOCK0 start"],
    }
    control = compress_context(text, "What happened in BLOCK7?", **kwargs)
    assert not control.fail_open

    monkeypatch.setattr("tameru.compress_context._PIN_VERIFY_MAX_WORK", 1)
    limited = compress_context(text, "What happened in BLOCK7?", **kwargs)

    assert limited.fail_open
    assert limited.compressed_text == text


def test_carriage_return_csv_with_pins_still_compresses_single_line_records():
    rows = ["id,name"] + [f"{i},cust{i}" for i in range(200)]

    result = compress_context(
        "\r".join(rows),
        "customer cust42",
        pin_patterns=["199,cust199"],
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    assert "42,cust42" in result.compressed_text
    assert "199,cust199" in result.compressed_text


def test_block_anchored_json_pin_loss_fails_open():
    services = {"db-prod-01": {"port": 5432}}
    services.update({f"host-{i}": {"port": 1000 + i, "token": "x"} for i in range(30)})
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
        pin_patterns=[r'"host-1": \{$'],
    )

    assert result.fail_open
    assert result.compressed_text == text


def test_pin_inside_json_record_preserves_the_complete_record():
    record = {
        "name": "db-prod-01",
        "port": 5432,
        "token": "pinned-token",
        "details": {"nullable": None, "empty": []},
        "spec": {"replicas": 3, "nullable": None, "empty": []},
    }
    text = json.dumps({"record": record}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-token"],
    )

    assert not result.fail_open
    assert json.loads(result.compressed_text)["record"] == record


def test_two_entry_json_catalog_preserves_complete_value_matched_record():
    wanted = {
        "host": "db-prod-01",
        "port": 5432,
        "nullable": None,
        "empty": [],
        "nested": {"enabled": True},
    }
    catalogue = {
        "first": wanted,
        "second": {"host": "cache-01", "port": 6379, "nullable": None, "empty": []},
    }
    text = json.dumps({"services": catalogue}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["first"] == wanted
    assert "second" not in retained


def test_pin_in_two_entry_json_catalogue_omits_the_unmatched_sibling():
    text = json.dumps(
        {
            "outer": {
                "name": "db-prod-01",
                "services": {
                    "first": {"token": "pinned-token", "nullable": None},
                    "second": {"token": "x", "nullable": None},
                },
            }
        },
        indent=2,
    )

    result = compress_context(
        text,
        "What is db-prod-01?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-token"],
    )

    assert not result.fail_open
    services = json.loads(result.compressed_text)["outer"]["services"]
    assert services["first"] == {"token": "pinned-token", "nullable": None}
    assert "second" not in services


def test_block_local_pin_count_counts_repeated_matches():
    from tameru.compress_context import _pin_pattern_block_match_counts

    text = "    \"host-1\": {\n      \"token\": \"same\"\n    },\n    \"host-2\": {"
    counts = _pin_pattern_block_match_counts(text, re.compile(r"host-\d"))

    assert counts == {"host-1": 1, "host-2": 1}


def test_block_local_pin_spans_are_not_interchangeable():
    from tameru.compress_context import _pin_pattern_block_match_counts

    expression = re.compile(r"host-\d")
    source = "    \"host-1\": {\n      \"token\": \"same\"\n    },\n    \"host-2\": {"
    compressed = "    \"host-1\": {\n      \"token\": \"same\"\n    },\n    \"host-3\": {"
    compressed_counts = _pin_pattern_block_match_counts(compressed, expression)

    assert any(
        compressed_counts[span] < count
        for span, count in _pin_pattern_block_match_counts(source, expression).items()
    )


def test_block_local_pin_spans_compare_crlf_and_lf_renderings():
    from tameru.compress_context import _pin_pattern_block_match_counts

    expression = re.compile(r'same\n\s+"host-2"')
    source = '      "token": "same"\r\n    "host-2": {'
    compressed = '      "token": "same"\n    "host-2": {'

    assert _pin_pattern_block_match_counts(
        source, expression
    ) == _pin_pattern_block_match_counts(compressed, expression)


def test_invalid_restored_ndjson_returns_original(monkeypatch):
    import tameru.compress_context as cc

    source = '{"host":"db-prod-01","port":5432}\n{"host":"cache-01","port":6379}'
    invalid = '{"host":"db-prod-01","port":5432}\n{"host":"cache-01",'
    monkeypatch.setattr(
        cc, "_crush_json_text", lambda _text, _query: invalid.split("\n", 1)[0]
    )
    monkeypatch.setattr(cc, "_restore_fact_lines", lambda _before, _after: invalid)

    assert cc.preprocess_json(source, "What port does db-prod-01 use?") == source


def test_root_json_record_with_own_pin_remains_complete():
    record = {
        "name": "db-prod-01",
        "token": "pinned-token",
        "spec": {"nullable": None, "empty": []},
    }
    text = json.dumps(record, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-token"],
    )

    assert json.loads(result.compressed_text) == record


def test_nested_json_pin_preserves_the_enclosing_record_when_not_in_a_catalogue():
    record = {
        "name": "db-prod-01",
        "port": 5432,
        "details": {"token": "pinned-token"},
        "spec": {"replicas": 3, "nullable": None, "empty": []},
    }
    text = json.dumps({"record": record}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-token"],
    )

    assert not result.fail_open
    assert json.loads(result.compressed_text)["record"] == record


def test_pin_in_scalar_json_array_selects_only_matching_items():
    record = {
        "name": "db-prod-01",
        "aliases": ["pinned-alias"] + [f"alias-{i}" for i in range(20)],
        "spec": {"nullable": None, "empty": []},
    }
    text = json.dumps({"record": record}, indent=2)

    result = compress_context(
        text,
        "What is db-prod-01?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-alias"],
    )

    assert not result.fail_open
    compressed_record = json.loads(result.compressed_text)["record"]
    aliases = compressed_record["aliases"]
    assert aliases[0] == "pinned-alias"
    assert "alias-0" not in aliases
    assert compressed_record["spec"] == {"nullable": None, "empty": []}


def test_pin_in_nested_json_array_filters_the_inner_array():
    record = {
        "name": "db-prod-01",
        "groups": [["pinned-alias"] + [f"alias-{i}" for i in range(20)]],
    }
    text = json.dumps({"record": record}, indent=2)

    result = compress_context(
        text,
        "What is db-prod-01?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-alias"],
    )

    assert not result.fail_open
    aliases = json.loads(result.compressed_text)["record"]["groups"][0]
    assert aliases[0] == "pinned-alias"
    assert "alias-0" not in aliases


def test_pinned_resource_limits_keep_matching_requests():
    record = {
        "name": "db-prod-01",
        "resources": {
            "limits": {"cpu": "pinned-cpu", "memory": "1Gi"},
            "requests": {"cpu": "100m", "memory": "128Mi"},
        },
    }
    text = json.dumps({"record": record}, indent=2)

    result = compress_context(
        text,
        "What is db-prod-01?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-cpu"],
    )

    assert not result.fail_open
    assert json.loads(result.compressed_text)["record"] == record


def test_pin_preservation_does_not_freeze_unpinned_long_sections():
    report = {
        "title": "incident-db-001 report",
        "incident": {"id": "incident-db-001", "token": "pinned-token", "status": "open"},
        "notes": {"detail": "routine filler sentence with ordinary facts. " * 20},
    }
    text = json.dumps(report, indent=2)

    result = compress_context(
        text,
        "What is incident-db-001 status?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-token"],
    )

    assert not result.fail_open
    assert len(result.compressed_text) < len(text) * 0.6
    assert "pinned-token" in result.compressed_text


def test_truncated_variant_does_not_count_as_a_protected_fact():
    from tameru.compress_context import _fact_variant_present

    original = '      "detail": "' + ("diagnostic value " * 30) + '"'
    truncated = original[:100] + "... [300 more chars]"

    assert not _fact_variant_present(original, [truncated], ("detail", "diagnostic value"))


def test_requested_long_field_is_not_truncated_in_pinned_record():
    answer = "answer-after-the-cutoff"
    record = {
        "name": "db-prod-01",
        "aliases": ["pinned-alias", "alias-0", "alias-1"],
        "description": "introductory filler words. " * 12 + answer,
    }
    text = json.dumps({"record": record}, indent=2)

    result = compress_context(
        text,
        "What is db-prod-01 description?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-alias"],
    )

    assert not result.fail_open
    assert answer in result.compressed_text


def test_pinned_section_array_still_filters_unmatched_items():
    record = {
        "name": "db-prod-01",
        "details": ["pinned-item"] + [f"item-{i}" for i in range(10)],
    }
    text = json.dumps({"record": record}, indent=2)

    result = compress_context(
        text,
        "What is db-prod-01?",
        ccr=False,
        citations=False,
        pin_patterns=["pinned-item"],
    )

    assert not result.fail_open
    details = json.loads(result.compressed_text)["record"]["details"]
    assert details[0] == "pinned-item"
    assert "item-0" not in details


def test_catalogue_entry_named_requests_does_not_disable_selection():
    services = {
        "requests": {"host": "cache-01", "port": 6379},
        "db-prod-01": {"host": "db-prod-01", "port": 5432},
    }
    services.update({f"host-{i}": {"host": f"host-{i}", "port": 1000 + i} for i in range(10)})
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["db-prod-01"]["port"] == 5432
    assert "host-0" not in retained


def test_attribute_term_does_not_displace_dotted_record_identifier():
    wanted = {"name": "api.v", "description": "wanted answer"}
    other = {"name": "other", "description": "api.v wrong answer"}
    services = {"wanted": wanted, "other": other}
    services.update({f"host-{i}": {"name": f"host-{i}", "description": "noise"} for i in range(8)})
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What is api.v description?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["wanted"] == wanted


def test_comparison_query_retains_short_uppercase_json_identifier():
    services = {
        "api": {"name": "api.v", "port": 5432},
        "db": {"name": "DB", "port": 6432},
    }
    services.update({f"host-{i}": {"name": f"host-{i}", "port": 1000 + i} for i in range(8)})
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "Compare the ports for api.v and DB",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["api"]["port"] == 5432
    assert retained["db"]["port"] == 6432


def test_hyphenated_uppercase_hostname_does_not_select_prefix_record():
    services = {
        "wanted": {"name": "DB-PROD.example", "port": 5432},
        "prefix": {"name": "DB", "port": 6432},
    }
    services.update({f"host-{i}": {"name": f"host-{i}", "port": 1000 + i} for i in range(8)})
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What port does DB-PROD.example use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["services"]
    assert retained["wanted"]["port"] == 5432
    assert "prefix" not in retained


def test_recompacting_json_extract_preserves_selected_record_fields():
    services = {
        "db-prod-01": {
            "port": 5432,
            "enabled": True,
            "nullable": None,
            "empty": [],
        }
    }
    services.update({f"host-{i}": {"port": 1000 + i} for i in range(30)})
    query = "What port does db-prod-01 use?"
    first = compress_context(json.dumps({"services": services}, indent=2), query, ccr=False, citations=False)

    second = compress_context(first.compressed_text, query, ccr=False, citations=False)

    assert not first.fail_open
    assert not second.fail_open
    assert second.compressed_text == first.compressed_text


def test_json_array_keeps_nested_only_hits_beside_direct_hits():
    items = [
        {"id": "direct", "name": "db-prod-01", "value": 1},
        {
            "id": "nested",
            "children": [{"name": "db-prod-01", "value": 2}],
        },
    ]
    items.extend(
        {"id": f"other-{i}", "children": [{"name": "x", "value": i}]}
        for i in range(30)
    )
    text = json.dumps({"items": items}, indent=2)

    result = compress_context(text, "db-prod-01", ccr=False, citations=False)

    assert not result.fail_open
    retained_ids = [
        item["id"]
        for item in json.loads(result.compressed_text)["items"]
        if isinstance(item, dict)
    ]
    assert retained_ids == ["direct", "nested"]


def test_json_array_shared_attribute_key_does_not_select_every_record():
    selected = {
        "name": "db-prod-01",
        "tls_version": "1.3",
        "port": 5432,
        "nullable": None,
        "empty": [],
    }
    items = [selected]
    items.extend(
        {
            "name": f"host-{i}",
            "tls_version": "1.2",
            "port": 1000 + i,
        }
        for i in range(30)
    )
    text = json.dumps({"items": items}, indent=2)

    result = compress_context(
        text,
        "What tls_version does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["items"]
    assert retained[0] == selected
    assert all(not isinstance(item, dict) or item == selected for item in retained)


def test_later_direct_json_selector_preserves_the_whole_parent_record():
    parent = {
        "name": "zzz-parent",
        "nullable": None,
        "empty": [],
        "children": [{"name": "aaa-nested"}],
    }
    items = [parent]
    items.extend(
        {"name": f"other-{i}", "children": [{"name": "x"}]}
        for i in range(20)
    )
    text = json.dumps({"items": items}, indent=2)

    result = compress_context(
        text,
        "aaa-nested zzz-parent",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["items"][0]
    assert retained == parent


def test_json_array_filters_containers_when_only_nested_records_match():
    items = [
        {
            "id": "nested-a",
            "children": [{"name": "db-prod-01", "value": 2}],
        }
    ]
    items.extend(
        {"id": f"other-{i}", "children": [{"name": "x", "value": i}]}
        for i in range(30)
    )
    text = json.dumps({"items": items}, indent=2)

    result = compress_context(text, "db-prod-01", ccr=False, citations=False)

    assert not result.fail_open
    retained = json.loads(result.compressed_text)["items"]
    assert retained[0]["id"] == "nested-a"
    assert retained[0]["children"] == [{"name": "db-prod-01", "value": 2}]
    assert all(
        not isinstance(item, dict) or item["id"] == "nested-a"
        for item in retained
    )


def test_selected_json_record_keeps_nested_values_without_sibling_fields():
    services = {f"host-{i}": {"port": 1000 + i, "enabled": False} for i in range(30)}
    services["db-prod-01"] = {
        "port": 5432,
        "timeout": {"seconds": 30},
        "options": {"retries": 3},
    }
    services["other-host"] = {"port": 9999, "timeout": {"seconds": 99}}
    text = json.dumps({"services": services}, indent=2)

    result = compress_context(
        text,
        "What timeout does db-prod-01 use?",
        ccr=False,
        citations=False,
    )

    assert not result.fail_open
    assert '"db-prod-01"' in result.compressed_text
    assert '"seconds": 30' in result.compressed_text
    assert '"retries": 3' in result.compressed_text
    assert "other-host" not in result.compressed_text
    assert '"seconds": 99' not in result.compressed_text


def _payload() -> str:
    return (
        "INFO start\n"
        + "noise line\n" * 200
        + "ERROR: missing dependency\nFAIL: build failed\n"
    )


def _parallel_transcript() -> list[dict]:
    return [
        {"role": "user", "content": "Why did the build fail?"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"id": f"call_{i}", "function": {"name": "run", "arguments": "{}"}}
                for i in range(3)
            ],
        },
        *[
            {"role": "tool", "tool_call_id": f"call_{i}", "content": _payload()}
            for i in range(3)
        ],
    ]


def test_single_result_without_a_later_assistant_turn_is_unconsumed():
    messages = [
        {"role": "user", "content": "Why did the build fail?"},
        {"role": "tool", "tool_call_id": "call_0", "content": _payload()},
    ]

    out, changed = apply_extractive_tool_prune(
        messages,
        query="Why did the build fail?",
        min_chars=100,
        protect_last_tool=0,
    )

    assert changed == 0
    assert out is messages


def test_parallel_results_at_transcript_end_are_unconsumed_and_not_pruned():
    messages = _parallel_transcript()

    out, changed = apply_extractive_tool_prune(
        messages,
        query="Why did the build fail?",
        min_chars=100,
        protect_last_tool=2,
    )

    assert changed == 0
    assert [m["content"] == _payload() for m in out if m["role"] == "tool"] == [True, True, True]


def test_consumed_history_can_prune_while_latest_parallel_results_stay_exact():
    payload = _payload()
    consumed = [
        {"role": "user", "content": "Why did the build fail?"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "old", "function": {"name": "run", "arguments": "{}"}}],
        },
        {"role": "tool", "tool_call_id": "old", "content": payload},
        {"role": "assistant", "content": "I have read that result."},
    ]
    messages = consumed + _parallel_transcript()[1:]

    out, changed = apply_extractive_tool_prune(
        messages,
        query="Why did the build fail?",
        min_chars=100,
        protect_last_tool=2,
    )

    tools = [m for m in out if m["role"] == "tool"]
    assert changed == 1
    assert tools[0]["content"] != payload
    assert [m["content"] == payload for m in tools[1:]] == [True, True, True]


def test_recompacting_table_extract_preserves_omitted_row_count():
    rows = [
        "| host | latency | detailed status | notes |",
        "|---|---|---|---|",
    ]
    rows.extend(
        f"| host-{i:02d} | {10 + i}ms | healthy ordinary state | routine repeated operational notes with detail |"
        for i in range(80)
    )
    rows[39] = (
        "| db-prod-01 | 900ms | degraded critical state | severe latency requiring investigation |"
    )
    first = compress_context(
        "\n".join(rows), "which host is degraded", ccr=False, citations=False
    )
    assert "... 79 of 80 rows omitted" in first.compressed_text

    second = compress_context(
        first.compressed_text, "which host is degraded", ccr=False, citations=False
    )

    assert not second.fail_open
    assert "... 79 of 80 rows omitted" in second.compressed_text
    assert "db-prod-01" in second.compressed_text


def test_tsv_row_omission_marker_does_not_force_every_row_retained():
    rows = ["host\tlatency\tstatus", "... 29 of 30 rows omitted"]
    rows.extend(f"host-{i}\t10ms\thealthy ordinary state" for i in range(6))
    rows.append("db-prod-01\t100ms\tXYZZY-778 critical state")

    result = compress_context(
        "\n".join(rows),
        "which host has XYZZY-778",
        ccr=False,
        citations=False,
        min_savings_ratio=0,
    )

    assert not result.fail_open
    assert result.compressed_text == (
        "host\tlatency\tstatus\n"
        "... 29 of 30 rows omitted\n"
        "db-prod-01\t100ms\tXYZZY-778 critical state"
    )


def test_repeated_toml_array_entries_fail_open_end_to_end():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\nextra = "a"\n\n'
        '[[deps]]\nname = "beta"\n[deps.sub]\nver = "2"\nextra = "b"\n\n'
        "[noise]\n" + noise
    )

    for query in ("alpha", "beta"):
        result = compress_context(text, query, ccr=False, citations=False)
        assert result.fail_open
        assert result.compressed_text == text
        assert "repeated TOML array entries require the original document" in result.reasons

    hinted = compress_context(text, "alpha", ccr=False, citations=False, content_hint="code")
    assert hinted.fail_open
    assert hinted.compressed_text == text


def test_quoted_toml_array_keys_fail_open_with_code_hint():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    repeated = (
        '[["deps"]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        + noise
        + '\n\n[["deps"]]\nname = "beta"\n[deps.sub]\nver = "2"\n'
    )
    single = '[["deps"]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n' + noise

    for text in (repeated, single):
        result = compress_context(text, "alpha", ccr=False, citations=False, content_hint="code")

        assert result.fail_open
        assert result.compressed_text == text


def test_repeated_toml_array_entries_segment_as_record_units():
    from tameru.compress_context import segment_blocks

    text = (
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        '[[deps]]\nname = "beta"\n[deps.sub]\nver = "2"'
    )

    blocks = segment_blocks(text.splitlines())

    assert blocks[0]["text"] == '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"'
    assert blocks[1]["text"] == '[[deps]]\nname = "beta"\n[deps.sub]\nver = "2"'


def test_ambiguous_toml_array_ownership_preserves_original_end_to_end():
    noise = "\n".join(f"noise{i} = {i}" for i in range(50))
    text = (
        '[[deps]]\nname = "alpha"\nnote = """\n[[example-only]]\n"""\n'
        '[deps.sub]\nver = "1"\n\n'
        '[[deps]]\nname = "beta"\n[deps.sub]\nver = "2"\n\n'
        "[noise]\n" + noise
    )

    result = compress_context(text, "beta", ccr=False, citations=False)

    assert result.compressed_text == text
    assert result.fail_open
    assert "repeated TOML array entries require the original document" in result.reasons


def test_fenced_toml_example_does_not_hide_later_facts():
    from tameru.compress_context import _protected_fact_lines

    lines = (
        "```toml\n"
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        '[[deps]]\nname = "beta"\n[deps.sub]\nver = "2"\n'
        "```\noutside = 1"
    ).splitlines()

    assert any(line == "outside = 1" for _, _, _, line in _protected_fact_lines(lines))


def test_toml_array_blocks_are_cache_stable_across_blank_lines():
    from tameru.compress_context import _segment_blocks_memo

    lines = (
        '[[deps]]\nname = "alpha"\n\n[deps.sub]\nver = "1"\n\n'
        '[[deps]]\nname = "beta"\n\n[deps.sub]\nver = "2"'
    ).splitlines()

    first = _segment_blocks_memo(lines)
    second = _segment_blocks_memo(lines)

    assert [block["text"] for block in first] == [block["text"] for block in second]
    assert first[0]["text"] == '[[deps]]\nname = "alpha"\n\n[deps.sub]\nver = "1"'


def test_mixed_spelling_toml_array_keys_preserve_original_end_to_end():
    noise = "\n".join(f"noise{i} = {i}" for i in range(50))
    text = (
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        '[["deps"]]\nname = "beta"\n[deps.sub]\nver = "2"\n\n'
        "[noise]\n" + noise
    )

    result = compress_context(text, "beta", ccr=False, citations=False)

    assert result.compressed_text == text
    assert result.fail_open
    assert "quoted TOML array keys require the original document" in result.reasons


def test_format_result_positional_reason_slot_is_compatible():
    from tameru.format_adapters import FormatResult

    result = FormatResult("ini", False, "original", 3, 1, True, "diagnostic")

    assert result.reason == "diagnostic"
    assert result.preserve_original is False
    assert "preserve_original" not in result.to_dict()

    preserved = FormatResult("ini", False, "original", preserve_original=True)
    assert preserved.to_dict()["preserve_original"] is True


def test_padded_unclear_toml_array_header_preserves_original_without_stalling():
    padding = " " * 5000
    text = (
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        '[["a' + "]" * 200 + 'b"' + padding + ']]\n'
        'name = "beta"\n[deps.sub]\nver = "2"\n\n[noise]\nx = 1'
    )

    result = compress_context(text, "beta", ccr=False, citations=False)

    assert result.compressed_text == text
    assert result.fail_open


@pytest.mark.parametrize("tail", ['abc\\\\"""', 'abc\\""""'])
def test_toml_multiline_backslash_before_closer_preserves_parseable_scope(tail):
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '[tasks]\nalpha = 1\nnote = """\n' + tail + '\n'
        'beta = 2\ngamma = 3\n\n[noise]\n' + noise
    )

    result = compress_context(text, "gamma", ccr=False, citations=False)

    assert not result.fail_open
    clean = "\n".join(
        line for line in result.compressed_text.splitlines() if line.strip() != "[…]"
    )
    tomllib = pytest.importorskip("tomllib")
    assert tomllib.loads(clean)["tasks"]["gamma"] == 3


def test_single_toml_array_entry_is_atomic_for_unrelated_queries():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        "[noise]\n" + noise
    )

    result = compress_context(text, "noise7", ccr=False, citations=False)

    assert not result.fail_open
    assert 'name = "alpha"' not in result.compressed_text
    assert "[deps.sub]" not in result.compressed_text


def test_single_toml_array_match_preserves_the_complete_record():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        "[noise]\n" + noise
    )

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert not result.fail_open
    assert 'name = "alpha"' in result.compressed_text
    assert "[deps.sub]" in result.compressed_text
    assert 'ver = "1"' in result.compressed_text


def test_single_quoted_toml_array_header_preserves_original_end_to_end():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '[["deps"]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        "[noise]\n" + noise
    )

    result = compress_context(text, "noise7", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text


def test_noncontiguous_repeated_toml_array_entries_preserve_original_end_to_end():
    noise = "\n\n".join(f"[noise{i}]\nvalue = {i}" for i in range(200))
    text = (
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        + noise
        + '\n\n[[deps]]\nname = "beta"\n[deps.sub]\nver = "2"'
    )

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text


def test_fenced_repeated_toml_example_does_not_block_markdown_compression():
    filler = "\n".join(
        f"ordinary filler sentence {i} about unrelated deployment noise."
        for i in range(80)
    )
    text = (
        "# Deployment notes\n\n"
        "The critical rollback approval is REV-421.\n\n"
        "```toml\n"
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        '[[deps]]\nname = "beta"\n[deps.sub]\nver = "2"\n'
        "```\n\n"
        + filler
    )

    result = compress_context(text, "rollback approval", ccr=False, citations=False)

    assert not result.fail_open
    assert "REV-421" in result.compressed_text
    assert len(result.compressed_text) < len(text)


def test_nested_toml_array_after_unrelated_table_preserves_original_end_to_end():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '[[deps]]\nname = "alpha"\n\n'
        "[noise]\nx = 1\n\n"
        '[[deps.sub]]\nver = "1"\n\n'
        "[tail]\n" + noise
    )

    result = compress_context(text, "ver", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text
    assert "nested TOML arrays require the original document" in result.reasons


def test_toml_multiline_array_value_preserves_original_end_to_end():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '[[deps]]\nname = "alpha"\nitems = [\n  [[true]]\n]\n\n'
        "[noise]\n" + noise
    )

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text
    assert "TOML multiline array values require the original document" in result.reasons


def test_nested_json_array_rows_do_not_trigger_toml_array_fallback():
    lines = ["[[1]]", "[[1]]"]
    lines += [f'{{"noise":{i}}}' for i in range(80)]
    lines.append('{"target":"REV-421"}')
    text = "\n".join(lines)

    result = compress_context(text, "REV-421", ccr=False, citations=False)

    assert not result.fail_open
    assert result.compressed_text == '{"target":"REV-421"}'
    assert "TOML array" not in " ".join(result.reasons)


def test_repeated_toml_array_with_quoted_keys_preserves_original_end_to_end():
    noise = "\n".join(f'"noise{i}" = {i}' for i in range(80))
    text = (
        '[[deps]]\n"name" = "alpha"\n\n'
        '[[deps]]\n"name" = "beta"\n\n'
        "[noise]\n" + noise
    )

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text
    assert "repeated TOML array entries require the original document" in result.reasons


def test_fence_shaped_toml_string_content_does_not_hide_repeated_arrays():
    def entry(name: str) -> str:
        fields = "\n".join(
            f'field{i} = "filler filler filler filler {name} {i}"'
            for i in range(80)
        )
        return 'text = """\n```\n"""\n' + f'name = "{name}"\n' + fields

    text = "[[deps]]\n" + entry("alpha") + "\n\n[[deps]]\n" + entry("beta")

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text
    assert "repeated TOML array entries require the original document" in result.reasons


def test_bracketed_toml_multiline_string_content_preserves_original_end_to_end():
    noise = "\n".join(f'"noise{i}" = {i}' for i in range(120))
    text = (
        '[deps]\n"text" = """\n[inside]\n"""\n"name" = "alpha"\n\n'
        "[noise]\n" + noise
    )

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text
    assert "bracketed TOML multiline string content requires the original document" in result.reasons


def test_inline_triple_quote_markdown_does_not_expose_fenced_toml_example():
    filler = "\n".join(
        f"ordinary filler sentence {i} about unrelated deployment noise."
        for i in range(80)
    )
    text = (
        'x = 1\nUse `"""` for TOML multiline strings, x = y\n\n'
        "# Deployment notes\n\n"
        "The critical rollback approval is REV-421.\n\n"
        "```toml\n"
        '[[deps]]\nname = "alpha"\n[deps.sub]\nver = "1"\n\n'
        '[[deps]]\nname = "beta"\n[deps.sub]\nver = "2"\n'
        "```\n\n"
        + filler
    )

    result = compress_context(text, "rollback approval", ccr=False, citations=False)

    assert not result.fail_open
    assert "REV-421" in result.compressed_text
    assert len(result.compressed_text) < len(text)


def test_backticks_in_toml_key_and_value_do_not_hide_array_headers():
    from tameru.format_adapters import _mask_markdown_fenced_lines

    def entry(name: str) -> str:
        return "\n".join(
            [
                '"key`x" = """`abc',
                "```",
                '"""',
                f'name = "{name}"',
            ]
        )

    text = "[[deps]]\n" + entry("alpha") + "\n\n[[deps]]\n" + entry("beta")

    visible = _mask_markdown_fenced_lines(text.splitlines())

    assert [line for line in visible if line.startswith("[[")] == ["[[deps]]", "[[deps]]"]


def test_triple_quotes_inside_literal_toml_key_do_not_hide_multiline_value_scope():
    noise = "\n".join(f'"noise{i}" = {i}' for i in range(120))
    text = (
        '[deps]\n\'a"""b\' = """\n```\n[inside]\n```\n"""\n"name" = "alpha"\n\n'
        "[noise]\n" + noise
    )

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text
    assert "bracketed TOML multiline string content requires the original document" in result.reasons


def test_triple_quoted_array_item_after_value_preserves_original_end_to_end():
    noise = "\n".join(f"noise{i} = {i}" for i in range(120))
    text = (
        '[deps]\nitems = [\n  "x", """\n```\n[inside]\n```\n"""\n]\n'
        'name = "alpha"\n\n[noise]\n' + noise
    )

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text
    assert "bracketed TOML multiline string content requires the original document" in result.reasons


def test_toml_comment_heading_does_not_disable_multiline_string_scope():
    noise = "\n".join(f"noise{i} = {i}" for i in range(100))
    text = (
        '# Dependencies\n[deps]\ntext = """\n```\n[inside]\n```\n"""\n'
        'name = "alpha"\n\n[noise]\n' + noise
    )
    result = compress_context(text, "alpha", ccr=False, citations=False)
    assert result.fail_open
    assert result.compressed_text == text


def test_repeated_toml_array_headers_with_comments_preserve_original_end_to_end():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '[[deps]] # first\nname = "alpha"\n\n'
        + noise
        + '\n\n[[deps]] # second\nname = "beta"\n'
    )
    result = compress_context(text, "alpha", ccr=False, citations=False)
    assert result.fail_open
    assert result.compressed_text == text


def test_yaml_block_scalar_toml_example_does_not_route_as_ini():
    from tameru.format_adapters import detect_format

    text = (
        'production:\n  database:\n    port: 5432\nsample: |\n'
        '  [[service]] # first\n  port = 1111\n\n'
        '  [[service]] # second\n  port = 2222\n'
    )
    assert detect_format(text) == "yaml"


def test_indented_repeated_toml_array_headers_preserve_original_end_to_end():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '  [[deps]] # first\n  name = "alpha"\n\n'
        + noise
        + '\n\n\t[[deps]] # second\n\tname = "beta"'
    )
    result = compress_context(text, "alpha", ccr=False, citations=False)
    assert result.fail_open
    assert result.compressed_text == text


def test_yaml_block_scalar_indentation_before_chomping_stays_yaml():
    from tameru.format_adapters import detect_format

    for style in ("|2-", ">2+"):
        text = (
            f'production:\n  database:\n    port: 5432\nsample: {style}\n'
            '  [[service]] # first\n  port = 1111\n\n'
            '  [[service]] # second\n  port = 2222\n'
        )
        assert detect_format(text) == "yaml"


def test_yaml_sequence_block_scalar_and_indented_markdown_do_not_route_as_ini():
    from tameru.format_adapters import detect_format

    scalar = '    [[service]] # first\n    port = 1111\n\n    [[service]] # second\n    port = 2222\n'
    assert detect_format('root:\n  - &example12 |\n' + scalar) != "ini"
    assert detect_format('# Guide\n\n' + scalar) == "markdown"


def test_heading_shaped_toml_comment_keeps_indented_array_fallback():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '# Dependencies\n  [[deps]] # first\n  name = "alpha"\n\n'
        + noise
        + '\n\n\t[[deps]] # second\n\tname = "beta"'
    )
    result = compress_context(text, "alpha", ccr=False, citations=False)
    assert result.fail_open
    assert result.compressed_text == text


def test_blank_after_heading_comment_keeps_indented_array_fallback():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '# Dependencies\n\n  [[deps]] # first\n  name = "alpha"\n\n'
        + noise
        + '\n\n\t[[deps]] # second\n\tname = "beta"'
    )
    result = compress_context(text, "alpha", ccr=False, citations=False)
    assert result.fail_open
    assert result.compressed_text == text


def test_indented_markdown_toml_example_does_not_block_guide_compression():
    filler = "\n".join(
        f"ordinary filler sentence {i} about unrelated deployment noise."
        for i in range(100)
    )
    text = (
        "# Guide\n\n"
        "The critical rollback approval is REV-421.\n\n"
        "## Indented example\n\n"
        '    [[deps]]\n    name = "alpha"\n\n'
        '    [[deps]]\n    name = "beta"\n\n'
        "## Operations\n\n"
        + filler
    )

    result = compress_context(text, "rollback approval", ccr=False, citations=False)

    assert not result.fail_open
    assert "REV-421" in result.compressed_text
    assert len(result.compressed_text) < len(text)


def test_yaml_scalar_marker_inside_toml_multiline_string_does_not_hide_array_headers():
    noise = "\n".join(f"noise{i} = {i}" for i in range(80))
    text = (
        '[[deps]]\nname = "alpha"\nbody = """\n- |\n  literal text\n  """\n'
        + noise
        + '\n  [[deps]]\n  name = "beta"\n'
    )

    from tameru.format_adapters import detect_format

    assert detect_format(text) == "ini"
    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text


def test_non_toml_triple_quotes_do_not_disable_yaml_scalar_masking():
    from tameru.format_adapters import _mask_yaml_block_scalar_lines

    lines = [
        'note: """',
        'sample: |',
        '  [[service]]',
        '  port = 1111',
        '',
        '  [[service]]',
        '  port = 2222',
    ]

    assert _mask_yaml_block_scalar_lines(lines)[2:] == ["", "", "", "", ""]


def test_example_first_markdown_prose_after_indented_toml_still_compacts():
    filler = "\n".join(
        f"ordinary filler sentence {i} about unrelated deployment noise."
        for i in range(100)
    )
    text = (
        "# Guide\n\n"
        '    [[deps]]\n    name = "alpha"\n\n'
        '    [[deps]]\n    name = "beta"\n\n'
        "The critical rollback approval is REV-421.\n\n"
        "## Operations\n\n"
        + filler
    )

    result = compress_context(text, "rollback approval", ccr=False, citations=False)

    assert not result.fail_open
    assert "REV-421" in result.compressed_text
    assert len(result.compressed_text) < len(text)


def test_indented_toml_multiline_array_preamble_keeps_array_fallback():
    noise = "\n".join(f"  noise{i} = {i}" for i in range(80))
    text = (
        '# Dependencies\nitems = [\n  "alpha",\n]\n\n'
        '  [[deps]]\n  name = "alpha"\n'
        + noise
        + '\n  [[deps]]\n  name = "beta"'
    )

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text


def test_indented_toml_quoted_array_header_with_brackets_keeps_fallback():
    noise = "\n".join(f"  noise{i} = {i}" for i in range(80))
    text = (
        '# Dependencies\n\n  [["deps[prod]"]]\n  name = "alpha"\n'
        + noise
        + '\n  [["deps[prod]"]]\n  name = "beta"'
    )

    result = compress_context(text, "alpha", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text


def test_unicode_separator_inside_toml_text_does_not_bypass_array_fallback():
    noise = "\n".join(f"  noise{i} = {i}" for i in range(80))
    for prefix in ('  note = "one\u2028two"', '  # one\u2028two'):
        text = (
            '# Dependencies\n\n'
            + prefix
            + '\n  [["deps[prod]"]]\n  name = "alpha"\n'
            + noise
            + '\n  [["deps[prod]"]]\n  name = "beta"'
        )

        result = compress_context(text, "alpha", ccr=False, citations=False)

        assert result.fail_open
        assert result.compressed_text == text


def test_unicode_separated_header_inside_toml_string_preserves_original():
    noise = "\n".join(f'noise{i} = "unrelated filler value {i}"' for i in range(150))
    sequence = "\u2028".join("[inside]" for _ in range(6))
    text = (
        '[config]\nbody = """\nprefix\u2028'
        + sequence
        + '\u2028suffix\n"""\n\n[other]\n'
        + noise
        + "\n"
    )

    result = compress_context(text, "config body", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text


def test_bare_carriage_return_ini_sections_still_extract():
    text = "[one]\rkey = 1\r[two]\rkey = 2\r"

    result = compress_context(text, "one", ccr=False, citations=False)

    assert not result.fail_open
    assert "[one]" in result.compressed_text
    assert "[two]" not in result.compressed_text
    assert len(result.compressed_text) < len(text)


def test_unicode_separator_after_toml_multiline_opener_preserves_original():
    noise = "\n".join(f'noise{i} = "unrelated filler value {i}"' for i in range(150))
    text = (
        '[config]\nbody = """\u2028[inside]\u2028suffix\n"""\n\n[other]\n'
        + noise
        + "\n"
    )

    result = compress_context(text, "config body", ccr=False, citations=False)

    assert result.fail_open
    assert result.compressed_text == text


def test_bracketed_label_on_toml_multiline_assignment_line_does_not_block_extraction():
    noise = "\n".join(f'noise{i} = "unrelated filler value {i}"' for i in range(150))
    text = (
        '[config]\nbody = """[inside]\nvalue text\n"""\n\n[other]\n'
        + noise
        + "\n"
    )

    result = compress_context(text, "config body", ccr=False, citations=False)

    assert not result.fail_open
    assert "[config]" in result.compressed_text
    assert "[other]" not in result.compressed_text
    assert len(result.compressed_text) < len(text)


def test_uniform_crlf_extract_preserves_caller_newline_style():
    text = (
        "alpha important fact\r\n"
        + "\r\n".join(f"noise {i}" for i in range(80))
        + "\r\nomega important fact\r\n"
    )

    result = compress_context(text, "important", ccr=False, citations=False)

    assert not result.fail_open
    assert "\r" in result.compressed_text
    assert result.compressed_text.count("\r") == result.compressed_text.count("\n")
    assert "alpha important fact" in result.compressed_text
    assert "omega important fact" in result.compressed_text


def test_uniform_crlf_csv_extract_preserves_record_bytes():
    text = (
        'id,name,notes\r\n'
        '1,alpha,"ordinary, record"\r\n'
        '77,target,"first line\r\nsecond line device-77"\r\n'
        '120,other,"device-120"\r\n'
    )

    result = compress_context(text, "device-77", ccr=False, citations=False)

    assert not result.fail_open
    assert '77,target,"first line\r\nsecond line device-77"' in result.compressed_text
    assert result.compressed_text.startswith('id,name,notes\r\n')
    assert "device-120" not in result.compressed_text


def test_mixed_newline_input_does_not_claim_uniform_crlf():
    text = (
        "alpha important fact\r\n"
        + "\n".join(f"noise {i}" for i in range(80))
        + "\nomega important fact\n"
    )

    result = compress_context(text, "important", ccr=False, citations=False)

    assert not result.fail_open
    assert "alpha important fact\r\n" in result.compressed_text
    assert "omega important fact\n" in result.compressed_text
    assert "noise 0\n" in result.compressed_text


def test_mixed_newline_kept_duplicate_uses_later_source_ending():
    text = (
        "intro noise\n\n"
        "duplicate fact\r\nnoise a\n\n"
        + "\n".join(f"noise {i}" for i in range(80))
        + "\n\nneedle context\nduplicate fact\n"
    )

    result = compress_context(text, "needle context", ccr=False, citations=False)

    assert not result.fail_open
    assert "duplicate fact\n" in result.compressed_text
    assert "duplicate fact\r\n" not in result.compressed_text


def test_mixed_newline_blank_collapse_keeps_later_duplicate_source_ending():
    duplicate = "    # duplicate fact"
    lines = ["def intro():", "    pass", "", duplicate, "", "", "." * 60]
    for index in range(80):
        lines.extend((f"def noise_{index}():", f"    return {index}", ""))
    lines.extend(("def needle_function():", duplicate, "    return NeedleContext42", ""))
    text = "\n".join(lines).replace(
        duplicate + "\n\n", duplicate + "\r\n\n", 1
    )

    result = compress_context(text, "NeedleContext42", ccr=False, citations=False)

    assert not result.fail_open
    assert duplicate + "\n" in result.compressed_text
    assert duplicate + "\r\n" not in result.compressed_text


def test_mixed_newline_unterminated_duplicate_does_not_fuse_recovery_pointer():
    text = (
        "intro noise\n\n"
        "duplicate fact\r\nnoise a\n\n"
        + "\n".join(f"noise {i}" for i in range(80))
        + "\n\nneedle context\nduplicate fact"
    )

    result = compress_context(text, "needle context", ccr=True, citations=False)

    assert not result.fail_open
    assert "duplicate fact\n[CC-Retrieve: " in result.compressed_text
    assert "duplicate fact[CC-Retrieve: " not in result.compressed_text


def test_mixed_newline_cache_wrapper_boundaries_are_not_reused_as_source_lines():
    text = (
        "intro noise\n\n"
        "duplicate fact\r\nnoise a\n\n"
        + "\n".join(f"noise {i}" for i in range(80))
        + "\n\nneedle context\nduplicate fact\n"
    )

    result = compress_context(
        text, "needle context", ccr=False, citations=False, cache_prefix=True
    )

    assert not result.fail_open
    assert "low-value blocks removed. Use it to answer the user.\n\n--- context ---\n" in result.compressed_text
    assert "\n--- end context ---\n</compressed_context>\n" in result.compressed_text
    assert "duplicate fact\n" in result.compressed_text
    assert "duplicate fact\r\n" not in result.compressed_text


def test_uniform_crlf_output_does_not_double_existing_crlf_marker():
    text = (
        "alpha important fact\r\n"
        + "\r\n".join(f"noise {i}" for i in range(80))
        + "\r\nomega important fact\r\n"
    )

    result = compress_context(
        text,
        "important",
        ccr=False,
        citations=False,
        gap_marker=lambda omitted, total: "MARKER\r\nLINE",
    )

    assert not result.fail_open
    assert "MARKER\r\nLINE" in result.compressed_text
    assert "\r\r\n" not in result.compressed_text


def test_uniform_crlf_output_does_not_double_crlf_in_cache_query():
    text = (
        "alpha important fact\r\n"
        + "\r\n".join(f"noise {i}" for i in range(80))
        + "\r\nomega important fact\r\n"
    )

    result = compress_context(
        text,
        "important\r\nnow",
        ccr=False,
        citations=False,
        cache_prefix=True,
    )

    assert not result.fail_open
    assert "Answer the question: important\r\nnow" in result.compressed_text
    assert "\r\r\n" not in result.compressed_text


def test_recovered_crlf_envelope_keeps_decoded_payload_newline_style():
    import json

    payload = (
        "".join(
            f"noise {i} alpha beta gamma delta epsilon zeta eta theta iota\n"
            for i in range(120)
        )
        + "target fact device-77\n"
        + "".join(
            f"noise {i} alpha beta gamma delta epsilon zeta eta theta iota\n"
            for i in range(120, 240)
        )
    )
    envelope = json.dumps({"content": payload, "exit_code": 0}, indent=1).replace("\n", "\r\n")
    text = "HOST-ARTIFACT\r\n" + envelope + "\r\n"

    result = compress_context(
        text,
        "device-77",
        ccr=False,
        citations=False,
        artifact_markers=("HOST-ARTIFACT",),
    )

    assert not result.fail_open
    assert "target fact device-77" in result.compressed_text
    assert "\r" not in result.compressed_text
