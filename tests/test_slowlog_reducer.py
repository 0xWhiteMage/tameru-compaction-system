from tameru.agent_formats import detect_test_runner, preprocess_test_output
from tameru.compress_context import compress_context


def _log():
    return (
        "\n".join(
            f"# Query_time: 0.00{i % 10}  Lock_time: 0.000  Rows_sent: 1  Rows_examined: 1\nSELECT * FROM users WHERE id = {i};"
            for i in range(25)
        )
        + "\n# Query_time: 41.207  Lock_time: 0.000  Rows_sent: 12  Rows_examined: 98123456\nSELECT * FROM orders o JOIN items i ON i.order_id = o.id WHERE o.status LIKE '%pending%';\n"
    )


def test_slowlog_detect_and_keep():
    text = _log()
    assert detect_test_runner(text) == "slowlog"
    out = preprocess_test_output(text)
    assert "41.207" in out
    assert "98123456" in out
    assert "o.status LIKE" in out
    assert "id = 0;" in out
    assert "id = 13;" not in out


def test_slowlog_compress_context():
    text = _log()
    r = compress_context(text, "", ccr=False, citations=False)
    assert "41.207" in r.compressed_text
    assert "98123456" in r.compressed_text
    assert len(r.compressed_text) < len(text) * 0.5


def test_slowlog_headers():
    parts = []
    for i in range(8):
        parts.append(
            f"# Time: 2026-10-21T04:0{i}:00Z\n"
            f"# User@Host: app[app] @ [10.0.0.5]  Id: 1{i}\n"
            "# Query_time: 0.002  Lock_time: 0.000  Rows_sent: 1  Rows_examined: 5\n"
            f"SET timestamp=176101920{i};\n"
            f"SELECT {i};"
        )
    parts.append(
        "# Time: 2026-10-21T04:09:00Z\n"
        "# User@Host: app[app] @ [10.0.0.5]  Id: 19\n"
        "# Query_time: 12.500  Lock_time: 0.000  Rows_sent: 1  Rows_examined: 5\n"
        "SET timestamp=1761019209;\n"
        "SELECT sleep(12);"
    )
    text = "\n".join(parts)
    out = preprocess_test_output(text)
    assert "SELECT sleep(12);" in out
    assert "12.500" in out
    assert "Id: 19" in out
    assert "SELECT 4;" not in out


def test_slowlog_requires_five_query_time_lines():
    text = "\n".join(
        f"# Query_time: 0.00{i}  Lock_time: 0.000  Rows_sent: 1  Rows_examined: 1\nSELECT {i};"
        for i in range(4)
    )
    assert detect_test_runner(text) != "slowlog"


def _slowlog_with_headers_and_special():
    parts = []
    for i in range(25):
        if i == 13:
            parts.append(
                "# Time: 2026-10-21T04:13:00Z\n"
                "# User@Host: special_app[special_app] @ [10.9.9.9]  Id: 113\n"
                "# Query_time: 0.003  Lock_time: 0.000  Rows_sent: 2  Rows_examined: 14\n"
                "SET timestamp=1761019213;\n"
                "SELECT * FROM orders_special\n"
                "WHERE status = 'vip';"
            )
        else:
            parts.append(
                f"# Time: 2026-10-21T04:{i:02d}:00Z\n"
                f"# User@Host: app[app] @ [10.0.0.5]  Id: {100 + i}\n"
                f"# Query_time: 0.00{i % 10}  Lock_time: 0.000  Rows_sent: 1  Rows_examined: {i + 1}\n"
                f"SET timestamp=17610192{i:02d};\n"
                f"SELECT * FROM users WHERE id = {i};"
            )
    parts.append(
        "# Time: 2026-10-21T04:59:00Z\n"
        "# User@Host: app[app] @ [10.0.0.5]  Id: 999\n"
        "# Query_time: 41.207  Lock_time: 0.000  Rows_sent: 12  Rows_examined: 98123456\n"
        "SET timestamp=1761019999;\n"
        "SELECT * FROM orders o JOIN items i ON i.order_id = o.id;"
    )
    return "\n".join(parts) + "\n"


def test_slowlog_query_hit_expands_to_enclosing_entry():
    text = _slowlog_with_headers_and_special()
    out = preprocess_test_output(text, "orders_special")
    assert out is not None
    expected_block = (
        "# Time: 2026-10-21T04:13:00Z\n"
        "# User@Host: special_app[special_app] @ [10.9.9.9]  Id: 113\n"
        "# Query_time: 0.003  Lock_time: 0.000  Rows_sent: 2  Rows_examined: 14\n"
        "SET timestamp=1761019213;\n"
        "SELECT * FROM orders_special\n"
        "WHERE status = 'vip';"
    )
    assert expected_block in out
    assert "id = 12;" not in out
    assert "id = 14;" not in out


def test_slowlog_query_hit_without_time_header_expands_query_time():
    entries = []
    for i in range(25):
        sql = "SELECT * FROM orders_special;" if i == 13 else f"SELECT * FROM users WHERE id = {i};"
        entries.append(
            f"# Query_time: 0.00{i % 10}  Lock_time: 0.000  Rows_sent: 1  Rows_examined: {i + 10}\n{sql}"
        )
    entries.append(
        "# Query_time: 41.207  Lock_time: 0.000  Rows_sent: 12  Rows_examined: 98123456\n"
        "SELECT * FROM orders;"
    )
    text = "\n".join(entries) + "\n"
    out = preprocess_test_output(text, "orders_special")
    assert out is not None
    assert (
        "# Query_time: 0.003  Lock_time: 0.000  Rows_sent: 1  Rows_examined: 23\n"
        "SELECT * FROM orders_special;"
    ) in out
    assert "id = 12;" not in out
    assert "id = 14;" not in out


def test_slowlog_query_hit_on_metadata_keeps_sql():
    text = _slowlog_with_headers_and_special()
    out = preprocess_test_output(text, "special_app")
    assert out is not None
    assert "# Time: 2026-10-21T04:13:00Z" in out
    assert "# Query_time: 0.003  Lock_time: 0.000  Rows_sent: 2  Rows_examined: 14" in out
    assert "SELECT * FROM orders_special" in out
    assert "WHERE status = 'vip';" in out
    assert "id = 12;" not in out


def test_slowlog_broad_query_does_not_expand_all_entries():
    text = _slowlog_with_headers_and_special()
    out = preprocess_test_output(text, "app SELECT")
    assert out is not None
    assert "orders_special" not in out
    assert "id = 12;" not in out


def test_small_slowlog_keeps_multi_term_exact_entry_matches():
    entries = []
    for index in range(5):
        if index == 1:
            sql = "SELECT * FROM alpha_special;"
        elif index == 3:
            sql = "SELECT * FROM beta_special;"
        elif index == 4:
            sql = "SELECT * FROM slow_max;"
        else:
            sql = f"SELECT * FROM users WHERE id = {index};"
        qt = "41.207" if index == 4 else f"0.00{index + 1}"
        rows_examined = "98123456" if index == 4 else str(10 + index)
        entries.append(
            f"# Query_time: {qt}  Lock_time: 0.000  Rows_sent: 1  Rows_examined: {rows_examined}\n"
            f"{sql}"
        )
    text = "\n".join(entries) + "\n"
    out = preprocess_test_output(text, "alpha_special beta_special")
    assert out is not None
    assert "SELECT * FROM alpha_special;" in out
    assert "SELECT * FROM beta_special;" in out
    assert "SELECT * FROM users WHERE id = 2;" not in out
