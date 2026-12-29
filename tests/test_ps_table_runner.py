from tameru.agent_formats import detect_test_runner, _classify_ps_table
from tameru.compress_context import compress_context


def _eventlog() -> str:
    rows = "".join(
        f"   {9000 - i} Oct 21 0{i % 10}:{i:02d}  Information Service Control M...   1073748860 The Windows Update service entered the running state.\n"
        for i in range(40)
    )
    return (
        "\n   Index Time          EntryType   Source                 InstanceID Message\n"
        "   ----- ----          ---------   ------                 ---------- -------\n"
        + rows
        + "   8959 Oct 21 03:12  Error       Disk                   3221487627 The device, \\Device\\Harddisk1\\DR1, has a bad block.\n"
    )


def _services() -> str:
    rows = "".join(f"Running  Svc{i:<15d} Example Service {i}\n" for i in range(40))
    return (
        "\nStatus   Name               DisplayName\n"
        "------   ----               -----------\n"
        + rows
        + "Stopped  Spooler            Print Spooler\n"
    )


def test_eventlog_detect_and_compress():
    eventlog = _eventlog()
    assert detect_test_runner(eventlog) == "ps_table"
    out = compress_context(eventlog, "", ccr=False, citations=False).compressed_text
    assert "has a bad block" in out
    assert "EntryType" in out
    assert "-----" in out
    assert len(out) < 0.3 * len(eventlog)


def test_services_detect_and_compress():
    services = _services()
    assert detect_test_runner(services) == "ps_table"
    for query in ("", "which services are stopped"):
        out = compress_context(services, query, ccr=False, citations=False).compressed_text
        assert "Stopped  Spooler" in out
        assert len(out) < 0.4 * len(services)


def test_services_classify_keeps_expected_rows():
    services = _services()
    lines = services.splitlines()
    keep, _, _ = _classify_ps_table(lines)
    kept = [line for line, k in zip(lines, keep) if k and line.strip()]

    assert len(kept) == 5
    assert kept[0] == "Status   Name               DisplayName"
    assert kept[1] == "------   ----               -----------"
    assert kept[2] == f"Running  Svc{0:<15d} Example Service 0"
    assert kept[3] == f"Running  Svc{39:<15d} Example Service 39"
    assert kept[4] == "Stopped  Spooler            Print Spooler"


def test_ps_table_negatives():
    nine_rows = (
        "\nStatus   Name\n"
        "------   ----\n"
        + "".join(f"Running  Svc{i:<15d} Example Service {i}\n" for i in range(9))
    )
    assert detect_test_runner(nine_rows) != "ps_table"

    markdown_rule = (
        "\nTitle\n"
        "---\n"
        + "".join(f"row {i}\n" for i in range(10))
    )
    assert detect_test_runner(markdown_rule) != "ps_table"

    no_dash = (
        "\nStatus   Name\n"
        + "".join(f"Running  Svc{i:<15d} Example Service {i}\n" for i in range(10))
    )
    assert detect_test_runner(no_dash) != "ps_table"


def _scheduled_tasks() -> str:
    rows = "".join(
        f"nightly-{i:03d}     {1 if i == 17 else 0}\n" for i in range(40)
    )
    return (
        "TaskName        LastResult\n"
        "--------        ----------\n"
        + rows
    )


def test_ps_table_keeps_nonzero_failing_row():
    table = _scheduled_tasks()
    assert detect_test_runner(table) == "ps_table"
    for query in ("which scheduled task failed?", "nonzero LastResult", ""):
        out = compress_context(table, query, ccr=False, citations=False).compressed_text
        assert "nightly-017" in out
        assert "nightly-017     1" in out
        assert "TaskName" in out
        assert "--------" in out
        assert len(out) < 0.4 * len(table)


def test_ps_table_keeps_multiple_distinct_nonzero_and_hex_codes():
    codes = {5: "1", 17: "2147942401", 29: "2"}
    table = (
        "TaskName        LastResult\n"
        "--------        ----------\n"
        + "".join(f"nightly-{i:03d}     {codes.get(i, '0')}\n" for i in range(40))
    )
    out = compress_context(table, "", ccr=False, citations=False).compressed_text
    assert "nightly-005     1" in out
    assert "nightly-017     2147942401" in out
    assert "nightly-029     2" in out
    assert len(out) < 0.5 * len(table)

    hex_table = (
        "TaskName        LastResult\n"
        "--------        ----------\n"
        + "".join(
            f"nightly-{i:03d}     {'0x80070005' if i == 17 else '0x0'}\n"
            for i in range(40)
        )
    )
    hex_out = compress_context(hex_table, "", ccr=False, citations=False).compressed_text
    assert "nightly-017     0x80070005" in hex_out
    assert len(hex_out) < 0.4 * len(hex_table)


def test_ps_table_keeps_zero_outlier_in_nonzero_baseline_column():
    table = (
        "Name      Free(GB)\n"
        "----      --------\n"
        + "".join(f"node-{i:02d}   {0 if i == 17 else 100}\n" for i in range(40))
    )
    out = compress_context(table, "which node is out of disk space?", ccr=False, citations=False).compressed_text
    assert "node-17   0" in out
    assert len(out) < 0.4 * len(table)


def test_ps_table_keeps_all_categories_in_balanced_numeric_column():
    table = (
        "TaskName        ExitCode\n"
        "--------        --------\n"
        + "".join(f"job-{i:03d}         {i // 10}\n" for i in range(30))
    )
    out = compress_context(table, "", ccr=False, citations=False).compressed_text
    assert "job-000         0" in out
    assert "job-010         1" in out
    assert "job-020         2" in out
    assert len(out) < 0.6 * len(table)

