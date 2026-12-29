from tameru.agent_formats import detect_test_runner, _classify_status_table, preprocess_test_output
from tameru.compress_context import compress_context


def _health_text():
    rows = [
        f"svc-{i:<10} {'OK' if i not in (4, 17) else 'DOWN':10} {10 + i}ms"
        for i in range(30)
    ]
    return "\n".join(["SERVICE        STATUS     LATENCY"] + rows)


def test_status_table_health_compresses_outliers():
    text = _health_text()
    assert detect_test_runner(text) == "status_table"
    r = compress_context(text, "", ccr=False, citations=False, anchor_errors=True)
    assert "svc-4" in r.compressed_text
    assert "svc-17" in r.compressed_text
    assert "DOWN" in r.compressed_text
    assert not r.fail_open
    assert len(r.compressed_text) < 0.3 * len(text)


def test_status_table_df_keeps_high_use_outlier():
    rows = [
        f"/dev/sd{chr(97 + i)}1      100G  {20 + i}G  50G  {20 + i}% /mnt/d{i}"
        for i in range(20)
    ]
    rows.append("/dev/sdz1      100G   97G   3G  97% /var/lib/postgresql")
    text = "\n".join(["Filesystem      Size  Used Avail Use% Mounted on"] + rows)
    assert detect_test_runner(text) == "status_table"
    r = compress_context(text, "", ccr=False, citations=False, anchor_errors=True)
    assert "sdz1" in r.compressed_text
    assert not r.fail_open


def test_status_table_kubectl_top_keeps_cpu_outlier():
    rows = [f"web-{i}-abc        {20 + i}m          {150 + i}Mi" for i in range(20)]
    rows.append("worker-x-9        3950m        7900Mi")
    text = "\n".join(["NAME              CPU(cores)   MEMORY(bytes)"] + rows)
    assert detect_test_runner(text) == "status_table"
    r = compress_context(text, "", ccr=False, citations=False, anchor_errors=True)
    assert "worker-x-9" in r.compressed_text
    assert not r.fail_open


def test_status_table_no_outliers_keeps_all():
    rows = [f"svc-{i:<10} {'OK':10} {10 + i}ms" for i in range(30)]
    lines = ["SERVICE        STATUS     LATENCY"] + rows
    keep, _, _ = _classify_status_table(lines)
    assert all(keep)


def test_status_table_too_many_outliers_keeps_all():
    rows = [
        f"svc-{i:<10} {'DOWN' if i < 10 else 'OK':10} {10 + i}ms"
        for i in range(30)
    ]
    lines = ["SERVICE        STATUS     LATENCY"] + rows
    keep, _, _ = _classify_status_table(lines)
    assert all(keep)


def test_status_table_not_detected_for_csv_prose_short_rows():
    csv = "\n".join(["SERVICE,STATUS,LATENCY"] + [f"svc-{i},OK,10ms" for i in range(15)])
    assert detect_test_runner(csv) is None

    prose = "\n".join(["This is a paragraph with words"] + [f"line {i} has words" for i in range(15)])
    assert detect_test_runner(prose) is None

    short = "\n".join(["SERVICE        STATUS     LATENCY"] + [f"svc-{i:<10} OK 10ms" for i in range(10)])
    assert detect_test_runner(short) is None


def test_kubectl_pods_still_detected_before_status_table():
    text = "\n".join([
        "NAME   READY   STATUS   RESTARTS   AGE",
        "pod-0  1/1     Running  0          1d",
        "pod-1  1/1     Running  0          1d",
        "pod-2  1/1     Running  0          1d",
    ])
    assert detect_test_runner(text) == "kubectl_pods"


def test_full_row_with_spaced_mount_survives():
    base = ('Filesystem Size Used Avail Use% Mounted on\n'
            + '\n'.join(f'tmpfs 100G 10G 90G 10% /mnt/vol{i}' for i in range(30)))
    full = '/dev/archive 100G 100G 0G 100% /mnt/archive data'
    source = base + '\n/dev/data 100G 95G 5G 95% /data\n' + full + '\n'
    for out in (preprocess_test_output(source, "which filesystems are full"),
                compress_context(source, "which filesystems are full",
                                 ccr=False, citations=False).compressed_text):
        assert full in out
        assert '/dev/data 100G 95G 5G 95% /data' in out
        assert 'Filesystem Size Used Avail Use% Mounted on' in out
        assert len(out) < len(source) / 2


def test_status_table_normalizes_duration_units_ms_and_s():
    for p95 in ("45000ms", "45s"):
        rows = [f"api-{i:02d}  Healthy  {110 + i % 30}ms  {2 + i % 3}" for i in range(40)]
        rows[23] = f"ledger-sync  Healthy  {p95}  3"
        rows[31] = "report-gen  Healthy  900ms  3"
        text = "SERVICE  STATUS  P95  REPLICAS\n" + "\n".join(rows) + "\n"
        r = compress_context(text, "which service is slow", ccr=False, citations=False)
        assert not r.fail_open
        assert "ledger-sync" in r.compressed_text
        assert "report-gen" in r.compressed_text
        assert len(r.compressed_text) < 0.3 * len(text)


def test_status_table_duration_smaller_unit_is_not_false_outlier():
    rows = [f"api-{i:02d}  Healthy  {1 + (i % 2) * 0.5:.1f}s" for i in range(30)]
    rows[5] = "fast-svc  Healthy  200ms"
    rows[20] = "slow-svc  Healthy  10s"
    lines = ["SERVICE  STATUS  P95"] + rows
    keep, _, _ = _classify_status_table(lines)
    assert keep[0]
    assert not keep[6]  # 200ms < 1s..1.5s median, not a high outlier
    assert keep[21]  # 10s >= 5 * median


def test_status_table_normalizes_byte_units_mi_and_gi():
    rows = [f"web-{i:02d}  {20 + i}m  {100 + i}Mi" for i in range(30)]
    rows[10] = "tiny-pod  25m  512Ki"
    rows[18] = "leak-pod  25m  4Gi"
    lines = ["NAME  CPU(cores)  MEMORY(bytes)"] + rows
    keep, _, _ = _classify_status_table(lines)
    assert keep[0]
    assert not keep[11]  # 512Ki is smaller than ~115Mi
    assert keep[19]  # 4Gi >> 5 * ~115Mi


def test_status_table_disambiguates_minutes_vs_millicores():
    # Duration column: 'm' means minutes when time units are present.
    dur_rows = [f"api-{i:02d}  Healthy  {110 + i % 20}ms" for i in range(30)]
    dur_rows[12] = "stuck-job  Healthy  2m"
    dur_lines = ["SERVICE  STATUS  P95"] + dur_rows
    keep_dur, _, _ = _classify_status_table(dur_lines)
    assert keep_dur[13]
    assert not keep_dur[1]

    # CPU column: 'm' means millicores when paired with bare cores.
    cpu_rows = [f"web-{i:02d}  {20 + i}m  150Mi" for i in range(30)]
    cpu_rows[12] = "heavy-pod  2  150Mi"
    cpu_lines = ["NAME  CPU(cores)  MEMORY(bytes)"] + cpu_rows
    keep_cpu, _, _ = _classify_status_table(cpu_lines)
    assert keep_cpu[13]
    assert not keep_cpu[1]


def test_status_table_exact_5x_boundary_across_units():
    # Exact 300ms median with >5 distinct values so categorical rule does not trigger.
    vals = [f"{293 + (i % 7)}ms" for i in range(14)] + ["300ms", "300ms"] + [f"{301 + (i % 7)}ms" for i in range(13)] + ["1.5s"]
    rows = [f"api-{i:02d}  Healthy  {v}" for i, v in enumerate(vals)]
    lines = ["SERVICE  STATUS  P95"] + rows
    keep, _, _ = _classify_status_table(lines)
    assert keep[30]
    assert not keep[1]


def test_status_table_incompatible_unit_families_fail_safe():
    rows = [f"item-{i:02d}  {100 + i}ms" for i in range(29)]
    rows.append("weird-row  5000G")
    lines = ["ITEM  METRIC"] + rows
    keep, _, _ = _classify_status_table(lines)
    assert all(keep)

