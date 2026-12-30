from tameru.format_adapters import adapt_format
from tameru.compress_context import compress_context


def test_csv_outliers_keeps_outlier_and_compresses():
    rows = ["account,plan,mrr_usd,overdue_days"]
    rows.extend(f"acct-{i},team,{100 + i},0" for i in range(45))
    rows.append("acct-9081,enterprise,12500,94")
    text = "\n".join(rows)

    result = adapt_format(text, "")
    assert result.applied
    assert result.text.startswith("account,plan,mrr_usd,overdue_days")
    assert "acct-9081" in result.text
    assert "12500" in result.text
    assert "acct-7," not in result.text
    assert "rows omitted" in result.text

    compressed = compress_context(text, "", ccr=False, citations=False, anchor_errors=True)
    compressed_text = compressed.compressed_text
    assert "acct-9081" in compressed_text
    assert "12500" in compressed_text
    assert len(compressed_text) < len(text) / 2


def test_tsv_outliers_with_weak_query():
    rows = ["job\tqueue\tduration_s\tstatus"]
    rows.extend(f"job-{i}\tdefault\t{5 + i % 9}\tdone" for i in range(40))
    rows.append("job-777\tdefault\t3600\ttimeout")
    text = "\n".join(rows)

    result = adapt_format(text, "which job timed out")
    assert result.applied
    assert "job-777" in result.text


def test_unrelated_query_declines():
    rows = ["account,plan,mrr_usd,overdue_days"]
    rows.extend(f"acct-{i},team,{100 + i},0" for i in range(45))
    rows.append("acct-9081,enterprise,12500,94")
    text = "\n".join(rows)

    result = adapt_format(text, "what is the weather in paris?")
    assert not result.applied


def test_uniform_csv_declines():
    rows = ["id,label"]
    rows.extend(f"v{i},same" for i in range(20))
    text = "\n".join(rows)

    result = adapt_format(text, "")
    assert not result.applied


def test_too_many_outliers_declines():
    rows = ["id,status,value"]
    rows.extend(f"ok-{i},ok,1" for i in range(20))
    rows.extend(f"bad-{i},failed,100" for i in range(10))
    text = "\n".join(rows)

    result = adapt_format(text, "")
    assert not result.applied


def test_distinctive_query_uses_old_path():
    rows = ["account,plan,mrr_usd,overdue_days"]
    rows.extend(f"acct-{i},team,{100 + i},0" for i in range(25))
    text = "\n".join(rows)

    result = adapt_format(text, "acct-12")
    assert result.applied
    assert result.reason == "header plus exact matching records"
    assert "acct-12," in result.text
    assert "acct-13," not in result.text


def test_csv_zero_median_numeric_outlier_not_dropped():
    rows = ["host,region,errors,status"]
    rows.extend(f"api-{i},us-east,0,ok" for i in range(30))
    rows.extend(f"api-{30 + i},us-east,{i + 1},ok" for i in range(5))
    rows.append("api-99,us-east,5000,ok")
    rows.append("api-100,us-east,0,degraded")
    text = "\n".join(rows)

    result = adapt_format(text, "")
    assert result.applied
    assert "api-99,us-east,5000,ok" in result.text
    assert "api-100,us-east,0,degraded" in result.text
    assert "api-0," not in result.text

    compressed = compress_context(text, "", ccr=False, citations=False, anchor_errors=True)
    assert not compressed.fail_open
    assert "api-99,us-east,5000,ok" in compressed.compressed_text
    assert "api-100,us-east,0,degraded" in compressed.compressed_text


def test_tsv_zero_median_numeric_outlier_only_column():
    rows = ["job\tqueue\tretries\tstatus"]
    rows.extend(f"job-{i}\tdefault\t0\tdone" for i in range(30))
    rows.extend(f"job-{30 + i}\tdefault\t{i + 1}\tdone" for i in range(5))
    rows.append("job-777\tdefault\t5000\tdone")
    text = "\n".join(rows)

    result = adapt_format(text, "which job had retries")
    assert result.applied
    assert "job-777\tdefault\t5000\tdone" in result.text
    assert "job-0\t" not in result.text


def test_csv_zero_median_dominant_zeros_keeps_grouped_nonzero_spikes():
    rows = ["host,region,errors,status"]
    rows.extend(f"api-{i},us-east,0,ok" for i in range(30))
    for offset, count in enumerate((100, 200, 300, 400, 500, 600), start=30):
        rows.append(f"api-{offset},us-east,{count},ok")
    rows.append("api-100,us-east,0,degraded")
    text = "\n".join(rows)

    result = adapt_format(text, "")
    assert result.applied
    for count in (100, 200, 300, 400, 500, 600):
        assert f",{count},ok" in result.text
    assert "api-100,us-east,0,degraded" in result.text


def test_csv_zero_median_without_dominant_zeros_or_spike_declines():
    rows = ["host,region,retries"]
    rows.extend(f"api-{i},us-east,0" for i in range(16))
    rows.extend(f"api-{16 + i},us-east,{(i % 7) + 1}" for i in range(14))
    text = "\n".join(rows)

    result = adapt_format(text, "")
    assert not result.applied
    assert result.reason == "no outliers"

