from tameru.compress_context import compress_context
from tameru.format_adapters import adapt_format


def _manifest():
    return (
        "\n---\n".join(
            f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-{i}\ndata:\n  LOG_LEVEL: info"
            for i in range(20)
        )
        + "\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: db-creds\nstringData:\n  DB_PASSWORD: hunter2-plaintext\n"
    )


def test_yaml_documents_outliers_keeps_secret_and_first_configmap():
    text = _manifest()
    r = compress_context(text, "", ccr=False, citations=False)
    assert "db-creds" in r.compressed_text
    assert "DB_PASSWORD" in r.compressed_text
    assert "cfg-0" in r.compressed_text
    assert "cfg-7" not in r.compressed_text
    assert len(r.compressed_text) < 0.5 * len(text)


def test_yaml_documents_outliers_keeps_value_outlier():
    docs = []
    for i in range(20):
        level = "debug" if i == 13 else "info"
        docs.append(
            f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-{i}\ndata:\n  LOG_LEVEL: {level}"
        )
    text = "\n---\n".join(docs)
    r = compress_context(text, "", ccr=False, citations=False)
    assert "cfg-13" in r.compressed_text
    assert "LOG_LEVEL: debug" in r.compressed_text
    assert "cfg-7" not in r.compressed_text


def test_yaml_documents_outliers_declines_few_documents():
    text = "\n---\n".join(
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-{i}\ndata:\n  LOG_LEVEL: info"
        for i in range(3)
    )
    r = compress_context(text, "", ccr=False, citations=False)
    assert r.compressed_text.strip() == text.strip()


def test_yaml_documents_outliers_preserves_divergent_pods_without_dominance():
    phases = ["Running", "Running", "Running", "Failed", "CrashLoopBackOff", "Pending"]
    text = "\n---\n".join(
        f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-{i}\nstatus:\n  phase: {phase}"
        for i, phase in enumerate(phases)
    )
    adapted = adapt_format(text, "", format_name="yaml")
    assert not adapted.applied
    assert adapted.text == text

    r = compress_context(text, "", ccr=False, citations=False)
    for i, phase in enumerate(phases):
        assert f"name: pod-{i}" in r.compressed_text
        assert f"phase: {phase}" in r.compressed_text
    assert r.compressed_text.strip() == text.strip()


def test_yaml_documents_outliers_preserves_even_split():
    text = "\n---\n".join(
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-{i}\ndata:\n  LOG_LEVEL: {'info' if i < 3 else 'debug'}"
        for i in range(6)
    )
    adapted = adapt_format(text, "", format_name="yaml")
    assert not adapted.applied
    assert adapted.text == text

    r = compress_context(text, "", ccr=False, citations=False)
    assert r.compressed_text.strip() == text.strip()


def test_yaml_documents_outliers_folds_repetitive_group_while_keeping_divergent_group():
    configmaps = [
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-{i}\ndata:\n  LOG_LEVEL: info"
        for i in range(20)
    ]
    phases = ["Running", "Running", "Running", "Failed", "CrashLoopBackOff", "Pending"]
    pods = [
        f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-{i}\nstatus:\n  phase: {phase}"
        for i, phase in enumerate(phases)
    ]
    text = "\n---\n".join(configmaps + pods)

    adapted = adapt_format(text, "", format_name="yaml")
    assert adapted.applied
    assert adapted.kept_records == 7
    assert "name: cfg-0" in adapted.text
    assert "name: cfg-7" not in adapted.text
    for i, phase in enumerate(phases):
        assert f"name: pod-{i}" in adapted.text
        assert f"phase: {phase}" in adapted.text

    r = compress_context(text, "", ccr=False, citations=False)
    assert "name: cfg-0" in r.compressed_text
    assert "name: cfg-7" not in r.compressed_text
    for i, phase in enumerate(phases):
        assert f"name: pod-{i}" in r.compressed_text
        assert f"phase: {phase}" in r.compressed_text


def test_yaml_documents_outliers_keeps_four_doc_divergent_group_in_mixed_stream():
    configmaps = [
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-{i}\ndata:\n  LOG_LEVEL: info"
        for i in range(10)
    ]
    phases = ["Running", "Running", "Failed", "Failed"]
    pods = [
        f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-{i}\nstatus:\n  phase: {phase}"
        for i, phase in enumerate(phases)
    ]
    text = "\n---\n".join(configmaps + pods)

    adapted = adapt_format(text, "", format_name="yaml")
    assert adapted.applied
    assert adapted.kept_records == 5
    assert "name: cfg-0" in adapted.text
    assert "name: cfg-5" not in adapted.text
    for i in range(4):
        assert f"name: pod-{i}" in adapted.text


def test_yaml_documents_outliers_still_folds_at_exact_60_percent_dominance():
    phases = ["Running", "Running", "Running", "Failed", "Pending"]
    text = "\n---\n".join(
        f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-{i}\nstatus:\n  phase: {phase}"
        for i, phase in enumerate(phases)
    )
    adapted = adapt_format(text, "", format_name="yaml")
    assert adapted.applied
    assert adapted.kept_records == 3
    assert "name: pod-0" in adapted.text
    assert "name: pod-1" not in adapted.text
    assert "name: pod-2" not in adapted.text
    assert "name: pod-3" in adapted.text
    assert "phase: Failed" in adapted.text
    assert "name: pod-4" in adapted.text
    assert "phase: Pending" in adapted.text
