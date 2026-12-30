from tameru.compress_context import compress_context
from tameru.format_adapters import adapt_format


def test_yaml_multidoc_secret_match_keeps_enclosing_document() -> None:
    text = (
        "\n---\n".join(
            f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-{i}\ndata:\n  LOG_LEVEL: info"
            for i in range(20)
        )
        + "\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: db-creds\nstringData:\n  DB_PASSWORD: hunter2-plaintext\n"
    )
    r = compress_context(text, "is any secret stored in plain text", ccr=False, citations=False)
    out = r.compressed_text
    assert "db-creds" in out
    assert "DB_PASSWORD" in out
    assert "cfg-7" not in out


def test_yaml_single_doc_secret_match_preserves_existing_behavior() -> None:
    lines = [f"key{i}: v{i}" for i in range(15)]
    lines.append("kind: Secret")
    lines.extend(f"key{i}: v{i}" for i in range(15, 30))
    text = "\n".join(lines)
    r = compress_context(text, "secret", ccr=False, citations=False)
    assert "kind: Secret" in r.compressed_text


def _pod_documents():
    documents = []
    for i in range(20):
        status = ("  phase: Failed\n  containerStatuses:\n  - lastState:\n"
                  "      terminated:\n        reason: OOMKilled\n        exitCode: 137"
                  if i == 7 else "  phase: Running")
        documents.append(
            f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: worker-{i}\n"
            f"spec:\n  containers:\n  - name: app\n    image: shop/app:1.{i}\nstatus:\n{status}"
        )
    return documents


def test_failure_selection_keeps_the_entire_pod_document():
    documents = _pod_documents()
    source = "---\n" + "\n---\n".join(documents)
    result = compress_context(source, "which pod failed and why", ccr=False, citations=False)
    assert documents[7] in result.compressed_text
    assert "worker-3" not in result.compressed_text
    assert result.receipt["adapter"]["name"] == "yaml_documents"


def test_named_pod_selection_keeps_its_complete_status():
    documents = _pod_documents()
    source = "---\n" + "\n---\n".join(documents)
    result = compress_context(source, "show worker-7", ccr=False, citations=False)
    assert documents[7] in result.compressed_text
    assert "worker-3" not in result.compressed_text


def test_absent_pod_query_keeps_original_stream():
    source = "---\n" + "\n---\n".join(_pod_documents())
    result = compress_context(source, "missing-pod-999", ccr=False, citations=False)
    assert result.fail_open
    assert result.compressed_text == source


def test_yaml_single_doc_with_leading_separator_falls_back_to_adapt_yaml() -> None:
    source = (
        "---\n"
        "services:\n"
        "  billing:\n"
        "    host: billing.internal\n"
        "    port: 8080\n"
        "  database:\n"
        "    host: db.internal\n"
        "    port: 5432\n"
        "    timeout_ms: 3000\n"
        "  cache:\n"
        "    host: redis.internal\n"
        "    port: 6379\n"
        "  logging:\n"
        "    level: info\n"
        "    format: json\n"
    )
    adapted = adapt_format(source, "timeout_ms", format_name="yaml")
    assert adapted.applied
    assert adapted.reason == "matching subtree with parent keys"
    assert "timeout_ms: 3000" in adapted.text
    assert "billing.internal" not in adapted.text
    assert "redis.internal" not in adapted.text

    result = compress_context(source, "timeout_ms", ccr=False, citations=False)
    assert "timeout_ms: 3000" in result.compressed_text
    assert "billing.internal" not in result.compressed_text
    assert len(result.compressed_text) < len(source)


def test_yaml_single_doc_large_with_leading_separator_compacts() -> None:
    lines = ["---"]
    for i in range(25):
        lines.append(f"section_{i}:")
        lines.append(f"  host: svc-{i}.internal")
        lines.append(f"  port: {8000 + i}")
    source = "\n".join(lines) + "\n"
    result = compress_context(source, "section_7", ccr=False, citations=False)
    assert "section_7:" in result.compressed_text
    assert "svc-7.internal" in result.compressed_text
    assert "svc-1.internal" not in result.compressed_text
    assert len(result.compressed_text) < 0.5 * len(source)


def test_yaml_single_doc_with_leading_comment_and_separator_falls_back() -> None:
    source = (
        "# Application config\n"
        "---\n"
        "services:\n"
        "  billing:\n"
        "    host: billing.internal\n"
        "  database:\n"
        "    host: db.internal\n"
        "    timeout_ms: 3000\n"
        "  cache:\n"
        "    host: redis.internal\n"
    )
    adapted = adapt_format(source, "timeout_ms", format_name="yaml")
    assert adapted.applied
    assert adapted.reason == "matching subtree with parent keys"
    assert "timeout_ms: 3000" in adapted.text
    assert "billing.internal" not in adapted.text


def test_yaml_single_doc_with_directive_still_declines() -> None:
    source = (
        "%YAML 1.2\n"
        "---\n"
        "services:\n"
        "  billing:\n"
        "    host: billing.internal\n"
        "  database:\n"
        "    host: db.internal\n"
        "    timeout_ms: 3000\n"
    )
    adapted = adapt_format(source, "timeout_ms", format_name="yaml")
    assert not adapted.applied
    assert adapted.reason == "document directives require the original stream"


def test_yaml_multidoc_all_matching_still_declines_without_fallback() -> None:
    source = (
        "---\n"
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-0\n"
        "---\n"
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg-1\n"
    )
    adapted = adapt_format(source, "ConfigMap", format_name="yaml")
    assert not adapted.applied
    assert adapted.reason == "no selective document match"
    assert adapted.total_records == 2


def test_yaml_single_doc_with_leading_separator_and_block_scalar_declines() -> None:
    source = (
        "---\n"
        "services:\n"
        "  database:\n"
        "    timeout_ms: 3000\n"
        "    script: |\n"
        "      echo hello\n"
    )
    adapted = adapt_format(source, "timeout_ms", format_name="yaml")
    assert not adapted.applied
    assert adapted.reason == "block scalars require whole-document selection"
