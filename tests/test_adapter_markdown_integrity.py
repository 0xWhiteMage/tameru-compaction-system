import pytest

from tameru.format_adapters import adapt_format


def markdown(text, query="needle"):
    return adapt_format(text, query, format_name="markdown")


@pytest.mark.parametrize("fence", ["````", "~~~~"])
def test_shorter_fence_cannot_expose_a_heading_inside_code(fence):
    text = f"# Intro\n{fence}\nquiet\n{fence[:3]}\n# needle\ninside\n{fence}\n# Other\nquiet"
    result = markdown(text)
    assert result.applied
    assert f"{fence}\nquiet\n{fence[:3]}\n# needle\ninside\n{fence}" in result.text


def test_fence_with_trailing_text_is_not_a_closing_fence():
    text = "# Intro\n```\nquiet\n``` not a close\n# needle\ninside\n```\n# Other\nquiet"
    assert "``` not a close\n# needle\ninside\n```" in markdown(text).text


def test_unterminated_fence_preserves_the_original():
    text = "# needle\nanswer\n# Other\n```\nquiet"
    result = markdown(text)
    assert not result.applied
    assert result.text == text


def test_repeated_heading_text_preserves_each_ancestor_path():
    text = "# A\n## shared\n### needle1\nanswer1\n# B\n## shared\n### needle2\nanswer2\n# C\nquiet"
    result = markdown(text, "needle1 needle2")
    assert result.applied
    assert "# B\n## shared\n\n### needle2" in result.text
    assert result.text.count("## shared") == 2


def test_shared_ancestor_is_emitted_once_for_sibling_matches():
    result = markdown("# A\n## needle1\na\n## needle2\nb\n# Other\nquiet", "needle1 needle2")
    assert result.text.count("# A") == 1


def test_empty_markdown_is_unchanged():
    assert markdown("").text == ""


def test_matched_heading_retains_subsections_and_excludes_siblings():
    from tameru.compress_context import compress_context

    md = "# Runbook\n\n" + "".join(
        f"## service-{i}\n\nOwner: team {i % 5}.\n\n### Rollback\n\nRun `rollback --to {i * 11}` and wait.\n\n"
        for i in range(40)
    )
    query = "how do I roll back service-17?"

    adapted = adapt_format(md, query, format_name="markdown")
    assert adapted.applied
    assert "# Runbook" in adapted.text
    assert "## service-17" in adapted.text
    assert "### Rollback" in adapted.text
    assert "rollback --to 187" in adapted.text
    assert "rollback --to 429" not in adapted.text
    assert "## service-16" not in adapted.text
    assert "## service-18" not in adapted.text
    assert "## service-39" not in adapted.text

    compacted = compress_context(md, query)
    assert "## service-17" in compacted.compressed_text
    assert "rollback --to 187" in compacted.compressed_text
    assert "rollback --to 429" not in compacted.compressed_text
    assert "## service-39" not in compacted.compressed_text


def test_matched_heading_retains_nested_subsections_and_heading_only_parent():
    text = (
        "# Runbook\n"
        "## service-17\n"
        "### Rollback\n"
        "Run `rollback --to 187`.\n"
        "#### Verify\n"
        "Check health endpoint.\n"
        "## service-18\n"
        "### Rollback\n"
        "Run `rollback --to 198`.\n"
    )
    result = markdown(text, "service-17")
    assert result.applied
    assert "## service-17" in result.text
    assert "### Rollback" in result.text
    assert "rollback --to 187" in result.text
    assert "#### Verify" in result.text
    assert "Check health endpoint." in result.text
    assert "## service-18" not in result.text
    assert "rollback --to 198" not in result.text


def test_matched_section_body_retains_subsections():
    text = (
        "# Runbook\n"
        "## Payments API\n"
        "Service ID: svc-17\n"
        "### Rollback\n"
        "Run `rollback --to 187`.\n"
        "## Orders API\n"
        "Service ID: svc-18\n"
        "### Rollback\n"
        "Run `rollback --to 198`.\n"
    )
    result = markdown(text, "svc-17")
    assert result.applied
    assert "## Payments API" in result.text
    assert "### Rollback" in result.text
    assert "rollback --to 187" in result.text
    assert "## Orders API" not in result.text
    assert "rollback --to 198" not in result.text


def test_matched_root_heading_declines_when_all_sections_are_descendants():
    text = "# service-17\nintro\n## Deploy\nstep 1\n## Rollback\nstep 2"
    result = markdown(text, "service-17")
    assert not result.applied
    assert result.text == text


def test_matched_heading_with_gap_marker_has_no_gap_before_subsection():
    md = "# Runbook\n\n" + "".join(
        f"## service-{i}\n\nOwner: team {i % 5}.\n\n### Rollback\n\nRun `rollback --to {i * 11}` and wait.\n\n"
        for i in range(5)
    )
    result = adapt_format(
        md,
        "service-2",
        format_name="markdown",
        gap_marker=lambda omitted, total: f"<<GAP {omitted}/{total}>>",
    )
    assert result.applied
    s2 = result.text.index("## service-2")
    rb = result.text.index("### Rollback")
    assert "<<GAP" not in result.text[s2:rb]
    assert result.text.count("<<GAP") == 2

