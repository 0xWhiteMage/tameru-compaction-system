from tameru.agent_formats import detect_test_runner, preprocess_test_output
from tameru.compress_context import compress_context


def _terraform_fixture() -> str:
    lines: list[str] = []
    for i in range(15):
        lines.append(f"  # aws_s3_object.asset[{i}] will be updated in-place")
        lines.append('  ~ resource "aws_s3_object" "asset" {')
        lines.append(f'      ~ etag = "e{i}" -> (known after apply)')
        lines.append("    }")

    lines.append("  # aws_db_instance.main must be replaced")
    lines.append('-/+ resource "aws_db_instance" "main" {')
    lines.append('      ~ engine_version = "14.9" -> "16.2" # forces replacement')
    lines.append("    }")

    lines.append("  # aws_iam_role.old will be destroyed")
    lines.append('  - resource "aws_iam_role" "old" {')
    lines.append('      - name = "old"')
    lines.append("    }")

    lines.append("")
    lines.append("Plan: 0 to add, 15 to change, 2 to destroy.")
    return "\n".join(lines)


def test_detect_terraform_plan() -> None:
    text = _terraform_fixture()
    assert detect_test_runner(text) == "terraform_plan"


def test_compress_terraform_plan() -> None:
    text = _terraform_fixture()

    compressed = compress_context(text, "", ccr=False, citations=False).compressed_text
    assert "aws_db_instance.main must be replaced" in compressed
    assert "forces replacement" in compressed
    assert "aws_iam_role.old will be destroyed" in compressed
    assert "Plan: 0 to add, 15 to change, 2 to destroy." in compressed
    assert "aws_s3_object.asset[0]" in compressed
    assert "aws_s3_object.asset[7]" not in compressed
    assert len(compressed) < 0.5 * len(text)

    compressed_query = compress_context(
        text, "will anything be destroyed", ccr=False, citations=False
    ).compressed_text
    assert "aws_db_instance.main must be replaced" in compressed_query
    assert "forces replacement" in compressed_query
    assert "aws_iam_role.old will be destroyed" in compressed_query
    assert "Plan: 0 to add, 15 to change, 2 to destroy." in compressed_query
    assert "aws_s3_object.asset[0]" in compressed_query
    assert "aws_s3_object.asset[7]" not in compressed_query
    assert len(compressed_query) < 0.5 * len(text)


def test_small_terraform_plan_not_detected() -> None:
    text = "\n".join(
        [
            "  # aws_s3_object.a will be updated in-place",
            '  ~ resource "aws_s3_object" "a" {',
            "    }",
            "  # aws_s3_object.b will be updated in-place",
            '  ~ resource "aws_s3_object" "b" {',
            "    }",
            "  # aws_s3_object.c will be updated in-place",
            '  ~ resource "aws_s3_object" "c" {',
            "    }",
            "Plan: 0 to add, 3 to change, 0 to destroy.",
        ]
    )
    assert detect_test_runner(text) != "terraform_plan"


def test_prose_not_detected() -> None:
    text = "Some notes\n# notes will be created\nmore text"
    assert detect_test_runner(text) != "terraform_plan"


def test_compress_terraform_plan_keeps_tainted_and_requested_replacements() -> None:
    lines: list[str] = ["Terraform will perform the following actions:", ""]
    for i in range(10):
        lines.append(f"  # aws_s3_object.asset[{i}] will be updated in-place")
        lines.append('  ~ resource "aws_s3_object" "asset" {')
        lines.append(f'      ~ etag = "e{i}" -> (known after apply)')
        lines.append("    }")

    lines.extend(
        [
            "  # aws_db_instance.tainted_db is tainted, so must be replaced",
            '-/+ resource "aws_db_instance" "tainted_db" {',
            '      ~ id = "db-123" -> (known after apply)',
            "    }",
            "  # aws_db_instance.requested_db will be replaced, as requested",
            '-/+ resource "aws_db_instance" "requested_db" {',
            '      ~ id = "db-456" -> (known after apply)',
            "    }",
            "  # aws_db_instance.triggered_db will be replaced due to changes in replace_triggered_by",
            '-/+ resource "aws_db_instance" "triggered_db" {',
            '      ~ id = "db-789" -> (known after apply)',
            "    }",
            "",
            "Plan: 3 to add, 10 to change, 3 to destroy.",
        ]
    )
    text = "\n".join(lines)

    assert detect_test_runner(text) == "terraform_plan"

    for query in ("", "will anything be replaced"):
        compressed = compress_context(text, query, ccr=False, citations=False).compressed_text
        assert "aws_db_instance.tainted_db is tainted, so must be replaced" in compressed
        assert 'id = "db-123"' in compressed
        assert "aws_db_instance.requested_db will be replaced, as requested" in compressed
        assert 'id = "db-456"' in compressed
        assert (
            "aws_db_instance.triggered_db will be replaced due to changes in replace_triggered_by"
            in compressed
        )
        assert 'id = "db-789"' in compressed
        assert "Plan: 3 to add, 10 to change, 3 to destroy." in compressed
        assert "aws_s3_object.asset[0]" in compressed
        assert "aws_s3_object.asset[7]" not in compressed


def test_compress_terraform_plan_keeps_all_many_tainted_and_requested_replacements() -> None:
    lines: list[str] = ["Terraform will perform the following actions:", ""]
    for i in range(6):
        lines.append(f"  # aws_s3_object.asset[{i}] will be updated in-place")
        lines.append('  ~ resource "aws_s3_object" "asset" {')
        lines.append(f'      ~ etag = "e{i}" -> (known after apply)')
        lines.append("    }")
    for i in range(5):
        lines.append(f"  # aws_db_instance.tainted[{i}] is tainted, so must be replaced")
        lines.append('-/+ resource "aws_db_instance" "tainted" {')
        lines.append(f'      ~ id = "tainted-{i}" -> (known after apply)')
        lines.append("    }")
    for i in range(5):
        lines.append(f"  # aws_db_instance.requested[{i}] will be replaced, as requested")
        lines.append('-/+ resource "aws_db_instance" "requested" {')
        lines.append(f'      ~ id = "requested-{i}" -> (known after apply)')
        lines.append("    }")
    lines.extend(["", "Plan: 10 to add, 6 to change, 10 to destroy."])
    text = "\n".join(lines)

    compressed = compress_context(text, "", ccr=False, citations=False).compressed_text
    for i in range(5):
        assert f"aws_db_instance.tainted[{i}] is tainted, so must be replaced" in compressed
        assert f"aws_db_instance.requested[{i}] will be replaced, as requested" in compressed
    assert "aws_s3_object.asset[0]" in compressed
    assert "aws_s3_object.asset[4]" not in compressed


def test_detect_terraform_plan_tainted_and_requested_only() -> None:
    tainted_lines = [
        f"  # aws_db_instance.tainted[{i}] is tainted, so must be replaced\n-/+ resource \"aws_db_instance\" \"tainted\" {{}}"
        for i in range(6)
    ]
    tainted_lines.append("Plan: 6 to add, 0 to change, 6 to destroy.")
    assert detect_test_runner("\n".join(tainted_lines)) == "terraform_plan"

    requested_lines = [
        f"  # aws_db_instance.requested[{i}] will be replaced, as requested\n-/+ resource \"aws_db_instance\" \"requested\" {{}}"
        for i in range(6)
    ]
    requested_lines.append("Plan: 6 to add, 0 to change, 6 to destroy.")
    assert detect_test_runner("\n".join(requested_lines)) == "terraform_plan"


def test_prose_with_tainted_or_replaced_not_detected() -> None:
    text = (
        "Some notes\n"
        "# notes is tainted, so must be replaced\n"
        "# notes will be replaced, as requested\n"
        "more text"
    )
    assert detect_test_runner(text) != "terraform_plan"


def _s3_bucket_create_fixture(count: int = 10) -> str:
    lines: list[str] = ["Terraform will perform the following actions:", ""]
    for i in range(count):
        lines.extend(
            [
                f"  # aws_s3_bucket.b{i} will be created",
                f'  + resource "aws_s3_bucket" "b{i}" {{',
                f'      + bucket = "my-app-bucket-{i}"',
                f'      + acl    = "private-{i}"',
                "      + tags   = {",
                f'          + "env" = "stage-{i}"',
                "        }",
                "    }",
            ]
        )
    lines.extend(["", f"Plan: {count} to add, 0 to change, 0 to destroy."])
    return "\n".join(lines)


def test_terraform_plan_header_query_hit_preserves_enclosing_resource_block() -> None:
    text = _s3_bucket_create_fixture()

    reduced = preprocess_test_output(text, "what happens to aws_s3_bucket.b7")
    assert reduced is not None
    expected_block = "\n".join(
        [
            "  # aws_s3_bucket.b7 will be created",
            '  + resource "aws_s3_bucket" "b7" {',
            '      + bucket = "my-app-bucket-7"',
            '      + acl    = "private-7"',
            "      + tags   = {",
            '          + "env" = "stage-7"',
            "        }",
            "    }",
        ]
    )
    assert expected_block in reduced
    assert "aws_s3_bucket.b0 will be created" in reduced
    assert "aws_s3_bucket.b4 will be created" not in reduced
    assert "aws_s3_bucket.b8 will be created" not in reduced
    assert "Plan: 10 to add, 0 to change, 0 to destroy." in reduced

    compressed = compress_context(
        text, "what happens to aws_s3_bucket.b7", ccr=False, citations=False
    ).compressed_text
    assert expected_block in compressed
    assert "aws_s3_bucket.b4 will be created" not in compressed


def test_terraform_plan_attribute_query_hit_preserves_enclosing_resource_block() -> None:
    text = _s3_bucket_create_fixture()

    reduced = preprocess_test_output(text, "my-app-bucket-7")
    assert reduced is not None
    expected_block = "\n".join(
        [
            "  # aws_s3_bucket.b7 will be created",
            '  + resource "aws_s3_bucket" "b7" {',
            '      + bucket = "my-app-bucket-7"',
            '      + acl    = "private-7"',
            "      + tags   = {",
            '          + "env" = "stage-7"',
            "        }",
            "    }",
        ]
    )
    assert expected_block in reduced
    assert "aws_s3_bucket.b5 will be created" not in reduced

    compressed = compress_context(
        text, "my-app-bucket-7", ccr=False, citations=False
    ).compressed_text
    assert expected_block in compressed
    assert "aws_s3_bucket.b5 will be created" not in compressed


def test_terraform_plan_multiple_query_hits_expand_each_enclosing_block() -> None:
    text = _s3_bucket_create_fixture()

    reduced = preprocess_test_output(text, "compare b3 and stage-7")
    assert reduced is not None
    assert "  # aws_s3_bucket.b3 will be created" in reduced
    assert '      + bucket = "my-app-bucket-3"' in reduced
    assert '      + acl    = "private-3"' in reduced
    assert "  # aws_s3_bucket.b7 will be created" in reduced
    assert '      + bucket = "my-app-bucket-7"' in reduced
    assert '      + acl    = "private-7"' in reduced
    assert "aws_s3_bucket.b5 will be created" not in reduced


def test_terraform_plan_broad_query_still_respects_selectivity_cap() -> None:
    text = _s3_bucket_create_fixture()

    reduced = preprocess_test_output(text, "bucket resource created")
    assert reduced is not None
    assert "aws_s3_bucket.b0 will be created" in reduced
    assert "aws_s3_bucket.b7 will be created" not in reduced
    assert "my-app-bucket-7" not in reduced
    assert len(reduced) < 0.5 * len(text)

