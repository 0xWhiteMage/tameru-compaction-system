"""E5: unified-diff and grep/rg adapters."""
import re
import sys
import time

import pytest

from tameru.agent_formats import (
    _grep_line_ref_query_spellings,
    _grep_parse_lines,
    _grouped_grep_parsed,
    adapt_grep_lines,
    adapt_unified_diff,
    apply_agent_adapters,
    detect_grep_lines,
    detect_unified_diff,
)
from tameru.compress_context import compress_context
from tameru.format_adapters import detect_format


def _diff(nfiles: int = 3, nh: int = 6) -> str:
    out = []
    for f in range(nfiles):
        out += [
            f"diff --git a/src/m{f}.py b/src/m{f}.py",
            "index 111..222 100644",
            f"--- a/src/m{f}.py",
            f"+++ b/src/m{f}.py",
        ]
        for h in range(nh):
            base = h * 40 + 1
            out += [
                f"@@ -{base},3 +{base},3 @@ def fn_{f}_{h}():",
                " ctx a",
                f"-    old_{f}_{h} = 1",
                f"+    new_{f}_{h} = 2",
                " ctx b",
            ]
    return "\n".join(out) + "\n"


def _hunks(text: str) -> list[list[str]]:
    hunks: list[list[str]] = []
    for ln in text.split("\n"):
        if ln.startswith("@@"):
            hunks.append([ln])
        elif hunks and ln[:1] in {" ", "-", "+"} and not ln.startswith(("--- ", "+++ ")):
            hunks[-1].append(ln)
    return hunks


def _marker(omitted: int, total: int) -> str:
    return f"<<gap {omitted}/{total}>>"


class TestDiff:
    def test_detection(self):
        d = _diff()
        assert detect_unified_diff(d)
        assert detect_format(d) == "diff"
        assert not detect_unified_diff("--- a\n+++ b\nnothing else")
        assert not detect_unified_diff("just text\nwith lines\n")
        assert adapt_unified_diff("not a diff", "x", gap_marker=None) is None

    def test_file_headers_stats_and_hunk_headers_are_always_kept(self):
        d = _diff()
        res = adapt_unified_diff(d, "what changed in new_1_3?", gap_marker=None)
        out = res.text
        for f in range(3):
            assert f"diff --git a/src/m{f}.py b/src/m{f}.py" in out
            assert f"--- a/src/m{f}.py" in out and f"+++ b/src/m{f}.py" in out
            assert f"# src/m{f}.py: +6 -6 in 6 hunks" in out
        for f in range(3):
            for h in range(6):
                assert f"@@ -{h * 40 + 1},3 +{h * 40 + 1},3 @@ def fn_{f}_{h}():" in out

    def test_query_matching_hunk_is_kept_whole_and_pairs_never_split(self):
        res = adapt_unified_diff(_diff(), "what changed in new_1_3?", gap_marker=None)
        assert res.kept_records == 1
        for body in _hunks(res.text):
            minus = [ln for ln in body if ln.startswith("-")]
            plus = [ln for ln in body if ln.startswith("+")]
            assert len(minus) == len(plus)  # a kept hunk has both sides
            if body[1:]:
                assert len(body) == 5  # header + ctx + - + + + ctx: never partial
        assert "-    old_1_3 = 1" in res.text and "+    new_1_3 = 2" in res.text
        assert "old_0_0" not in res.text and "old_2_5" not in res.text

    def test_identifier_in_hunk_header_context_selects_the_hunk(self):
        res = adapt_unified_diff(_diff(), "explain fn_2_4", gap_marker=None)
        assert "+    new_2_4 = 2" in res.text
        assert res.kept_records == 1

    def test_path_in_query_keeps_that_files_hunks(self):
        res = adapt_unified_diff(_diff(), "what changed in src/m1.py", gap_marker=None)
        assert res.kept_records == 6
        assert "new_1_0" in res.text and "new_0_0" not in res.text

    def test_weak_or_empty_query_keeps_first_and_last_hunk_per_file(self):
        for query in ("", "continue", "thanks"):
            res = adapt_unified_diff(_diff(), query, gap_marker=None)
            assert res.kept_records == 6  # 2 per file
            for f in range(3):
                assert f"new_{f}_0 = 2" in res.text and f"new_{f}_5 = 2" in res.text
                assert f"new_{f}_2 = 2" not in res.text

    def test_one_marker_per_contiguous_omitted_run(self):
        res = adapt_unified_diff(_diff(nfiles=1, nh=8), "new_0_3 or new_0_6", gap_marker=None)
        markers = re.findall(r"\[… (\d+) hunks? omitted …\]", res.text)
        # hunks 0-2 | keep 3 | 4-5 | keep 6 | 7  -> three runs
        assert markers == ["3", "2", "1"]
        custom = adapt_unified_diff(_diff(nfiles=1, nh=8), "new_0_3 or new_0_6", gap_marker=_marker)
        assert custom.text.count("<<gap") == 3
        assert "omitted …" not in custom.text
        total = len(_diff(nfiles=1, nh=8))
        assert all(f"/{total}>>" in m for m in re.findall(r"<<gap [^>]*>>", custom.text))

    def test_marker_counts_the_dropped_bodies(self):
        d = _diff(nfiles=1, nh=3)
        res = adapt_unified_diff(d, "new_0_1", gap_marker=_marker)
        counts = [int(m) for m in re.findall(r"<<gap (\d+)/", res.text)]
        hunks = _hunks(d)
        assert counts == [len("\n".join(hunks[0][1:])), len("\n".join(hunks[2][1:]))]

    def test_removed_dashes_line_is_not_a_file_header(self):
        d = (
            "diff --git a/q.sql b/q.sql\n--- a/q.sql\n+++ b/q.sql\n"
            "@@ -1,3 +1,2 @@\n select 1;\n--- old comment\n+-- new comment\n"
            "diff --git a/r.sql b/r.sql\n--- a/r.sql\n+++ b/r.sql\n"
            "@@ -1,1 +1,1 @@\n-a\n+b\n"
        )
        res = adapt_unified_diff(d, "", gap_marker=None)
        assert res.total_records == 2  # not 3: "--- old comment" belongs to hunk 1

    def test_nothing_dropped_returns_text_unchanged(self):
        d = _diff(nfiles=1, nh=2)
        res = adapt_unified_diff(d, "", gap_marker=None)
        assert res.text == d

    def test_idempotent_on_its_own_output(self):
        res = adapt_unified_diff(_diff(), "new_1_3", gap_marker=None)
        again = adapt_unified_diff(res.text, "new_1_3", gap_marker=None)
        assert again is not None and again.text.count("# src/m1.py") == 1

    def test_through_compress_context(self):
        d = _diff(nfiles=4, nh=12)
        result = compress_context(
            d, "what changed in new_2_7?", ccr=False, citations=False,
            gap_marker=_marker,
        )
        assert not result.fail_open
        assert result.receipt["adapter"]["name"] == "diff"
        assert "+    new_2_7 = 2" in result.compressed_text
        assert "<<gap" in result.compressed_text
        assert len(result.compressed_text) < len(d) * 0.6
        for f in range(4):
            assert f"diff --git a/src/m{f}.py b/src/m{f}.py" in result.compressed_text
        hinted = compress_context(
            d, "what changed in new_2_7?", ccr=False, citations=False,
            content_hint="diff",
        )
        assert hinted.receipt["adapter"]["name"] == "diff"
        assert hinted.receipt["content_hint"] == "diff"
        assert "[… " in hinted.compressed_text and "hunk" in hinted.compressed_text

    def test_weak_query_makes_no_cut_through_the_engine(self):
        d = _diff(nfiles=1, nh=60)
        for query in ("continue", "thanks", ""):
            result = compress_context(d, query, ccr=False, citations=False)
            assert result.fail_open and result.compressed_text == d
            assert result.receipt["adapter"] is None


GREP = "\n".join(
    [f"src/core/engine.py:{10 + i * 7}:    handler_{i} = lookup(key_{i})" for i in range(30)]
    + [f"src/core/util.py:{3 + i}:    helper_{i}()" for i in range(5)]
    + ["tests/test_engine.py:12:def test_handler_4():"]
)


class TestGrep:
    def test_detection(self):
        assert detect_grep_lines(GREP)
        assert detect_format(GREP) == "grep"
        assert not detect_grep_lines("12:00:03 INFO started\n12:00:04 INFO ok\n12:00:05 WARN x")
        assert not detect_grep_lines("2026-03-14 12:00:00,123 INFO a\n2026-03-14 12:00:01,000 INFO b")
        assert adapt_grep_lines("plain text\nmore text", "x") is None
        ctx = "a/b.py-4-ctx\na/b.py:5:hit\na/b.py-6-ctx\n--\na/c.py:9:hit"
        assert detect_grep_lines(ctx)

    def test_path_grouped_rows_keep_their_source_path(self):
        text = "\n".join([
            "src/core.py",
            "  10: alpha",
            "  11: needle here",
            "  12: gamma",
            "src/util.py",
            "  20: delta",
            "  21: epsilon",
        ])
        assert detect_grep_lines(text)
        res = adapt_grep_lines(text, "needle", gap_marker=None)
        assert res is not None
        core = res.text.split("src/util.py")[0]
        assert core.startswith("src/core.py  (3 matches)")
        assert "  L11: needle here" in core

    def test_canonical_grouped_rows_are_accepted(self):
        text = "\n".join([
            "src/core.py  (3 matches)",
            "  L10: alpha",
            "  L11: needle here",
            "  L12: gamma",
            "src/util.py  (2 matches)",
            "  L20: delta",
            "  L21: epsilon",
            "src/one.py  (1 match)",
            "  L30: singular",
        ])
        assert detect_grep_lines(text)
        res = adapt_grep_lines(text, "needle", gap_marker=None)
        assert res is not None and "src/core.py  (3 matches)" in res.text
        assert "  L11: needle here" in res.text

    def test_short_or_non_path_grouped_rows_are_not_grep(self):
        short = "src/core.py\n  1: alpha\n  2: beta\n  3: gamma\n  4: delta"
        assert not detect_grep_lines(short)
        assert not detect_grep_lines("Results\n  1: alpha\n  2: beta\n  3: gamma\n  4: delta\n  5: epsilon")
        mixed = "src/core.py\n  1: alpha\n  L2: beta\n  3: gamma\n  4: delta\n  5: epsilon"
        blank = "src/core.py\n  1: alpha\n\n  2: beta\n  3: gamma\n  4: delta\n  5: epsilon"
        empty_group = "src/core.py\nsrc/util.py\n  1: alpha\n  2: beta\n  3: gamma\n  4: delta\n  5: epsilon"
        assert not detect_grep_lines(mixed)
        assert not detect_grep_lines(blank)
        assert not detect_grep_lines(empty_group)

    def test_grouped_context_does_not_cross_a_source_line_gap(self):
        text = "\n".join([
            "src/core.py  (3 matches)",
            "  L10: alpha",
            "  L11- trailing alpha context",
            "  L20: needle here",
            "  L30: beta",
            "  L31- trailing beta context",
        ])
        res = adapt_grep_lines(text, "needle", gap_marker=None)
        assert res is not None
        assert "  L20: needle here" in res.text
        assert "trailing alpha context" not in res.text
        assert "trailing beta context" not in res.text

    def test_oversized_grouped_heading_is_not_grep(self):
        count = "9" * 5000
        huge_count = "src/core.py  (" + count + " matches)\n" + "\n".join(
            f"  {n}: value" for n in range(1, 6)
        )
        long_space = "src/core.py" + " " * 100000 + "(5 matches)\n" + "\n".join(
            f"  {n}: value" for n in range(1, 6)
        )
        assert not detect_grep_lines(huge_count)
        assert not detect_grep_lines(long_space)

    def test_grep_adapter_keeps_a_protected_error_row(self):
        for grouped in (False, True):
            rows = []
            for line_no in range(1, 30):
                body = (
                    "needle target" if line_no == 20
                    else "ERROR database exploded" if line_no == 10
                    else f"ordinary value {line_no}"
                )
                row = f"{body} with enough text to make compression useful"
                rows.append(f"  {line_no}: {row}" if grouped else f"src/core.py:{line_no}:{row}")
            if grouped:
                rows.insert(0, "src/core.py")
            result = compress_context("\n".join(rows), "needle target", ccr=False, citations=False)
            assert result.receipt["adapter"]["name"] == "grep"
            assert "L10: ERROR database exploded" in result.compressed_text
            assert "L20: needle target" in result.compressed_text

    def test_grep_adapter_keeps_only_the_exemplar_row_of_a_repeated_error(self):
        rows = [f"app.log:{1000 + i}:ERROR connection refused upstream" for i in range(159)]
        result = compress_context("\n".join(rows), "connection refused", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        kept = result.compressed_text.count("ERROR connection refused upstream")
        assert kept <= 2, f"expected bounded duplicates, kept {kept}/159"
        assert "L1000: ERROR connection refused upstream" in result.compressed_text

    def test_grep_adapter_keeps_a_timestamped_protected_context_error(self):
        rows = [
            "src/core.py-9-2026-11-22 10:00:00 ERROR database exploded",
            "src/core.py:10:ordinary omitted setup row",
            "src/core.py-11-2026-11-22 10:00:01 INFO cleanup row",
        ]
        for line_no in range(12, 80):
            body = "needle target" if line_no == 50 else f"ordinary value {line_no}"
            rows.append(f"src/core.py:{line_no}:{body} with enough text to make compression useful")
        result = compress_context("\n".join(rows), "needle target", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        assert "ERROR database exploded" in result.compressed_text

    def test_grouped_rows_of_a_backup_file_stay_with_their_file(self):
        # `logs/app.log-2-backup` holds `-2-`, which the flat-input heuristic
        # misreads as a context delimiter for `logs/app.log`; grouped rows must
        # keep the heading's identity instead of being re-parsed.
        rows = ["logs/app.log"]
        rows.append("  1: needle first-hit plus padding text")
        rows += [f"  {n}: unrelated filler row padding text {n}" for n in range(2, 30)]
        rows.append("logs/app.log-2-backup")
        rows += [f"  {100 + i}: needle hit {i} extra padding text" for i in range(6)]
        result = compress_context("\n".join(rows), "needle", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        assert "logs/app.log-2-backup  (6 matches)" in result.compressed_text
        for i in range(6):
            assert f"needle hit {i}" in result.compressed_text

    def test_path_grouped_rows_through_compress_context_keep_the_path(self):
        rows = []
        for file_no in range(5):
            rows.append(f"src/pkg/mod{file_no}.py")
            for line_no in range(1, 41):
                value = "needle_target" if (file_no, line_no) == (2, 20) else f"value_{file_no}_{line_no}"
                rows.append(f"  {line_no}: result = {value} with surrounding context")
        result = compress_context("\n".join(rows), "needle_target", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        lines = result.compressed_text.split("\n")
        hit = next(i for i, line in enumerate(lines) if "needle_target" in line)
        header = next(lines[i] for i in range(hit - 1, -1, -1) if not lines[i].startswith(" "))
        assert header.startswith("src/pkg/mod2.py  (")

    def test_sparse_path_grouped_rows_keep_the_hit_file(self):
        rows = []
        for file_no in range(100):
            rows.append(f"src/m{file_no}.py")
            rows.append(f"  {file_no}: def handler_{file_no}(): pass")
        result = compress_context("\n".join(rows), "handler_42", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        assert "src/m42.py  (1 match)\n  L42: def handler_42(): pass" in result.compressed_text
        assert len(result.compressed_text) < 200

    def test_sparse_grouped_query_can_select_a_named_file(self):
        rows = []
        for file_no in range(20):
            rows.append(f"src/m{file_no}.py")
            rows.append(f"  {file_no}: def handler_{file_no}(): pass")
        result = adapt_grep_lines("\n".join(rows), "what is in src/m7.py", gap_marker=None)
        assert "src/m7.py  (1 match)" in result.text
        assert "handler_7" in result.text
        assert "handler_8" not in result.text

    def test_named_grouped_file_survives_engine_entry_point(self):
        rows = []
        for file_no in range(20):
            rows.append(f"src/m{file_no}.py")
            rows.append(f"  {file_no}: def handler_{file_no}(): pass")
        result = compress_context("\n".join(rows), "what is in src/m7.py", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        assert "src/m7.py  (1 match)" in result.compressed_text
        assert "handler_7" in result.compressed_text
        assert "handler_8" not in result.compressed_text

    def test_named_grouped_file_line_survives_engine_entry_point(self):
        rows = []
        for file_no in range(10):
            rows.append(f"src/m{file_no}.py")
            for line_no in range(1, 21):
                rows.append(f"  {line_no}: alpha beta")
        result = compress_context("\n".join(rows), "what is in src/m7.py line 19", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        assert "src/m7.py  (20 matches)" in result.compressed_text
        assert "L19: alpha beta" in result.compressed_text
        assert "L8: alpha beta" not in result.compressed_text
        assert "src/m8.py  (20 matches)" not in result.compressed_text

    def test_named_grouped_file_line_survives_saturated_selection(self):
        rows = []
        for file_no in range(10):
            rows.append(f"src/m{file_no}.py")
            for line_no in range(1, 21):
                rows.append(f"  {line_no}: needle123 constant")
        result = compress_context("\n".join(rows), "needle123 in src/m7.py line 19", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        assert result.receipt["adapter"]["reason"].startswith("matches grouped by file; saturated query")
        assert "src/m7.py  (20 matches)" in result.compressed_text
        assert "L19: needle123 constant" in result.compressed_text

    def test_line_reference_stays_with_its_named_file(self):
        rows = []
        for path in ("src/auth.py", "src/cache.py"):
            rows.append(path)
            for line_no in range(1, 25):
                rows.append(f"  {line_no}: alpha beta")
        result = adapt_grep_lines(
            "\n".join(rows), "compare src/auth.py with src/cache.py:19", gap_marker=None
        )
        auth_section, cache_section = result.text.split("src/cache.py  (24 matches)", 1)
        assert "L1: alpha beta" in auth_section
        assert "L19: alpha beta" not in auth_section
        assert "L19: alpha beta" in cache_section

    def test_exact_path_line_reference_beats_suffix_alias(self):
        # `src/auth.py` is an exact path match even though
        # `nested/src/auth.py` suffix-matches the same reference; the line
        # request must bind to the exact file only.
        rows = []
        for path in ("src/auth.py", "nested/src/auth.py"):
            rows.append(path)
            for line_no in range(1, 25):
                rows.append(f"  {line_no}: alpha beta")
        result = compress_context("\n".join(rows), "src/auth.py:19", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        auth_section, nested_section = result.compressed_text.split(
            "nested/src/auth.py  (24 matches)", 1
        )
        assert "L19: alpha beta" in auth_section
        assert "L19: alpha beta" not in nested_section

    def test_ambiguous_suffix_alias_line_reference_is_declined(self):
        # `auth.py` exact-matches nothing and suffix-matches both files, so
        # the line request is ambiguous and must not pick a winner.
        rows = []
        for path in ("src/auth.py", "nested/src/auth.py"):
            rows.append(path)
            for line_no in range(1, 25):
                rows.append(f"  {line_no}: alpha beta")
        result = compress_context("\n".join(rows), "auth.py:19", ccr=False, citations=False)
        assert "L19: alpha beta" not in result.compressed_text

    def test_filename_token_is_not_a_line_reference(self):
        rows = []
        for path in ("src/lessons/l19.py", "src/other.py"):
            rows.append(path)
            for line_no in range(1, 25):
                rows.append(f"  {line_no}: alpha beta")
        result = adapt_grep_lines("\n".join(rows), "what is in src/lessons/l19.py", gap_marker=None)
        assert "L1: alpha beta" in result.text
        assert "L8: alpha beta" in result.text
        assert "L19: alpha beta" not in result.text

    def test_uppercase_l_reference_selects_the_requested_row(self):
        rows = ["src/auth.py"]
        rows.extend(f"  {line_no}: alpha beta" for line_no in range(1, 25))
        result = adapt_grep_lines("\n".join(rows), "what is in src/auth.py L19", gap_marker=None)
        assert "L19: alpha beta" in result.text
        assert "L8: alpha beta" not in result.text

    def test_path_line_range_keeps_each_requested_row(self):
        rows = []
        for path in ("src/auth.py", "src/cache.py"):
            rows.append(path)
            for line_no in range(1, 25):
                rows.append(f"  {line_no}: alpha beta")
        result = adapt_grep_lines("\n".join(rows), "src/auth.py:19-21", gap_marker=None)
        assert "L19: alpha beta" in result.text
        assert "L20: alpha beta" in result.text
        assert "L21: alpha beta" in result.text
        assert "src/cache.py  (24 matches)\n  L19" not in result.text
        columned = adapt_grep_lines("\n".join(rows), "src/auth.py:19:3", gap_marker=None)
        assert "L19: alpha beta" in columned.text

    def test_token_range_with_repeated_l_keeps_requested_rows(self):
        # `auth.py L100-L102`: the upper endpoint repeats the L prefix —
        # the range must bind so rows past the orientation cap survive.
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 103))
        result = compress_context(
            "\n".join(rows), "auth.py L100-L102", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        for n in (100, 101, 102):
            assert f"L{n}:" in result.compressed_text
        assert "L94:" not in result.compressed_text
        assert "L99:" not in result.compressed_text

    def test_unparsed_line_reference_does_not_keep_orientation_sample(self):
        # `L100-XY` looks like a range but cannot parse: the adapter
        # declines rather than letting the filename hit keep only the
        # first per-file sample and silently drop requested rows.
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 103))
        result = adapt_grep_lines("\n".join(rows), "auth.py L100-XY", gap_marker=None)
        assert result.reason == "unparsed line reference; unchanged"
        assert result.text == "\n".join(rows)

    def test_spaced_line_range_binds_requested_rows(self):
        # `L100 - 102` and `L100 - L102` are valid ranges: whitespace around
        # the dash must not let the dangling-reference guard backtrack into
        # it and reject the endpoint.
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 103))
        for query in ("auth.py L100 - 102", "auth.py L100 - L102"):
            result = compress_context("\n".join(rows), query, ccr=False, citations=False)
            assert result.receipt["adapter"]["name"] == "grep"
            for n in (100, 101, 102):
                assert f"L{n}:" in result.compressed_text
            assert "L94:" not in result.compressed_text
            assert "L99:" not in result.compressed_text

    def test_trailing_period_after_spaced_range_binds(self):
        # `auth.py L100 - L102.` — sentence-final punctuation must not make
        # the parser drop the upper endpoint and keep only line 100.
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 103))
        result = compress_context(
            "\n".join(rows), "auth.py L100 - L102.", ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        for n in (100, 101, 102):
            assert f"L{n}:" in result.compressed_text
        assert "L99:" not in result.compressed_text

    def test_filename_with_l_prefix_is_not_a_line_reference(self):
        # `L100.py` is a filename, not line 100 followed by `.py`: a period
        # only ends the token at sentence end, so the query keeps the
        # usual per-file sample instead of singling out line 100.
        rows = ["src/L100.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 112))
        result = adapt_grep_lines("\n".join(rows), "show L100.py", gap_marker=None)
        assert result.reason != "unparsed line reference; unchanged"
        kept = [ln for ln in result.text.split("\n") if "request id" in ln]
        assert len(kept) == 8
        assert "L94:" in kept[0] and "L101:" in kept[-1]

    def test_period_mid_token_endpoint_declines_range(self):
        # `L100 - 102.py` has a period inside the endpoint token: the range
        # is unbound, so the adapter declines instead of binding only the
        # lower endpoint.
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 103))
        adapter = adapt_grep_lines(
            "\n".join(rows), "auth.py L100 - 102.py", gap_marker=None
        )
        assert adapter.reason == "unparsed line reference; unchanged"
        assert adapter.preserve_input

    def test_malformed_digit_endpoint_declines_instead_of_binding_lower(self):
        # `L100 - 102abc` starts like a range but the endpoint fails the
        # boundary: decline rather than silently keeping only line 100.
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 103))
        text = "\n".join(rows)
        adapter = adapt_grep_lines(text, "auth.py L100 - 102abc", gap_marker=None)
        assert adapter.reason == "unparsed line reference; unchanged"
        assert adapter.preserve_input
        result = compress_context(text, "auth.py L100 - 102abc", ccr=False, citations=False)
        assert result.fail_open
        assert result.compressed_text == text

    def test_unparsed_line_reference_fails_open_end_to_end(self):
        # The decline must reach the engine's preserved path: an explicit
        # unbindable reference keeps every row with a fail-open verdict
        # instead of dropping to generic extraction's orientation sample.
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 103))
        result = compress_context("\n".join(rows), "auth.py L100-XY", ccr=False, citations=False)
        assert result.fail_open
        assert result.compressed_text == "\n".join(rows)

    @pytest.mark.parametrize("query", [
        # The word form binds its lower endpoint before a dash the token
        # guards never saw: `lines 100-XY` and `lines 100 to XY` must take
        # the same preserved decline as `L100-XY`, not keep only line 100.
        "auth.py lines 100-XY",
        "auth.py lines 100 to XY",
        "auth.py lines 100-200abc",
        "auth.py lines 100 to 200abc",
    ])
    def test_malformed_word_form_range_preserves_the_input(self, query):
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 118))
        text = "\n".join(rows)
        adapter = adapt_grep_lines(text, query, gap_marker=None)
        assert adapter.reason == "unparsed line reference; unchanged"
        assert adapter.preserve_input
        result = compress_context(text, query, ccr=False, citations=False)
        assert result.fail_open
        assert result.compressed_text == text

    @pytest.mark.parametrize("query", [
        # Well-formed word-form ranges still bind both endpoints.
        "auth.py lines 100-102",
        "auth.py lines 100 to 102",
        "auth.py lines 100 - 102",
    ])
    def test_well_formed_word_form_range_still_binds(self, query):
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 118))
        result = compress_context("\n".join(rows), query, ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        for n in (100, 101, 102):
            assert f"L{n}:" in result.compressed_text
        assert "L99:" not in result.compressed_text
        assert "L103:" not in result.compressed_text

    def test_unparsed_rows_without_a_line_reference_decline_plainly(self):
        # Ordinary unparsed rows mixed into grep output are not an unsafe
        # reference: the adapter declines without claiming preservation so
        # mixed grep/plain output still reaches generic selection.
        rows = [
            f"src/auth.py:{n}: request id=r{n} status=ok" for n in range(94, 103)
        ]
        rows.append("Release \"shop\" does not exist. Installing it now.")
        rows.append("Error: INSTALLATION FAILED: timed out waiting")
        text = "\n".join(rows)
        adapter = adapt_grep_lines(text, "request id", gap_marker=None)
        assert adapter.reason == "unparsed lines; unchanged"
        assert not adapter.preserve_input

    def test_reversed_line_range_is_declined_not_sampled(self):
        # `lines 115-L113` parses as a range but binds nothing: it takes the
        # same preserved fail-open path as other unbindable references
        # rather than silently keeping the capped sample.
        rows = ["src/auth.py"]
        rows.extend(f"  {n}: request id=r{n} status=ok" for n in range(94, 118))
        adapter = adapt_grep_lines("\n".join(rows), "auth.py lines 115-L113", gap_marker=None)
        assert adapter.reason == "reversed line range; unchanged"
        assert adapter.preserve_input
        result = compress_context("\n".join(rows), "auth.py lines 115-L113", ccr=False, citations=False)
        assert result.fail_open
        assert result.compressed_text == "\n".join(rows)

    def test_comma_separated_path_line_references_still_bind(self):
        rows = []
        for path in ("src/auth.py", "src/cache.py"):
            rows.append(path)
            for line_no in range(1, 25):
                rows.append(f"  {line_no}: alpha beta")
        result = adapt_grep_lines(
            "\n".join(rows), "src/auth.py:10,src/cache.py:20", gap_marker=None
        )
        assert "L10: alpha beta" in result.text
        assert "L20: alpha beta" in result.text
        assert "L8: alpha beta" not in result.text

    def test_line_range_can_select_context_rows(self):
        rows = ["src/auth.py"]
        rows.extend(f"  {line_no}- context row" for line_no in range(18, 21))
        rows.extend(f"  {line_no}: match row" for line_no in range(22, 26))
        result = adapt_grep_lines("\n".join(rows), "src/auth.py:18-20", gap_marker=None)
        assert "L18- context row" in result.text
        assert "L19- context row" in result.text
        assert "L20- context row" in result.text

    def test_ambiguous_file_line_comparison_preserves_the_input(self):
        # Two files hit the query words, so `line 10`/`line 20` cannot be
        # bound to one path: the adapter declines with preservation rather
        # than letting generic scoring drop rows the query named.
        rows = []
        for path in ("src/auth.py", "src/cache.py"):
            rows.append(path)
            for line_no in range(1, 25):
                rows.append(f"  {line_no}: alpha beta")
        text = "\n".join(rows)
        query = "compare src/auth.py line 10 with src/cache.py line 20"
        adapter = adapt_grep_lines(text, query, gap_marker=None)
        assert adapter.text == text
        assert adapter.preserve_input
        result = compress_context(text, query, ccr=False, citations=False)
        assert result.fail_open
        assert result.compressed_text == text

    def test_saturated_grouped_hits_keep_every_matching_file_heading(self):
        rows = []
        for file_no in range(6):
            rows.append(f"src/m{file_no}.py")
            for line_no in range(1, 20):
                rows.append(f"  {line_no}: needle repeated")
        result = adapt_grep_lines("\n".join(rows), "needle", gap_marker=None)
        for file_no in range(6):
            assert f"src/m{file_no}.py" in result.text

    def test_dropped_grouped_files_keep_an_omission_marker(self):
        rows = []
        for file_no in range(20):
            rows.append(f"src/m{file_no}.py")
            rows.append(f"  {file_no}: def handler_{file_no}(): pass")
        result = adapt_grep_lines("\n".join(rows), "handler_7", gap_marker=_marker)
        assert "src/m7.py  (1 match)" in result.text
        assert "<<gap" in result.text

    def test_query_matches_are_kept_grouped_with_counts(self):
        res = adapt_grep_lines(GREP, "where is handler_4 used?", gap_marker=None)
        lines = res.text.split("\n")
        assert lines[0] == "src/core/engine.py  (30 matches)"
        assert "  L38: " + "    handler_4 = lookup(key_4)" in lines
        assert "tests/test_engine.py  (1 match)" in lines
        assert "  L12: def test_handler_4():" in lines
        assert "src/core/util.py  (5 matches)" in lines
        # util.py has no hit: its first matches (up to the cap) stand in
        assert sum(ln.startswith("  L") for ln in lines) <= 1 + 1 + 5 + 1

    def test_per_file_cap_and_one_marker_per_omitted_run(self):
        res = adapt_grep_lines(GREP, "unrelated_zzz", gap_marker=None, per_file_cap=8)
        eng = [ln for ln in res.text.split("\n") if ln.startswith("  L")]
        assert len([ln for ln in eng if "lookup(" in ln]) == 8
        assert res.text.count("[… 22 matches omitted …]") == 1
        res2 = adapt_grep_lines(GREP, "handler_3 handler_9", gap_marker=_marker)
        engine_part = res2.text.split("src/core/util.py")[0]
        assert engine_part.count("<<gap") == 3  # 0-2 | 3 | 4-8 | 9 | 10-29
        assert "omitted …" not in res2.text

    def test_no_query_is_a_lossless_regroup_when_shorter(self):
        long_path = "services/billing/internal/handlers/invoices.py"
        text = "\n".join(f"{long_path}:{i}:    value_{i} = {i}" for i in range(1, 40))
        res = adapt_grep_lines(text, "", gap_marker=None)
        assert len(res.text) < len(text)
        assert res.kept_records == 39 and "omitted" not in res.text
        body = [ln for ln in res.text.split("\n") if ln.startswith("  L")]
        assert body == [f"  L{i}:     value_{i} = {i}" for i in range(1, 40)]
        assert res.text.split("\n")[0] == f"{long_path}  (39 matches)"

    def test_context_lines_follow_their_kept_match(self):
        text = (
            "a/b.py-4-before\na/b.py:5:needle here\na/b.py-6-after\n--\n"
            "a/b.py-40-far before\na/b.py:41:other thing\na/b.py-42-far after"
        )
        res = adapt_grep_lines(text, "needle", gap_marker=None, per_file_cap=1)
        assert "  L4- before" in res.text and "  L6- after" in res.text
        assert "far before" not in res.text and "other thing" not in res.text

    def test_weak_query_only_allows_the_lossless_regroup(self):
        long_path = "services/billing/internal/handlers/invoices.py"
        lossless = "\n".join(f"{long_path}:{i}:    value_{i} = {i}" for i in range(1, 40))
        result = compress_context(lossless, "continue", ccr=False, citations=False)
        assert result.receipt["adapter"] is None or result.receipt["adapter"]["kept_records"] == 39
        capped = compress_context(GREP, "thanks", ccr=False, citations=False)
        assert capped.fail_open and capped.compressed_text == GREP

    def test_through_compress_context(self):
        big = "\n".join(
            f"src/pkg/module_{i % 7}.py:{i}:    call_{i}(arg)  # item {i}" for i in range(600)
        )
        result = compress_context(
            big, "where is call_321 invoked?", ccr=False, citations=False
        )
        assert result.receipt["adapter"]["name"] == "grep"
        assert "call_321(arg)" in result.compressed_text
        assert len(result.compressed_text) < len(big) / 3
        assert not result.fail_open


def _grep_context_over_timestamped_logs() -> str:
    # The shape `grep -rn -C1 ERROR logs/` prints over timestamped logs: the
    # context lines are `path-N-text`, and their text holds a clock.
    out = []
    for name in ("api", "worker"):
        for n in range(7, 400, 20):
            message = "write failed: disk full on /var/data" if n == 227 else "upstream timeout"
            out += [
                f"logs/{name}.log-{n - 1}-2026-11-22 10:{(n - 1) // 60:02d}:{(n - 1) % 60:02d},120 INFO  {name} request ok id=r{n - 1}",
                f"logs/{name}.log:{n}:2026-11-22 10:{n // 60:02d}:{n % 60:02d},120 ERROR  {name} {message} shard={n}",
                f"logs/{name}.log-{n + 1}-2026-11-22 10:{(n + 1) // 60:02d}:{(n + 1) % 60:02d},120 INFO  {name} request ok id=r{n + 1}",
                "--",
            ]
    return "\n".join(out[:-1])


def test_grep_context_lines_holding_a_clock_stay_with_their_file():
    text = _grep_context_over_timestamped_logs()
    assert detect_grep_lines(text)
    result = adapt_grep_lines(text, "disk full")
    assert result is not None
    headers = [line for line in result.text.split("\n") if line and not line.startswith(" ")]
    assert headers == ["logs/api.log  (20 matches)", "logs/worker.log  (20 matches)"]
    assert result.total_records == 40
    # The kept match keeps its own context lines, under the real line numbers.
    assert "  L226- 2026-11-22 10:03:46,120 INFO  api request ok id=r226" in result.text
    assert "  L227: 2026-11-22 10:03:47,120 ERROR  api write failed: disk full on /var/data shard=227" in result.text
    assert "  L228- 2026-11-22 10:03:48,120 INFO  api request ok id=r228" in result.text
    assert "L0" not in result.text
    through = compress_context(text, "Which writes failed with disk full?", ccr=False, citations=False)
    assert "logs/api.log-226-2026-11-22 10" not in through.compressed_text
    assert "disk full on /var/data shard=227" in through.compressed_text


def test_timestamped_context_row_is_not_a_rotated_file_match():
    # `var/log/service.log-1200-04-15:12:00:00 Started` is context line 1200 of
    # `var/log/service.log` whose body opens with a timestamp, not a match at
    # line 12 of a file grep never searched — the adjacent match at 1201 is
    # the independent evidence.
    rows = [
        "var/log/service.log-1200-04-15:12:00:00 Started",
        "var/log/service.log:1201:ERROR connection refused",
    ]
    rows += [f"var/log/service.log:{n}:ordinary value {n}" for n in range(1300, 1330)]
    result = compress_context("\n".join(rows), "connection refused", ccr=False, citations=False)
    assert result.receipt["adapter"]["name"] == "grep"
    assert "var/log/service.log-1200-04-15" not in result.compressed_text
    assert "L1200- 04-15:12:00:00 Started" in result.compressed_text


def test_rotation_match_without_evidence_either_way_stays_verbatim():
    # A lone `path-YYYY-MM-DD:N:` row with no adjacent base-file window and no
    # sibling rows of the rotated path is ambiguous; the adapter declines
    # rather than invent a source location.
    rows = [
        "logs/api.log:10:needle original",
        "logs/api.log-2026-11-22:5:needle rotation",
    ]
    rows += [f"logs/api.log:{n}:ordinary value {n}" for n in range(100, 120)]
    text = "\n".join(rows)
    res = adapt_grep_lines(text, "needle", gap_marker=None)
    assert res is not None
    assert res.reason == "unparsed lines; unchanged"
    assert res.text == text


def test_rotated_log_matches_are_not_context_for_the_unrotated_log():
    text = "\n".join([
        "logs/api.log:10:needle original",
        "logs/api.log-2026-11-22:5:needle rotation",
        "logs/api.log-2026-11-22:6:rotation tail",
    ])
    res = adapt_grep_lines(text, "needle", gap_marker=None)
    assert res is not None
    assert "logs/api.log  (1 match)" in res.text
    assert "logs/api.log-2026-11-22  (2 matches)" in res.text
    assert "  L5: needle rotation" in res.text
    assert "L2026-" not in res.text

def test_rotated_matches_with_evidence_on_both_readings_stay_rotated():
    # `logs/api.log:2025:` sits inside the evidence window of year 2026 AND
    # the dated path has sibling matches — both readings carry independent
    # evidence, so the rows must stay matches of the rotated file rather
    # than become `logs/api.log` `L2026-` context.
    text = "\n".join([
        "logs/api.log:2025:needle original",
        "logs/api.log-2026-11-22:5:needle rotation",
        "logs/api.log-2026-11-22:6:rotation tail",
    ])
    res = adapt_grep_lines(text, "needle", gap_marker=None)
    assert res is not None
    assert "logs/api.log  (1 match)" in res.text
    assert "logs/api.log-2026-11-22  (2 matches)" in res.text
    assert "L2026-" not in res.text

def test_rotated_log_ambiguity_scan_does_not_rescan_all_rows():
    # One base-file match plus thousands of dated-rotation rows: resolving
    # each ambiguous row must not walk the whole parse list.
    rows = ["logs/api.log:10:needle original"]
    rows += [
        f"logs/api.log-2026-11-22:{n}:needle rotation {n}" for n in range(1, 4001)
    ]
    start = time.monotonic()
    parsed = _grep_parse_lines(rows)
    assert time.monotonic() - start < 0.5
    assert all(
        p is not None and p[0] == "m" and p[1] == "logs/api.log-2026-11-22"
        for p in parsed[1:]
    )

def test_cross_group_rotated_matches_do_not_veto_local_context():
    # `--` scopes the corroboration: rotated-path matches in a LATER group
    # are a separate search and cannot refile an ambiguous row whose own
    # group holds the adjacent base-file match as rotated context.
    text = "\n".join([
        "logs/api.log:2025:needle original",
        "logs/api.log-2026-11-22:05:00 INFO request ended",
        "--",
        "logs/api.log-2026-11-22:5:needle rotation",
        "logs/api.log-2026-11-22:6:rotation tail",
    ])
    res = adapt_grep_lines(text, "needle", gap_marker=None)
    assert res is not None
    assert "logs/api.log  (1 match)" in res.text
    assert "logs/api.log-2026-11-22  (2 matches)" in res.text
    assert "L2026- 11-22:05:00 INFO request ended" in res.text
    assert "logs/api.log-2026-11-22  (3 matches)" not in res.text

def test_grep_context_lines_of_a_dated_file_name_stay_with_their_file():
    # `grep -rn -C1 ERROR dated/` where the file name itself holds `-digits-`.
    text = "\n--\n".join(
        "\n".join(
            [
                f"dated/app-2026-11-22.log-{n - 1}-10:00:{n - 1:02d} INFO  job step {n - 1}",
                f"dated/app-2026-11-22.log:{n}:10:00:{n:02d} ERROR  job step {n}",
                f"dated/app-2026-11-22.log-{n + 1}-10:00:{n + 1:02d} INFO  job step {n + 1}",
            ]
        )
        for n in (3, 13, 23, 33)
    )
    result = adapt_grep_lines(text, "")
    assert result is not None
    headers = [line for line in result.text.split("\n") if line and not line.startswith(" ")]
    assert headers == ["dated/app-2026-11-22.log  (4 matches)"]
    assert "  L12- 10:00:12 INFO  job step 12" in result.text
def test_repeated_compaction_keeps_rotated_and_active_log_provenance():
    # Grouped ``path  (N matches)`` headings are chrome, but a rotated
    # ``-YYYY-MM-DD`` name flat-parses as a ``path-N-text`` context row, so
    # the artifact-noise exemption used to count only the active log's
    # heading: below the recursion threshold the strip removed it and its
    # rows re-attached to the preceding rotation. Headings followed by
    # indented rows classify as chrome structurally — counting and
    # stripping agree — so the guard no-ops and refeeding preserves every
    # path.
    rows = []
    for day in ("2026-12-01", "2026-12-02", "2026-12-03", "2026-12-04"):
        rows.append(f"logs/api.log-{day}  (2 matches)")
        rows.append(f"  3: rotated entry {day} alpha")
        rows.append(f"  4: rotated entry {day} beta")
    rows.append("logs/api.log  (2 matches)")
    rows.append("  3: active entry alpha")
    rows.append("  4: active entry beta")
    # A genuine ``path-N-text`` context row that ends in ``  (N matches)``
    # is caller evidence, not a grouped heading: it is not followed by an
    # indented row, so it keeps the flat-parser exemption beside the dated
    # grouped headings above.
    dash_row = (
        "logs/api.log-100-ERROR checkout failed on the fallback endpoint  (7 matches)"
    )
    rows.append(dash_row)
    text = "\n".join(rows)
    first = compress_context(text, "alpha", ccr=False, citations=False)
    assert first.compressed_text == text
    second = compress_context(first.compressed_text, "alpha", ccr=False, citations=False)
    assert second.compressed_text == text
    for heading in (
        "logs/api.log-2026-12-01  (2 matches)",
        "logs/api.log-2026-12-02  (2 matches)",
        "logs/api.log-2026-12-03  (2 matches)",
        "logs/api.log-2026-12-04  (2 matches)",
        "logs/api.log  (2 matches)",
    ):
        assert heading in second.compressed_text
    assert dash_row in second.compressed_text


def test_sparse_grouped_extract_keeps_headings_with_their_rows():
    # Below the recursion guard's 30% artifact share the sparse strip runs.
    # A counted ``path  (N matches)`` heading still carries the only copy of
    # its rows' file, so stripping it orphans the indented matches — across
    # rotations the same ``L<n>:`` line numbers then read as one file's
    # output. The strip keeps grouped headings; only the count still feeds
    # the guard.
    rows = []
    for path in ("logs/api.log-2026-12-01", "logs/api.log-2026-12-02", "logs/api.log"):
        rows.append(f"{path}  (8 matches)")
        for i in range(8):
            rows.append(f"  L{i * 10 + 1}: checkout step {i} completed")
    text = "\n".join(rows)
    first = compress_context(text, "checkout", ccr=False, citations=False)
    assert not first.fail_open
    for heading in (
        "logs/api.log-2026-12-01  (8 matches)",
        "logs/api.log-2026-12-02  (8 matches)",
        "logs/api.log  (8 matches)",
    ):
        assert heading in first.compressed_text
    second = compress_context(first.compressed_text, "checkout", ccr=False, citations=False)
    assert second.compressed_text == first.compressed_text
    for heading in (
        "logs/api.log-2026-12-01  (8 matches)",
        "logs/api.log-2026-12-02  (8 matches)",
        "logs/api.log  (8 matches)",
    ):
        assert heading in second.compressed_text


def test_sparse_strip_keeps_grouped_omission_markers():
    # A heading's ``(N matches)`` count includes the rows its ``[…]``
    # markers stand for, so a sparse strip that keeps the heading must keep
    # the indented markers beside it — dropping them leaves a total the
    # surviving rows cannot support.
    rows = []
    for path in ("logs/api.log-2026-12-01", "logs/api.log"):
        rows.append(f"{path}  (30 matches)")
        rows.append("  L1: checkout alpha kept")
        rows.append("  [… 29 matches omitted …]")
        rows.append("  L101: checkout omega kept")
    filler = "\n".join(f"routine log line {i} padding padding padding" for i in range(300))
    result = compress_context("\n".join(rows) + "\n" + filler, "checkout", ccr=False, citations=False)
    assert not result.fail_open
    for heading in ("logs/api.log-2026-12-01  (30 matches)", "logs/api.log  (30 matches)"):
        assert heading in result.compressed_text
    # Forged-marker neutralization rewrites the brackets; the omission count
    # itself must still be readable next to its heading.
    assert result.compressed_text.count("29 matches omitted") == 2


def test_sparse_strip_keeps_heading_with_a_leading_omission_marker():
    # The renderer emits a group's omission marker before its first kept
    # row when the head of the file's matches was dropped. The heading
    # classifier used to require a numbered row immediately after the
    # heading, so heading and marker stripped while the rows survived —
    # and the second file's rows then read as part of the first file's
    # group. The classifier now looks past leading indented markers, and
    # the strip keeps heading, marker and rows together.
    rows = []
    for path, tag in (("logs/api.log", "alpha"), ("logs/worker.log", "beta")):
        rows.append(f"{path}  (30 matches)")
        rows.append("  [… 22 matches omitted …]")
        rows.append(f"  L101: checkout {tag} one kept")
        rows.append(f"  L102: checkout {tag} two kept")
    filler = "\n".join(f"routine log line {i} padding padding padding" for i in range(300))
    result = compress_context("\n".join(rows) + "\n" + filler, "checkout", ccr=False, citations=False)
    assert not result.fail_open
    for heading in ("logs/api.log  (30 matches)", "logs/worker.log  (30 matches)"):
        assert heading in result.compressed_text
    # Forged-marker neutralization rewrites the brackets; the omission
    # count itself must still be readable next to its heading.
    assert result.compressed_text.count("22 matches omitted") == 2
    api = result.compressed_text.index("logs/api.log  (30 matches)")
    worker = result.compressed_text.index("logs/worker.log  (30 matches)")
    alpha = result.compressed_text.index("L101: checkout alpha one kept")
    beta = result.compressed_text.index("L101: checkout beta one kept")
    assert api < alpha < worker < beta


def test_grouped_extract_with_cross_file_marker_keeps_requested_row():
    # A grouped refeed can leave an indented ``[…] N matches omitted …]``
    # marker between groups for files whose rows were all omitted. The
    # grouped parser used to reject that line, so the whole extract fell
    # back to generic scoring — which could drop the requested ``path:line``
    # row and leave another file's rows under the surviving heading. The
    # parser now reads marker lines as chrome: per-file markers join their
    # heading's count, cross-file markers stay unattributed.
    rows = []
    for path, tag in (("src/one.py", "alpha"), ("src/two.py", "beta"), ("src/three.py", "gamma")):
        for i in range(1, 10):
            hit = " needle " if path != "src/two.py" else " plain "
            rows.append(f"{path}:{i * 10}:step {tag} {i}{hit}done")
    grouped_once = adapt_grep_lines("\n".join(rows), "needle", gap_marker=None)
    assert grouped_once is not None
    grouped_twice = adapt_grep_lines(grouped_once.text, "needle", gap_marker=None)
    assert grouped_twice is not None
    extract = grouped_twice.text if hasattr(grouped_twice, "text") else grouped_twice
    # Sanity: the middle file kept no rows, so its matches ride a cross-file
    # marker between the two surviving groups.
    assert "[… 8 matches omitted …]" in extract
    result = compress_context(extract, "src/one.py:20", ccr=False, citations=False)
    assert not result.fail_open
    assert "src/one.py  (9 matches)" in result.compressed_text
    one = result.compressed_text.index("src/one.py  (9 matches)")
    row = result.compressed_text.index("L20: step alpha 2 needle done")
    # The requested row must sit under its own file's heading — not orphaned
    # beneath another file's group or dropped by generic scoring.
    assert one < row
    three = result.compressed_text.find("src/three.py")
    assert three == -1 or row < three


def test_grouped_parser_accepts_fullwidth_and_singular_markers():
    # A re-fed extract's markers arrive with fullwidth brackets (forged-marker
    # neutralization rewrites ``[…]`` to ``［…］``), and a single omitted match
    # reads ``1 match omitted`` — the countable-marker pattern must accept
    # both shapes or the whole grouped parse fails open.
    text = (
        "src/a.py  (6 matches)\n"
        "  ［… 1 match omitted …］\n"
        "  L1: alpha\n  L2: beta\n  L3: gamma\n  L4: delta\n  L5: eps\n"
    )
    meta = {}
    parsed = _grouped_grep_parsed(text, meta)
    assert parsed is not None and len(parsed) == 5
    assert meta["groups"] == [
        ("src/a.py", 6, 1, False, [(0, "  ［… 1 match omitted …］")])
    ]


def test_adapt_carries_prior_omissions_and_declared_totals():
    # Re-compacting an extract that already dropped matches must not shrink
    # the heading below what grep reported nor lose the earlier omission
    # claims: the declared ``(N matches)`` and the prior ``[…]`` markers are
    # carried through parse → render, and the new pass's own drops add their
    # own markers beside them.
    text = (
        "src/a.py  (9 matches)\n"
        "  [… 4 matches omitted …]\n"
        "  L1: alpha hit\n  L2: beta hit\n  L3: gamma hit\n"
        "  L4: delta hit\n  L5: epsilon hit\n"
        "src/b.py  (5 matches)\n"
        "  L10: one\n  L11: two\n  L12: three\n  L13: four\n  L14: five\n"
    )
    res = adapt_grep_lines(text, "zzz-no-hit", per_file_cap=2)
    assert res is not None
    assert "src/a.py  (9 matches)" in res.text
    assert "src/b.py  (5 matches)" in res.text
    # The prior omission survives verbatim beside the kept rows, and this
    # pass's own drops add a fresh count on top.
    assert res.text.count("[… 4 matches omitted …]") == 1
    assert "[… 3 matches omitted …]" in res.text
    # The accounting closes: 4 prior + 2 kept + 3 new = the declared 9.
    assert res.text.index("src/a.py  (9 matches)") < res.text.index("[… 4 matches omitted …]")


def test_adapt_preserves_cross_file_marker_lines():
    # A compact ``[…] N matches omitted …]`` marker between groups summarizes
    # files that kept no rows; re-rendering must carry it verbatim instead of
    # dropping the claim entirely.
    text = (
        "src/a.py  (5 matches)\n"
        "  L1: alpha\n  L2: beta\n  L3: gamma\n  L4: delta\n  L5: eps\n"
        "[… 9 matches omitted …]\n"
    )
    res = adapt_grep_lines(text, "zzz", per_file_cap=3)
    assert res is not None
    assert "src/a.py  (5 matches)" in res.text
    assert "[… 9 matches omitted …]" in res.text


def test_sparse_strip_keeps_headings_with_fullwidth_markers():
    # Caller text (or a prior extract's surviving spans) can carry the
    # fullwidth ``［…］`` marker form. The strip's grouped-heading classifier
    # must recognize it on refeed: without that, the heading strips while its
    # rows and marker survive, orphaning the matches under the wrong file.
    rows = []
    for path in ("logs/api.log-2026-12-01", "logs/api.log"):
        rows.append(f"{path}  (30 matches)")
        rows.append("  L1: checkout alpha kept")
        rows.append("  ［… 28 matches omitted …］")
        rows.append("  L101: checkout omega kept")
    filler = "\n".join(f"routine log line {i} padding padding padding" for i in range(300))
    result = compress_context("\n".join(rows) + "\n" + filler, "checkout", ccr=False, citations=False)
    assert not result.fail_open
    for heading in ("logs/api.log-2026-12-01  (30 matches)", "logs/api.log  (30 matches)"):
        assert heading in result.compressed_text
    assert result.compressed_text.count("28 matches omitted") == 2


def test_grouped_parser_rejects_indented_non_marker_prose():
    # Only omission-marker shapes may appear as indented non-rows: an
    # indented diagnostic or continuation line means the input is not
    # canonical grouped output, so the parse must fail open instead of
    # silently dropping caller text.
    text = (
        "src/a.py  (6 matches)\n"
        "  L1: alpha\n  L2: beta\n  L3: gamma\n  L4: delta\n  L5: eps\n"
        "  grep: src/b.py: Permission denied\n"
    )
    assert _grouped_grep_parsed(text) is None
    # A marker-shaped line in the same position still parses.
    ok = (
        "src/a.py  (6 matches)\n"
        "  L1: alpha\n  L2: beta\n  L3: gamma\n  L4: delta\n  L5: eps\n"
        "  [… 1 match omitted …]\n"
    )
    assert _grouped_grep_parsed(ok) is not None


def test_grouped_parser_rejects_indented_marker_with_trailing_text():
    # The indented non-row gate requires the omission marker to BE the
    # line: a diagnostic that merely contains a marker-shaped span must
    # fail the parse open rather than be consumed with the marker.
    for bad in (
        "  [... 2 matches omitted ...] ERROR: cache lookup failed\n",
        "  note: [... 2 matches omitted ...]\n",
    ):
        text = (
            "src/a.py  (7 matches)\n"
            "  L1: alpha\n  L2: beta\n  L3: gamma\n  L4: delta\n  L5: eps\n"
            + bad
        )
        assert _grouped_grep_parsed(text) is None


def test_grouped_parser_accepts_documented_ascii_dot_marker():
    # The documented ``gap_marker`` callback spells its dots ASCII —
    # ``[... N of M chars omitted ...]`` — so a re-fed extract carries that
    # shape. It is not a ``N matches`` count, so it stays an uncounted
    # marker claim rather than a verified omission sum.
    text = (
        "src/m6.py  (14 matches)\n"
        "  [... 5 of 640 chars omitted ...]\n"
        "  L1: alpha\n  L2: beta\n  L3: gamma\n  L4: delta\n  L5: eps\n"
        "  L6: zeta\n  L7: eta\n  L8: theta\n  L9: iota\n"
    )
    meta = {}
    parsed = _grouped_grep_parsed(text, meta)
    assert parsed is not None and len(parsed) == 9
    assert meta["groups"][0][3] is True
    assert meta["groups"][0][4] == [(0, "  [... 5 of 640 chars omitted ...]")]


def test_adapt_recompacts_extract_with_ascii_dot_marker():
    # End to end: an extract written with the documented callback's marker
    # still detects as grouped grep, keeps the requested range, and carries
    # the ASCII-dot claim verbatim.
    text = (
        "src/m6.py  (14 matches)\n"
        "  [... 5 of 640 chars omitted ...]\n"
        "  L1: alpha\n  L2: beta hit\n  L3: gamma\n  L4: delta\n  L5: eps hit\n"
        "  L6: zeta\n  L7: eta\n  L8: theta\n  L9: iota\n"
        "src/other.py  (6 matches)\n"
        "  L1: one\n  L2: two\n  L3: three\n  L4: four\n  L5: five\n  L6: six\n"
    )
    res = adapt_grep_lines(text, "src/m6.py:2-5", per_file_cap=3)
    assert res is not None
    assert "L2: beta hit" in res.text
    assert "L5: eps hit" in res.text
    assert "[... 5 of 640 chars omitted ...]" in res.text


def test_adapt_keeps_prior_marker_at_its_original_gap():
    # A trailing ``[… N matches omitted …]`` describes the gap after the
    # last row. Re-compacting for a range that includes line 1 must not
    # move that claim ahead of the kept rows: it stays at the end, beside
    # this pass's own omission marker for the newly dropped rows.
    text = (
        "src/a.py  (30 matches)\n"
        "  L1: r1\n  L2: r2\n  L3: r3\n  L4: r4\n  L5: r5\n"
        "  L6: r6\n  L7: r7\n  L8: r8\n  L9: r9\n"
        "  [… 21 matches omitted …]\n"
    )
    res = adapt_grep_lines(text, "src/a.py:1-5")
    assert res is not None
    prior = res.text.index("[… 21 matches omitted …]")
    last_kept = res.text.index("L5: r5")
    new_marker = res.text.index("[… 4 matches omitted …]")
    # The trailing claim followed every original row — including the ones
    # this pass now drops — so it emits after their omission marker, not
    # ahead of rows it originally came after.
    assert last_kept < new_marker < prior
    # And the marker did not jump to the top of the group.
    assert res.text.index("src/a.py") < res.text.index("L1: r1") < prior


def test_grouped_parser_keeps_bracketed_path_heading():
    # A whole-line ``[... files/omitted ...]`` is a bracketed path heading,
    # not an omission summary: it carries a slash and no count, so the
    # whole-line marker pattern must reject it or the rows beneath inherit
    # the previous file's path.
    text = (
        "src/first.py\n"
        "  L1: f1\n  L2: f2\n  L3: f3\n  L4: f4\n"
        "[... files/omitted ...]\n"
        "  L20: special hit\n  L21: x\n  L22: y\n  L23: z\n"
        "src/last.py\n"
        "  L1: l1\n  L2: l2\n  L3: l3\n  L4: l4\n"
        "src/m1.py\n"
        "  L1: m1\n  L2: m2\n  L3: m3\n  L4: m4\n"
        "src/m2.py\n"
        "  L1: n1\n  L2: n2\n  L3: n3\n  L4: n4\n"
    )
    meta = {}
    parsed = _grouped_grep_parsed(text, meta)
    assert parsed is not None
    assert [entry[0] for entry in meta["groups"]] == [
        "src/first.py",
        "[... files/omitted ...]",
        "src/last.py",
        "src/m1.py",
        "src/m2.py",
    ]
    assert meta["cross"] == []
    assert "[... files/omitted ...]" in {parse[1] for _, _, parse in parsed}
    res = adapt_grep_lines(text, "special", per_file_cap=2)
    assert res is not None
    assert "[... files/omitted ...]  (4 matches)" in res.text
    assert res.text.index("[... files/omitted ...]") < res.text.index("L20: special hit")


def test_adapt_preserves_input_on_repeated_file_headings():
    # Two headings naming the same path would merge their rows under one
    # heading's totals and markers, and separate searches can overlap so the
    # sum would lie: the adapter fails open verbatim instead.
    text = (
        "src/a.py\n"
        "  L1: one\n  L2: two\n  L3: three\n  L4: four\n"
        "src/b.py\n"
        "  L1: five\n  L2: six\n  L3: seven\n  L4: eight\n"
        "src/a.py\n"
        "  L10: nine\n  L11: ten\n  L12: eleven\n  L13: twelve\n"
    )
    res = adapt_grep_lines(text, "needle", per_file_cap=2)
    assert res is not None
    assert res.preserve_input
    assert res.text == text


def test_adapt_keeps_prior_cross_marker_at_group_boundary():
    # A whole-file omission marker recorded between two groups re-emits at
    # that boundary; trailing the whole extract would misattribute which
    # files it covers.
    text = (
        "src/a.py\n"
        "  L1: alpha hit\n  L2: beta\n  L3: gamma\n  L4: delta\n"
        "[… 7 matches omitted …]\n"
        "src/b.py\n"
        "  L1: one\n  L2: two hit\n  L3: three\n  L4: four\n"
        "src/c.py\n"
        "  L1: five\n  L2: six hit\n  L3: seven\n  L4: eight\n"
    )
    res = adapt_grep_lines(text, "hit", per_file_cap=2)
    assert res is not None
    a = res.text.index("src/a.py")
    marker = res.text.index("[… 7 matches omitted …]")
    b = res.text.index("src/b.py")
    assert a < marker < b


def test_cross_run_inline_compares_prior_markers_on_both_sides():
    # The shared-marker vs verbatim decision must price the prior marker
    # lines the marker branch still emits: comparing the bare marker alone
    # inlines a run whose real replacement costs more than the verbatim
    # groups it drops.
    class _WideMarker:
        inline_short = True

        def __call__(self, omitted, total):
            return "M" * 100

    text = (
        "src/hit.py  (6 matches)\n"
        "  L1: needle alpha\n  L2: r2\n  L3: r3\n  L4: r4\n  L5: r5\n  L6: r6\n"
        "src/miss.py  (3 matches)\n"
        "  [… 2 matches omitted …]\n"
        "  L1: x\n"
        "src/other.py  (4 matches)\n"
        "  L1: o1\n  L2: o2\n  L3: o3\n  L4: o4\n"
    )
    res = adapt_grep_lines(text, "needle", gap_marker=_WideMarker(), per_file_cap=10)
    assert res is not None
    assert "src/miss.py  (3 matches)" in res.text
    assert "src/other.py  (4 matches)" in res.text
    assert "  L1: x" in res.text
    assert "  L4: o4" in res.text


def test_prior_marker_stays_at_row_position_when_run_inlines():
    # A prior omission marker anchored inside a dropped span must keep its
    # row position when ``flush`` inlines those rows: emitting it before
    # the buffered rows would claim omissions ahead of lines that
    # originally preceded it.
    class _WideMarker:
        inline_short = True

        def __call__(self, omitted, total):
            return "M" * 70

    text = (
        "src/a.py  (10 matches)\n"
        "  L1: r1\n  L2: r2\n  L3: r3\n  L4: r4\n  L5: r5\n"
        "  [… 2 matches omitted …]\n"
        "  L6: r6\n  L7: r7\n  L8: r8\n"
    )
    res = adapt_grep_lines(text, "r8", gap_marker=_WideMarker(), per_file_cap=10)
    assert res is not None
    assert res.text.index("L5: r5") < res.text.index("[… 2 matches omitted …]")
    assert res.text.index("[… 2 matches omitted …]") < res.text.index("L6: r6")
    # Without inlining the prior claim still survives beside this pass's
    # own omission marker inside the same gap.
    res2 = adapt_grep_lines(text, "r8", per_file_cap=10)
    assert res2 is not None
    assert "[… 7 matches omitted …]" in res2.text
    assert "[… 2 matches omitted …]" in res2.text


def test_grouped_parser_accepts_slash_form_cross_marker():
    # The documented ``gap_marker`` callback can spell counts as a fraction
    # — ``[... 70/604 chars omitted ...]`` — and an uncounted custom shape
    # is still a marker line. A whole-line omission summary with no rows
    # beneath it is cross-file however its text reads; only bracketed text
    # heading rows stays a heading.
    for marker in (
        "[... 70/604 chars omitted ...]",
        "[... stuff omitted ...]",
    ):
        text = (
            "src/a.py  (5 matches)\n"
            "  L1: a1\n  L2: a2\n  L3: a3\n  L4: a4\n  L5: a5\n"
            + marker + "\n"
            "src/b.py  (5 matches)\n"
            "  L1: b1\n  L2: b2\n  L3: b3\n  L4: b4\n  L5: b5\n"
        )
        meta = {}
        parsed = _grouped_grep_parsed(text, meta)
        assert parsed is not None
        assert meta["cross"] == [(1, marker)]


def test_adapt_reemits_prior_cross_marker_at_top_level():
    # A prior cross-file marker recorded while indented must re-emit at top
    # level: replayed with its old indentation it can be re-attributed to
    # the preceding file while that file's declared count is still owed.
    text = (
        "src/a.py  (5 matches)\n"
        "  L1: alpha one\n  L2: alpha two\n  L3: alpha three\n"
        "  L4: alpha four\n  L5: alpha five\n"
        "  [… 40 matches omitted …]\n"
        "src/b.py  (3 matches)\n"
        "  L1: beta one\n  L2: beta two\n  L3: beta three\n"
    )
    res = adapt_grep_lines(text, "alpha one", per_file_cap=2)
    assert res is not None
    assert "\n[… 40 matches omitted …]\n" in res.text
    meta = {}
    parsed = _grouped_grep_parsed(res.text, meta)
    assert parsed is not None
    assert meta["cross"] == [(1, "[… 40 matches omitted …]")]


def test_adapt_keeps_prior_marker_when_dropped_run_has_no_matches():
    # A prior marker anchored inside a dropped span that holds only context
    # rows still owes its claim: ``flush`` must emit the buffered markers
    # even though the run writes no new omission marker, or the heading's
    # declared total stops reconciling on refeed.
    text = (
        "src/a.py  (13 matches)\n"
        "  L1: alpha one\n  L2: alpha two\n  L3: alpha three\n  L4: alpha four\n"
        "  L5: alpha five\n  L6: alpha six\n  L7: alpha seven\n  L8: alpha eight\n"
        "  L10: alpha nine\n"
        "  L20- gamma ctx\n"
        "  [… 2 matches omitted …]\n"
        "  L30: alpha ten\n  L31: alpha eleven\n"
    )
    res = adapt_grep_lines(text, "alpha", per_file_cap=8)
    assert res is not None
    assert "L20- gamma ctx" not in res.text
    assert res.text.index("L10: alpha nine") < res.text.index("[… 2 matches omitted …]")
    assert res.text.index("[… 2 matches omitted …]") < res.text.index("L30: alpha ten")
    meta = {}
    assert _grouped_grep_parsed(res.text, meta) is not None


def test_inlined_cross_group_interleaves_prior_markers():
    # When the inline decision restores a fully omitted file, its prior
    # markers must keep their row positions — flattened ahead of every row
    # they would claim omissions before lines that originally preceded
    # them.
    class _WideMarker:
        inline_short = True

        def __call__(self, omitted, total):
            return "M" * 70

    text = (
        "src/hit.py  (4 matches)\n"
        "  L1: needle a\n  L2: needle b\n  L3: needle c\n  L4: needle d\n"
        "src/miss.py  (6 matches)\n"
        "  L1: x\n  L2: x2\n"
        "  [… 2 matches omitted …]\n"
        "  L4: y\n  L5: y2\n"
    )
    res = adapt_grep_lines(text, "needle", gap_marker=_WideMarker(), per_file_cap=10)
    assert res is not None
    assert res.text.index("L2: x2") < res.text.index("[… 2 matches omitted …]")
    assert res.text.index("[… 2 matches omitted …]") < res.text.index("L4: y")



def test_adapt_preserves_grouped_extract_with_diagnostic_line():
    """An indented diagnostic that is not an omission marker fails the
    grouped parse open; the adapter preserves the extract verbatim instead
    of declining to generic scoring, which would drop the rows a file:line
    query named."""
    rows_a = "\n".join(f"  L{i}: FIXME hit a{i}" for i in range(1, 9))
    rows_b = "\n".join(f"  L{i}: FIXME hit b{i}" for i in range(1, 7))
    text = (
        f"a.py  (8 matches)\n{rows_a}\n"
        "  note: [... 2 matches omitted ...]\n"
        f"b.py  (6 matches)\n{rows_b}"
    )
    result = adapt_grep_lines(text, "a.py:10-12")
    assert result is not None
    assert result.preserve_input
    assert result.text == text


def test_grouped_parser_accepts_bare_cross_marker():
    # The generic renderer's bare ``[…]`` gap marks elided content with no
    # count. The sparse strip preserves it beside group structure, so the
    # parser must read it as an uncounted cross-file claim — rejecting it
    # would drop the grouped parse and let generic scoring re-file the
    # kept rows under the wrong file.
    text = (
        "src/a.py  (5 matches)\n"
        "  L1: a1\n  L2: a2\n  L3: a3\n  L4: a4\n  L5: a5\n"
        "[…]\n"
        "src/b.py  (5 matches)\n"
        "  L1: b1\n  L2: b2\n  L3: b3\n  L4: b4\n  L5: b5\n"
    )
    meta = {}
    parsed = _grouped_grep_parsed(text, meta)
    assert parsed is not None and len(parsed) == 10
    assert meta["cross"] == [(1, "[…]")]


def test_adapt_keeps_bare_cross_marker_between_groups():
    # End to end: a bare gap between two groups survives re-compaction as a
    # cross-file claim at its original boundary instead of being eaten or
    # re-attributed to the preceding file.
    text = (
        "src/a.py  (5 matches)\n"
        "  L1: alpha one\n  L2: alpha two\n  L3: alpha three\n"
        "  L4: alpha four\n  L5: alpha five\n"
        "[…]\n"
        "src/b.py  (5 matches)\n"
        "  L1: beta one\n  L2: beta two\n  L3: beta three\n"
        "  L4: beta four\n  L5: beta five\n"
    )
    res = adapt_grep_lines(text, "alpha", per_file_cap=2)
    assert res is not None
    assert "[…]" in res.text
    meta = {}
    parsed = _grouped_grep_parsed(res.text, meta)
    assert parsed is not None
    assert any(line == "[…]" for _pos, line in meta["cross"])


def test_grouped_parser_bare_marker_inside_group_is_unparsed_claim():
    # An indented bare ``[…]`` inside a group still owes the heading's
    # count: it lands as an uncounted marker claim, not a parse failure.
    text = (
        "src/a.py  (6 matches)\n"
        "  L1: a1\n  L2: a2\n  L3: a3\n  L4: a4\n  L5: a5\n"
        "  […]\n"
    )
    meta = {}
    parsed = _grouped_grep_parsed(text, meta)
    assert parsed is not None and len(parsed) == 5
    assert meta["groups"][0][3] is True
    assert meta["groups"][0][4] == [(5, "  […]")]


def test_grouped_parser_unnumbered_rows_do_not_flag_diagnostic():
    # ``rg --heading --no-line-number`` prints a path heading over bare
    # source text; an indented line before any numbered row must not flag
    # the grouped diagnostic — there are no grep rows to protect, so
    # generic scoring stays the honest fallback.
    text = (
        "src/a.py\n"
        "    indented source line one\n"
        "    indented source line two\n"
        "    indented source line three\n"
        "    indented source line four\n"
        "    indented source line five\n"
        "    indented source line six\n"
    )
    meta = {}
    assert _grouped_grep_parsed(text, meta) is None
    assert "diagnostic" not in meta


def test_adapt_does_not_preserve_filename_over_indented_prose():
    # A filename introducing indented prose is not grouped grep: without a
    # single numbered row the diagnostic flag stays unset, so the adapter
    # declines instead of preserving the whole document verbatim.
    text = (
        "build-report.txt\n"
        "    first note about the build\n"
        "    second note about the build\n"
        "    third note about the build\n"
        "    fourth note about the build\n"
        "    fifth note about the build\n"
        "    sixth note about the build\n"
    )
    res = adapt_grep_lines(text, "needle", per_file_cap=2)
    assert res is None or not res.preserve_input


def test_cross_marker_positions_probe_each_line_once(monkeypatch):
    # Consecutive top-level summaries used to rescan the whole run per
    # marker — quadratic on re-fed extracts. The classifier now probes
    # each line exactly once and resolves anchors by nearest-real lookups.
    import tameru.compress_context as cc

    probes = 0
    real_strip = cc.strip_ansi

    def counting_strip(value):
        nonlocal probes
        probes += 1
        return real_strip(value)

    monkeypatch.setattr(cc, "strip_ansi", counting_strip)
    lines = [
        "src/a.py  (5 matches)",
        "  L1: a1",
        "  L2: a2",
        "  L3: a3",
        "  L4: a4",
        "  L5: a5",
    ]
    lines += ["[… 1 match omitted …]"] * 200
    kept = cc._grouped_grep_cross_marker_positions(lines, {0})
    assert probes == len(lines)
    assert kept == set(range(6, len(lines)))


def test_cross_marker_positions_ignore_unrelated_indented_prose():
    # In mixed output an old omission summary must not survive just because
    # a grep heading exists elsewhere: the backward anchor only accepts
    # indented grep content (rows or ``[…]`` markers), so unrelated prose
    # between the grep block and the summary ends the boundary.
    import tameru.compress_context as cc

    lines = [
        "src/a.py  (5 matches)",
        "  L1: a1",
        "  L2: a2",
        "  L3: a3",
        "  L4: a4",
        "  L5: a5",
        "unrelated top-level section",
        "    indented prose note, not a grep row",
        "[… 9 matches omitted …]",
    ]
    headings = cc._grouped_grep_heading_positions(lines)
    assert cc._grouped_grep_cross_marker_positions(lines, headings) == set()
    # Control: the same summary beside real group content still survives.
    lines2 = lines[:6] + ["[… 9 matches omitted …]"]
    headings2 = cc._grouped_grep_heading_positions(lines2)
    assert cc._grouped_grep_cross_marker_positions(lines2, headings2) == {6}


def test_prior_cross_marker_stays_between_deferred_groups():
    # A cross-file marker recorded between two groups that BOTH drop into
    # the deferred no-hit run must keep its position: emitting it before
    # the run would land it ahead of the first file's rows instead of
    # between the files it separates.
    class _WideMarker:
        inline_short = True

        def __call__(self, omitted, total):
            return "M" * 500

    text = (
        "src/hit.py  (4 matches)\n"
        "  L1: needle a\n  L2: needle b\n  L3: needle c\n  L4: needle d\n"
        "src/miss1.py  (3 matches)\n"
        "  L1: x1\n  L2: x2\n  L3: x3\n"
        "[… 6 matches omitted …]\n"
        "src/miss2.py  (3 matches)\n"
        "  L1: y1\n  L2: y2\n  L3: y3\n"
    )
    res = adapt_grep_lines(text, "needle", gap_marker=_WideMarker(), per_file_cap=10)
    assert res is not None
    m1 = res.text.index("src/miss1.py")
    marker = res.text.index("[… 6 matches omitted …]")
    m2 = res.text.index("src/miss2.py")
    assert m1 < marker < m2


def test_prior_marker_survives_context_only_deferred_group():
    # A deferred no-hit file whose visible rows are all context (``L<n>-``)
    # contributes zero match rows to the run, but its carried prior
    # omission is still owed: ``flush_cross`` must emit the group instead
    # of resetting the run, or recompaction loses the omission claim and
    # the file's declared total. No ``[… 0 matches omitted …]`` marker may
    # be written — that would be a false claim.
    text = (
        "src/a.py  (5 matches)\n"
        "  L1- ctx a1\n  L2- ctx a2\n  L3- ctx a3\n  L4- ctx a4\n  L5- ctx a5\n"
        "  [… 5 matches omitted …]\n"
        "src/b.py  (3 matches)\n"
        "  L1: needle b1\n  L2: needle b2\n  L3: needle b3\n"
    )
    res = adapt_grep_lines(text, "needle", per_file_cap=10)
    assert res is not None
    assert "src/a.py" in res.text
    assert "[… 0 matches omitted …]" not in res.text
    assert res.text.index("L5- ctx a5") < res.text.index("[… 5 matches omitted …]")
    assert res.text.index("[… 5 matches omitted …]") < res.text.index("src/b.py")
    meta = {}
    parsed = _grouped_grep_parsed(res.text, meta)
    assert parsed is not None
    groups = {path: markers for path, _d, _o, _u, markers in meta["groups"]}
    assert any(
        "[… 5 matches omitted …]" in line for _pos, line in groups["src/a.py"]
    )


def test_cross_marker_positions_accept_ascii_dot_markers():
    # The documented gap-marker callback writes ASCII dots and the grouped
    # parser accepts them, so an indented ASCII omission marker is still
    # group content for the backward anchor. Without it a top-level summary
    # after the marker loses its anchor and the sparse strip drops the
    # claim before the adapter sees it.
    import tameru.compress_context as cc

    lines = (
        ["src/a.py  (12 matches)"]
        + [f"  L{i}: a{i}" for i in range(1, 12)]
        + ["  [... 24 of 555 chars omitted ...]", "[… 7 matches omitted …]"]
    )
    headings = cc._grouped_grep_heading_positions(lines)
    assert cc._grouped_grep_cross_marker_positions(lines, headings) == {13}
    assert 12 in cc._grouped_grep_marker_positions(lines, headings)
    stripped = cc._strip_artifact_noise("\n".join(lines))
    assert "[… 7 matches omitted …]" in stripped
    # Refeed: the summary's count survives sparse compaction — the engine
    # neutralizes caller-side brackets to fullwidth on the way through,
    # so the claim is checked by content, not bracket spelling.
    result = compress_context("\n".join(lines), "src/a.py:3", ccr=False, citations=False)
    assert "7 matches omitted" in result.compressed_text


def test_compact_rerender_keeps_prior_markers_at_run_boundaries():
    # In compact mode the deferred runs share one new omission summary, but
    # each run's PRIOR cross-file markers still belong at that run's own
    # boundary: dumping them all beside the first run's marker moves a
    # summary recorded after a later retained file ahead of that file.
    def wide_marker(omitted, total):
        return "M" * 500

    text = (
        "src/a.c  (3 matches)\n"
        "  L1: needle a1\n  L2: needle a2\n  L3: needle a3\n"
        "[… 6 matches omitted …]\n"
        "src/x1.c  (4 matches)\n"
        "  L1: x1 r1\n  L2: x1 r2\n  L3: x1 r3\n  L4: x1 r4\n"
        "src/b.c  (3 matches)\n"
        "  L1: needle b1\n  L2: needle b2\n  L3: needle b3\n"
        "src/c.c  (3 matches)\n"
        "  L1: needle c1\n  L2: needle c2\n  L3: needle c3\n"
        "[… 60 matches omitted …]\n"
        "src/x2.c  (4 matches)\n"
        "  L1: x2 r1\n  L2: x2 r2\n  L3: x2 r3\n  L4: x2 r4\n"
    )
    res = adapt_grep_lines(text, "needle", gap_marker=wide_marker, per_file_cap=2)
    assert res is not None
    a = res.text.index("src/a.c")
    m6 = res.text.index("[… 6 matches omitted …]")
    b = res.text.index("src/b.c")
    c = res.text.index("src/c.c")
    m60 = res.text.index("[… 60 matches omitted …]")
    # The run-1 prior stays between the files it separated; the run-2 prior
    # recorded after ``c.c`` must not jump ahead of ``b.c``/``c.c``.
    assert a < m6 < b < c < m60


def test_shared_run_marker_is_top_level_and_survives_refeed():
    # The shared summary for a deferred run covers files with no heading of
    # their own, so it emits at top level like other cross-file claims:
    # indented, the sparse strip's group classifier ends the preceding
    # group at any replayed top-level summary and drops the count on
    # refeed.
    text = (
        "src/a.py  (3 matches)\n"
        "  L1: needle a1\n  L2: needle a2\n  L3: needle a3\n"
        "[… 6 matches omitted …]\n"
        "src/b.py  (20 matches)\n"
        + "\n".join(f"  L{i}: filler row {i}" for i in range(1, 21))
        + "\n"
    )
    res = adapt_grep_lines(text, "needle", per_file_cap=2)
    assert res is not None
    shared = "[… 20 matches omitted …]"
    line = next(ln for ln in res.text.split("\n") if "20 matches omitted" in ln)
    assert not line[:1].isspace()
    # Refeed: the replayed prior and the new shared count both survive a
    # sparse compaction instead of the indented count being stripped.
    result = compress_context(res.text, "src/a.py:1", ccr=False, citations=False)
    assert shared in result.compressed_text
    assert "[… 6 matches omitted …]" in result.compressed_text


def test_grouped_parser_flags_diagnostic_before_first_row():
    # An indented diagnostic BEFORE a group's first numbered row used to
    # leave ``meta["diagnostic"]`` unset — no group had rows yet — so the
    # adapter declined to generic scoring, which can drop the exact
    # ``path:line`` rows the query named.
    rows_a = "\n".join(f"  L{i}: FIXME hit a{i}" for i in range(1, 19))
    rows_b = "\n".join(f"  L{i}: FIXME hit b{i}" for i in range(1, 7))
    text = (
        "src/one.py\n"
        "  note: output partially truncated\n"
        f"{rows_a}\n"
        "src/two.py  (6 matches)\n"
        f"{rows_b}"
    )
    meta = {}
    assert _grouped_grep_parsed(text, meta) is None
    assert meta.get("diagnostic") is True
    result = adapt_grep_lines(text, "src/one.py:10-12")
    assert result is not None
    assert result.preserve_input
    assert result.text == text


def test_grouped_parser_ignores_yaml_numeric_keys_for_diagnostic():
    # ``rg --heading --no-line-number`` prints a path heading over raw
    # source lines. A YAML mapping's numeric keys (``100:``) match the
    # bare ``N:`` row shape, so under an UNCOUNTED heading they cannot by
    # themselves prove numbered grep output — flagging the diagnostic
    # would preserve the whole extract verbatim instead of compressing.
    # Explicit ``L<N>`` rows still corroborate, as do bare rows under a
    # counted ``(N matches)`` heading.
    yamlish = (
        "config/status.yaml\n"
        "  description: result for API\n"
        "  100: API compile\n"
        "  200: API deploy\n"
        "  300: API rollback\n"
        "  400: API status\n"
        "  500: API health\n"
    )
    meta = {}
    assert _grouped_grep_parsed(yamlish, meta) is None
    assert "diagnostic" not in meta

    # Control 1: explicit L rows under the same uncounted heading DO flag.
    lrows = (
        "src/one.py\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  L{i}: FIXME hit" for i in range(1, 19))
    )
    meta_l = {}
    assert _grouped_grep_parsed(lrows, meta_l) is None
    assert meta_l.get("diagnostic") is True

    # Control 2: bare N: rows under a COUNTED heading corroborate too.
    counted = (
        "src/two.py  (6 matches)\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  {i}: FIXME hit" for i in range(1, 7))
    )
    meta_c = {}
    assert _grouped_grep_parsed(counted, meta_c) is None
    assert meta_c.get("diagnostic") is True



def test_recompacted_context_only_group_preserves_path_and_count():
    # Refeeding a prior grouped extract: the context-only file owes its
    # carried ``[… N matches omitted …]`` claim, so the deferred run emits
    # every context row verbatim. When that makes the regrouped body
    # oversized, the adapter must preserve the grouped input instead of
    # letting generic scoring separate ``src/context.py`` from its rows
    # and omission count.
    text = (
        "src/a.py  (9 matches)\n"
        + "\n".join(f"  L{i}: needle hit a{i}" for i in range(1, 10))
        + "\n"
        "src/context.py  (12 matches)\n"
        "  L1- ctx one\n  L2- ctx two\n  L3- ctx three\n  L4- ctx four\n"
        "  L5- ctx five\n  L6- ctx six\n  L7- ctx seven\n  L8- ctx eight\n"
        "  L9- ctx nine\n  L10- ctx ten\n"
        "  [… 12 matches omitted …]\n"
        "src/b.py  (8 matches)\n"
        + "\n".join(f"  L{i}: needle hit b{i}" for i in range(1, 9))
        + "\n"
    )
    res = adapt_grep_lines(text, "needle")
    assert res is not None and len(res.text) >= len(text)
    kept, info = apply_agent_adapters(text, "needle")
    assert kept == text and info is not None and info["preserved"] is True
    result = compress_context(text, "needle", ccr=False, citations=False)
    # The preserved extract comes back verbatim, so the file heading and
    # its omission count cannot be separated by generic scoring.
    assert result.compressed_text == text
    assert "src/context.py  (12 matches)" in result.compressed_text
    assert "[… 12 matches omitted …]" in result.compressed_text


def test_single_l_key_does_not_flag_diagnostic_under_uncounted_heading():
    # ``rg --heading --no-line-number`` over a YAML file prints the path
    # heading then raw source lines. One literal ``L1:`` key is not enough
    # evidence of numbered grep output: the diagnostic lookahead must meet
    # the grouped parser's minimum-row bar before preserving verbatim.
    yamlish = (
        "config/status.yaml\n"
        "  description: API operation details for the primary endpoint\n"
        "  L1: API primary endpoint\n"
        + "\n".join(
            f"  operation_{i}: API metadata row {i} with ordinary text"
            for i in range(2, 30)
        )
    )
    meta = {}
    assert _grouped_grep_parsed(yamlish, meta) is None
    assert "diagnostic" not in meta
    result = compress_context(yamlish, "primary endpoint", ccr=False, citations=False)
    assert result.compressed_text != yamlish

    # Positive control: a diagnostic ahead of a real numbered run still
    # flags — explicit ``L<N>`` rows meet the minimum-row evidence bar.
    grepish = (
        "src/one.py\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  L{i}: FIXME hit a{i}" for i in range(1, 19))
    )
    meta_g = {}
    assert _grouped_grep_parsed(grepish, meta_g) is None
    assert meta_g.get("diagnostic") is True


def test_declared_grep_lets_bare_rows_corroborate_after_diagnostic():
    # With the format declared (content hint or a file:line query), bare
    # ``N:`` rows behind a leading diagnostic are grep evidence: the
    # adapter preserves the extract so the requested row survives.
    text = (
        "src/core.py\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  {i}: FIXME hit a{i}" for i in range(1, 31))
    )
    meta = {}
    assert _grouped_grep_parsed(text, meta, declared_grep=True) is None
    assert meta.get("diagnostic") is True
    # Unhinted, the same bare rows stay ambiguous with YAML keys.
    meta_u = {}
    assert _grouped_grep_parsed(text, meta_u) is None
    assert "diagnostic" not in meta_u
    res = adapt_grep_lines(text, "src/core.py:20", declared_grep=True)
    assert res is not None and res.preserve_input and res.text == text
    kept, info = apply_agent_adapters(text, "src/core.py:20", hint="grep")
    assert kept == text and info is not None and info["preserved"] is True
    # A bare ``N-`` context row corroborates even unhinted: it has no
    # YAML numeric-key shape.
    ctx = (
        "src/two.py\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  {i}- context row {i}" for i in range(1, 8))
    )
    meta_c = {}
    assert _grouped_grep_parsed(ctx, meta_c) is None
    assert meta_c.get("diagnostic") is True


def test_sparse_strip_keeps_heading_with_a_leading_ascii_marker():
    # The documented ``gap_marker`` callback spells its dots ASCII —
    # ``[... N of M chars omitted ...]``. A heading whose first kept row is
    # preceded by that marker must still classify as grouped: the lookahead
    # skips it through the same grouped-marker predicate the parser uses,
    # or the strip drops the heading and orphans its rows from the file.
    rows = []
    for path, tag in (("logs/api.log", "alpha"), ("logs/worker.log", "beta")):
        rows.append(f"{path}  (30 matches)")
        rows.append("  [... 22 of 900 chars omitted ...]")
        rows.append(f"  L101: checkout {tag} one kept")
        rows.append(f"  L102: checkout {tag} two kept")
    filler = "\n".join(f"routine log line {i} padding padding padding" for i in range(300))
    first = compress_context("\n".join(rows) + "\n" + filler, "checkout", ccr=False, citations=False)
    assert not first.fail_open
    for heading in ("logs/api.log  (30 matches)", "logs/worker.log  (30 matches)"):
        assert heading in first.compressed_text
    assert first.compressed_text.count("[... 22 of 900 chars omitted ...]") == 2
    api = first.compressed_text.index("logs/api.log  (30 matches)")
    worker = first.compressed_text.index("logs/worker.log  (30 matches)")
    alpha = first.compressed_text.index("L101: checkout alpha one kept")
    beta = first.compressed_text.index("L101: checkout beta one kept")
    assert api < alpha < worker < beta
    # Re-feed: the second pass must not strip the group either — every
    # heading keeps its ASCII marker and rows in file order. (The filler
    # folds on its own schedule; the assertion scopes to the extract.)
    second = compress_context(first.compressed_text, "checkout", ccr=False, citations=False)
    for heading in ("logs/api.log  (30 matches)", "logs/worker.log  (30 matches)"):
        assert heading in second.compressed_text
    assert second.compressed_text.count("[... 22 of 900 chars omitted ...]") == 2
    api2 = second.compressed_text.index("logs/api.log  (30 matches)")
    worker2 = second.compressed_text.index("logs/worker.log  (30 matches)")
    alpha2 = second.compressed_text.index("L101: checkout alpha one kept")
    beta2 = second.compressed_text.index("L101: checkout beta one kept")
    assert api2 < alpha2 < worker2 < beta2


def test_comma_separated_token_line_reference_binds():
    # ``TARGET,L18`` and ``TARGET, L18`` are the same request: the unbound
    # line-reference scan reads the separator-normalized query, so a comma
    # with no following space cannot silently drop the named row.
    rows = ["src/target.py"] + [
        f"  {i}: alpha beta row {i}" for i in range(1, 26)
    ]
    text = "\n".join(rows)
    tight = adapt_grep_lines(text, "target.py,L18", gap_marker=None)
    spaced = adapt_grep_lines(text, "target.py, L18", gap_marker=None)
    assert tight is not None and spaced is not None
    assert tight.text == spaced.text
    assert "L18: alpha beta row 18" in tight.text
    assert "L19: alpha beta row 19" not in tight.text


def test_sparse_strip_keeps_heading_with_a_checkbox_marker():
    # The artifact grammar allows a task-list checkbox before an elision
    # marker (``[x] [… … omitted …]``). The grouped-marker predicate must
    # read the same whole-line grammar: otherwise the heading lookahead
    # stops at the marker, the heading is stripped as noise, and the kept
    # ``L<N>:`` rows are orphaned from their file.
    rows = []
    for path, tag in (("logs/api.log", "alpha"), ("logs/worker.log", "beta")):
        rows.append(f"{path}  (30 matches)")
        rows.append("  [x] [... 22 of 900 chars omitted ...]")
        rows.append(f"  L101: checkout {tag} one kept")
        rows.append(f"  L102: checkout {tag} two kept")
    filler = "\n".join(f"routine log line {i} padding padding padding" for i in range(300))
    doc = "\n".join(rows) + "\n" + filler
    first = compress_context(doc, "checkout", ccr=False, citations=False)
    assert not first.fail_open
    for heading in ("logs/api.log  (30 matches)", "logs/worker.log  (30 matches)"):
        assert heading in first.compressed_text
    assert first.compressed_text.count("[x] [... 22 of 900 chars omitted ...]") == 2
    api = first.compressed_text.index("logs/api.log  (30 matches)")
    worker = first.compressed_text.index("logs/worker.log  (30 matches)")
    alpha = first.compressed_text.index("L101: checkout alpha one kept")
    beta = first.compressed_text.index("L101: checkout beta one kept")
    assert api < alpha < worker < beta
    second = compress_context(first.compressed_text, "checkout", ccr=False, citations=False)
    for heading in ("logs/api.log  (30 matches)", "logs/worker.log  (30 matches)"):
        assert heading in second.compressed_text
    assert second.compressed_text.count("[x] [... 22 of 900 chars omitted ...]") == 2


def test_status_like_query_does_not_declare_grep_for_diagnostic():
    # ``HTTP:404`` is a status reference, not a file:line request: it must
    # not set ``declared_grep``, or one ``L1:`` YAML key behind an indented
    # diagnostic would preserve the whole extract verbatim. A plausible
    # file path still declares grep output.
    yamlish = (
        "config/status.yaml\n"
        "  description: API operation details for the primary endpoint\n"
        "  L1: API primary endpoint\n"
        "  HTTP:404 upstream timeout on primary endpoint\n"
        + "\n".join(
            f"  operation_{i}: API metadata row {i} with ordinary text"
            for i in range(2, 30)
        )
    )
    assert adapt_grep_lines(yamlish, "HTTP:404") is None
    kept, info = apply_agent_adapters(yamlish, "HTTP:404")
    assert kept == yamlish and info is None
    filler = "\n".join(f"routine build line {i} ok" for i in range(400))
    doc = f"{filler}\n{yamlish}\n{filler}"
    result = compress_context(doc, "HTTP:404", ccr=False, citations=False)
    assert result.compressed_text != doc

    # Positive control: ``src/core.py:20`` names a plausible file:line and
    # still declares grep, so the diagnostic extract is preserved.
    res = adapt_grep_lines(yamlish, "src/core.py:20")
    assert res is not None and res.preserve_input and res.text == yamlish


def test_scattered_l_keys_across_sections_do_not_flag_diagnostic():
    # The minimum-row evidence scan stays inside the current group: ``L<N>:``
    # keys scattered across blank-line and heading boundaries are unrelated
    # YAML sections, not one body of numbered grep rows.
    scattered = (
        "docs/guide.yaml\n"
        "  section_a:\n"
        "    L1: alpha note\n"
        "\n"
        "other/file.txt\n"
        "  section_b:\n"
        "    L2: beta note\n"
        "\n"
        "third/doc.md\n"
        "  section_c:\n"
        "    L3: gamma note\n"
        "    L4: delta note\n"
        "    L5: eps note\n"
    )
    meta = {}
    assert _grouped_grep_parsed(scattered, meta) is None
    assert "diagnostic" not in meta
    assert adapt_grep_lines(scattered, "needle") is None

    # Positive control: the same keys contiguous inside one group still
    # meet the minimum-row bar and flag the diagnostic.
    grouped = (
        "src/one.py\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  L{i}: FIXME hit a{i}" for i in range(1, 8))
    )
    meta_g = {}
    assert _grouped_grep_parsed(grouped, meta_g) is None
    assert meta_g.get("diagnostic") is True


def test_scattered_l_keys_across_nested_sections_do_not_flag_diagnostic():
    # Indented non-row lines are structural, not transparent: once numbered
    # rows begin, a nested YAML section key ends the corroborating run, so
    # ``L<N>`` keys scattered across nested sections cannot pool into the
    # minimum-row bar. Blank/top-level boundaries already bounded the scan;
    # same-group nesting leaked.
    scattered = (
        "config/status.yaml\n"
        "  section_a:\n"
        "    L1: alpha key\n"
        "  section_b:\n"
        "    L2: beta key\n"
        "    deeper:\n"
        "      L3: gamma key\n"
        "  section_c:\n"
        "    L4: delta key\n"
        "    L5: eps key\n"
    )
    meta = {}
    assert _grouped_grep_parsed(scattered, meta) is None
    assert "diagnostic" not in meta
    assert adapt_grep_lines(scattered, "needle") is None

    # Positive control: a contiguous numbered run behind a diagnostic still
    # meets the bar — and an omission marker between rows is canonical
    # group content that neither counts nor breaks the run.
    grouped = (
        "src/one.py\n"
        "  note: output partially truncated\n"
        "  L1: FIXME hit a1\n  L2: FIXME hit a2\n"
        "  [… 2 matches omitted …]\n"
        "  L3: FIXME hit a3\n  L4: FIXME hit a4\n  L5: FIXME hit a5\n"
        "  L6: FIXME hit a6\n"
    )
    meta_g = {}
    assert _grouped_grep_parsed(grouped, meta_g) is None
    assert meta_g.get("diagnostic") is True


def test_short_file_groups_pool_extract_wide_diagnostic_evidence():
    # An uncounted heading plus an indented diagnostic used to stop the
    # corroboration scan at the next file heading, so several short but
    # valid grep groups could not reach the minimum-row bar and the
    # diagnostic flag stayed unset — generic scoring could then separate
    # matches from their source paths. Later groups now count when their
    # heading directly introduces numbered rows.
    text = (
        "src/a.py\n"
        "  note: output partially truncated\n"
        "  L1: FIXME hit a1\n  L2: FIXME hit a2\n"
        "src/b.py\n"
        "  L3: FIXME hit b3\n  L4: FIXME hit b4\n"
        "src/c.py\n"
        "  L5: FIXME hit c5\n  L6: FIXME hit c6\n"
    )
    meta = {}
    assert _grouped_grep_parsed(text, meta) is None
    assert meta.get("diagnostic") is True
    result = adapt_grep_lines(text, "src/a.py:1")
    assert result is not None
    assert result.preserve_input
    assert result.text == text

    # A heading with no rows beneath it is not a validated group: the
    # evidence run ends there even when later groups look grep-shaped.
    stalled = (
        "src/a.py\n"
        "  note: output partially truncated\n"
        "  L1: FIXME hit a1\n  L2: FIXME hit a2\n"
        "src/empty.py\n"
        "src/c.py\n"
        "  L3: FIXME hit c3\n  L4: FIXME hit c4\n"
        "  L5: FIXME hit c5\n  L6: FIXME hit c6\n"
    )
    meta_s = {}
    assert _grouped_grep_parsed(stalled, meta_s) is None
    assert "diagnostic" not in meta_s
    assert adapt_grep_lines(stalled, "needle") is None


def test_quoted_and_multword_yaml_keys_do_not_pool_diagnostic_evidence():
    # The section-key boundary covers every YAML spelling: quoted
    # (``"phase one":``), multi-word (``phase two:``) and non-ASCII
    # (``café:``) keys at the row indentation or shallower still end a
    # corroborating run, so ``L<N>`` keys across sections cannot pool.
    for key_a, key_b in (
        ('"phase one"', '"phase two"'),
        ("phase one", "phase two"),
        ("phase one", "café"),
    ):
        scattered = (
            "config/status.yaml\n"
            "  note: output partially truncated\n"
            f"  {key_a}:\n"
            "    L1: alpha key\n    L2: beta key\n    L3: gamma key\n"
            f"  {key_b}:\n"
            "    L4: delta key\n    L5: eps key\n    L6: zeta key\n"
        )
        meta = {}
        assert _grouped_grep_parsed(scattered, meta) is None, (key_a, key_b)
        assert "diagnostic" not in meta, (key_a, key_b)
        assert adapt_grep_lines(scattered, "needle") is None, (key_a, key_b)

    # Positive control: a contiguous numbered run behind a diagnostic
    # still meets the bar.
    grouped = (
        "src/one.py\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  L{i}: FIXME hit a{i}" for i in range(1, 8))
    )
    meta_g = {}
    assert _grouped_grep_parsed(grouped, meta_g) is None
    assert meta_g.get("diagnostic") is True


def test_comma_inside_filename_declares_grep_only_with_heading():
    # ``status.yaml,HTTP:404`` lets the path regex absorb ``HTTP`` into a
    # comma-spanning ref that is not a file in the input — it must not
    # declare grep output and pin the whole YAML excerpt. A real
    # comma-bearing filename still declares when it heads the rows.
    yamlish = (
        "config/status.yaml\n"
        "  description: result for API\n"
        "  L1: alpha\n"
        "  200: API deploy\n"
    )
    assert adapt_grep_lines(yamlish, "status.yaml,HTTP:404") is None
    assert adapt_grep_lines(yamlish, "status.yaml, HTTP:404") is None

    comma_file = (
        "src/jobs,L18.py\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  L{i}: FIXME hit j{i}" for i in range(1, 8))
    )
    meta = {}
    assert _grouped_grep_parsed(comma_file, meta) is None
    # The raw-only comma ref resolves to the grouped heading, so bare
    # rows behind the diagnostic corroborate and the extract is kept.
    result = adapt_grep_lines(comma_file, "src/jobs,L18.py:3")
    assert result is not None
    assert result.preserve_input


def test_extensionless_basename_line_ref_declares_grep_for_diagnostic():
    # ``Makefile:73-76`` names ``src/Makefile``'s rows even though the
    # basename alone is not path-shaped: when it resolves to exactly one
    # grouped heading the query still declares grep output, so bare rows
    # behind a diagnostic corroborate instead of falling to generic
    # scoring. A basename matching several headings is ambiguous and
    # declares nothing, and a status-like ``HTTP:404`` still cannot.
    text = (
        "src/Makefile\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  {i}: FIXME hit m{i}" for i in range(70, 80))
    )
    res = adapt_grep_lines(text, "Makefile:73-76")
    assert res is not None and res.preserve_input and res.text == text
    two = (
        text
        + "\nbuild/Makefile\n"
        + "\n".join(f"  {i}: FIXME hit b{i}" for i in range(70, 80))
    )
    res2 = adapt_grep_lines(two, "Makefile:73-76")
    assert res2 is None or not res2.preserve_input
    res3 = adapt_grep_lines(text, "HTTP:404")
    assert res3 is None or not res3.preserve_input


def test_comma_separated_path_line_ref_declares_grep_for_diagnostic():
    # ``HTTP:404,src/core.py:10`` binds the same located-row evidence as
    # the spaced form: the declaration scan reads the normalized query,
    # so a tight separator cannot hide the file:line request.
    text = (
        "src/core.py\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  {i}: FIXME hit c{i}" for i in range(1, 12))
    )
    res = adapt_grep_lines(text, "HTTP:404,src/core.py:10")
    assert res is not None and res.preserve_input and res.text == text


def test_paren_grouped_token_line_refs_bind():
    # ``target.py (L3,L18)`` requests both rows: an opening paren or
    # bracket is a valid token-ref boundary, same as whitespace.
    rows = ["src/target.py"] + [
        f"  {i}: alpha beta row {i}" for i in range(1, 26)
    ]
    text = "\n".join(rows)
    res = adapt_grep_lines(text, "target.py (L3,L18)", gap_marker=None)
    assert res is not None
    assert "L3: alpha beta row 3" in res.text
    assert "L18: alpha beta row 18" in res.text
    assert "L19: alpha beta row 19" not in res.text


def test_filename_with_token_suffix_keeps_orientation_sample():
    # A query that IS a file name containing ``L18`` (``src/jobs,L18``)
    # requests the file's orientation sample, not line 18 of it:
    # separator normalization must not read the name's own suffix as a
    # line request and narrow the keep-set to that one row.
    rows = ["src/jobs,L18  (30 matches)"] + [
        f"  L{i}: job row {i} needle" for i in range(1, 31)
    ]
    text = "\n".join(rows)
    res = adapt_grep_lines(text, "src/jobs,L18", gap_marker=None)
    assert res is not None
    assert "job row 1 needle" in res.text
    assert "job row 8 needle" in res.text
    assert "job row 18 needle" not in res.text


def test_ambiguous_unbound_line_ref_preserves_input():
    # Several files hit plus an unbound ``L<N>`` request cannot be
    # resolved to one source: the adapter preserves the input verbatim
    # rather than letting generic scoring drop the named rows.
    rows = []
    for path, tag in (("src/a.py", "aa"), ("src/b.py", "bb")):
        rows.append(f"{path}  (30 matches)")
        rows += [f"  L{i}: {tag} row {i} needle" for i in range(1, 31)]
    text = "\n".join(rows)
    res = adapt_grep_lines(text, "src/a.py:10,src/b.py:20,L82")
    assert res is not None and res.preserve_input and res.text == text


def test_wrapped_match_prose_does_not_break_diagnostic_run():
    # A wrapped match's deeper-indented continuation is not a section
    # boundary: under an uncounted heading, a leading diagnostic plus
    # numbered rows split by continuations must still meet the five-row
    # evidence bar — resetting on every non-row line left runs shorter
    # than five and let generic scoring drop the matching rows.
    lines = ["src/cache.py", "  note: output partially truncated"]
    for i in range(1, 21):
        lines.append(f"  L{i}: cache timeout hit {i}")
        if i % 4 == 0:
            lines.append(f"      continuation of match {i} wrapped text")
    text = "\n".join(lines)
    meta = {}
    assert _grouped_grep_parsed(text, meta) is None
    assert meta.get("diagnostic") is True
    result = adapt_grep_lines(text, "cache cleanup")
    assert result is not None
    assert result.preserve_input
    assert result.text == text


def test_quoted_token_line_refs_bind_last_list_member():
    # A quote is a valid follower for a token line ref, same as the
    # opening side already allows: ```L3,L8` `` must bind BOTH rows —
    # rejecting the ref at the closing backtick silently dropped L8.
    rows = ["src/target.py"] + [
        f"  {i}: alpha beta row {i}" for i in range(1, 26)
    ]
    text = "\n".join(rows)
    for query in ("target.py `L3,L8`", "target.py 'L3,L8'", 'target.py "L3,L8"'):
        res = adapt_grep_lines(text, query, gap_marker=None)
        assert res is not None, query
        assert "L3: alpha beta row 3" in res.text, query
        assert "L8: alpha beta row 8" in res.text, query
        assert "L14: alpha beta row 14" not in res.text, query


def test_parenthesized_malformed_range_preserves_input():
    # ``(L3 - L8typo)`` and ``(L3 - L)`` cannot bind a range endpoint, but
    # the parser still reads the standalone ``L3`` — the malformed-range
    # guards must share the parser's opening-punctuation boundary or
    # compression keeps only line 3 and drops the rest.
    rows = ["src/target.py"] + [
        f"  {i}: alpha beta row {i}" for i in range(1, 26)
    ]
    text = "\n".join(rows)
    for query in ("target.py (L3 - L8typo)", "target.py (L3 - L)"):
        res = adapt_grep_lines(text, query, gap_marker=None)
        assert res is not None and res.preserve_input and res.text == text, query


def test_comma_inside_filename_still_declares_grep_for_diagnostic():
    # ``src/Makefile,release:23`` names one file whose name contains a
    # comma: separator normalization splits it into ``release:23``, which
    # is neither path-shaped nor a heading alias. The raw query still
    # carries the full ``file:line`` reference, so the diagnostic extract
    # keeps its bare numbered rows.
    text = (
        "src/Makefile,release\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  {i}: FIXME hit r{i}" for i in range(1, 31))
    )
    res = adapt_grep_lines(text, "src/Makefile,release:23")
    assert res is not None and res.preserve_input and res.text == text
    # The tight list spelling keeps working through normalization.
    text2 = (
        "src/core.py\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  {i}: FIXME hit c{i}" for i in range(1, 12))
    )
    res2 = adapt_grep_lines(text2, "HTTP:404,src/core.py:10")
    assert res2 is not None and res2.preserve_input and res2.text == text2


def test_bracketed_filename_keeps_orientation_sample():
    # The exact filename ``src/feature[L18]`` requests the file's match
    # sample, not line 18: the alias rule strips the closing bracket from
    # the query only, so exact-name equality must exempt the embedded
    # ``L18`` from binding as a line request.
    rows = ["src/feature[L18]  (30 matches)"] + [
        f"  L{i}: feat row {i} needle" for i in range(1, 31)
    ]
    text = "\n".join(rows)
    res = adapt_grep_lines(text, "src/feature[L18]", gap_marker=None)
    assert res is not None
    assert "feat row 1 needle" in res.text
    assert "feat row 8 needle" in res.text
    assert "feat row 18 needle" not in res.text


def test_prose_query_ending_in_path_keeps_requested_line():
    # ``show line 90 in ./src/target.py`` is prose plus a path, not a bare
    # file-name alias: the trailing ``/src/target.py`` must not read the
    # whole query as the file's name and drop the line request.
    rows = "\n".join(f"  L{i}: alpha beta gamma delta" for i in range(1, 101))
    text = "src/target.py  (100 matches)\n" + rows
    res = adapt_grep_lines(text, "show line 90 in ./src/target.py")
    assert res is not None
    assert "L90:" in res.text


def test_comma_filename_line_ref_binds_requested_row():
    # ``src/Makefile,release:23`` names a real comma-bearing file AND
    # requests line 23: the raw query spelling must reach ``line_ref_paths``
    # whole, or separator normalization splits it into ``release:23`` and
    # the requested row falls back to the orientation sample. An unrelated
    # ``tools/release`` heading with digit-free bodies proves the split
    # fragment cannot bind the wrong file either: only a real line
    # reference could keep its L23.
    rows = ["src/Makefile,release  (30 matches)"] + [
        f"  L{i}: build row {i} needle" for i in range(1, 31)
    ]
    decoy = ["tools/release  (30 matches)"] + [
        f"  L{i}: decoy alpha beta" for i in range(1, 31)
    ]
    text = "\n".join(rows + decoy)
    res = adapt_grep_lines(text, "src/Makefile,release:23", gap_marker=None)
    assert res is not None
    assert "L23: build row 23 needle" in res.text
    assert "L24: build row 24 needle" not in res.text
    assert "L23: decoy alpha beta" not in res.text


def test_comma_filename_line_ref_declares_grep_for_diagnostic():
    # The same raw-first resolution feeds ``declared_grep``: under an
    # uncounted comma-bearing heading, bare ``N:`` rows behind a diagnostic
    # corroborate because the query's raw ``path:line`` spelling resolves
    # to the grouped heading — while ``status.yaml,HTTP:404`` still
    # invents no file reference.
    text = (
        "src/Makefile,release\n"
        "  note: output partially truncated\n"
        + "\n".join(f"  {i}: FIXME hit m{i}" for i in range(70, 80))
    )
    res = adapt_grep_lines(text, "src/Makefile,release:73")
    assert res is not None and res.preserve_input and res.text == text

    yamlish = (
        "config/status.yaml\n"
        "  description: API operation details for the primary endpoint\n"
        "  L1: API primary endpoint\n"
        "  HTTP:404 upstream timeout on primary endpoint\n"
        + "\n".join(
            f"  operation_{i}: API metadata row {i} with ordinary text"
            for i in range(2, 30)
        )
    )
    res2 = adapt_grep_lines(yamlish, "status.yaml,HTTP:404")
    assert res2 is None or not res2.preserve_input


def test_separator_bearing_basename_alias_binds_word_range():
    # ``Makefile,release lines 100 to 102`` names the file by a basename
    # alias whose own comma the selector extractor splits away, so the
    # generic matcher never hits the path and the parsed range was never
    # bound: only the endpoint rows mentioning ``100``/``102`` survived.
    # The explicit alias must resolve through the same exact-then-unique
    # rule ``path:line`` references use, and ``;`` spells the same query
    # separator as ``,``.
    rows = "\n".join(
        f"src/Makefile,release:{n}:needle row {n}" for n in range(90, 121)
    )
    for query in (
        "show Makefile,release lines 100 to 102",
        "show Makefile;release lines 100 to 102",
        "show src/Makefile,release lines 100 to 102",
    ):
        result = compress_context(rows, query, ccr=False, citations=False)
        assert result.receipt["adapter"]["name"] == "grep"
        for n in (100, 101, 102):
            assert f"L{n}:" in result.compressed_text, query
        assert "L99:" not in result.compressed_text
        assert "L103:" not in result.compressed_text


def test_ambiguous_basename_alias_range_preserves_input():
    # Two files answer the same separator-bearing alias: the line request
    # cannot pick a winner, so the adapter preserves the input verbatim
    # rather than binding the range to whichever file the matcher saw.
    rows = []
    for path in ("src/Makefile,release", "tools/Makefile,release"):
        rows.append(f"{path}  (30 matches)")
        rows += [f"  L{i}: build row {i} needle" for i in range(1, 31)]
    text = "\n".join(rows)
    res = adapt_grep_lines(text, "Makefile,release lines 5 to 7", gap_marker=None)
    assert res is not None and res.preserve_input and res.text == text


def test_unmatched_path_line_ref_preserves_input():
    # ``missing.py:25`` names a file absent from the grouped rows: the
    # line number is not evidence for same-numbered rows in another
    # file, so the adapter preserves the input verbatim instead of
    # emitting a narrowed extract that happens to contain ``25``. The
    # same holds when no row carries the requested number at all.
    rows = "\n".join(f"src/auth.py:{n}:needle row {n}" for n in range(20, 35))
    for query in ("missing.py:25", "missing.py:999"):
        result = compress_context(rows, query, ccr=False, citations=False)
        assert result.compressed_text == rows, query


def test_empty_first_heading_does_not_pool_later_group_evidence():
    # The diagnostic's own group must introduce rows before later groups
    # can supplement the count: an empty first heading followed by one
    # row-bearing group must not flag the diagnostic and pin the extract.
    text = (
        "src/empty.py\n"
        "  note: output partially truncated\n"
        "src/c.py\n"
        "  L1: FIXME hit c1\n  L2: FIXME hit c2\n"
        "  L3: FIXME hit c3\n  L4: FIXME hit c4\n"
        "  L5: FIXME hit c5\n"
    )
    meta = {}
    assert _grouped_grep_parsed(text, meta) is None
    assert "diagnostic" not in meta
    assert adapt_grep_lines(text, "needle") is None


def test_differently_indented_later_group_sections_do_not_pool():
    # The row-run indentation bound restarts at each accepted file-group
    # boundary: a later group whose rows sit deeper than the first group's
    # derives its own bound, so a nested YAML section at that group's row
    # indentation still ends the run instead of pooling scattered ``L<N>``
    # keys across it into the minimum-row bar.
    text = (
        "src/a.py\n"
        "  note: output partially truncated\n"
        "  L1: FIXME hit a1\n  L2: FIXME hit a2\n"
        "src/b.py\n"
        "    L3: FIXME hit b3\n    L4: FIXME hit b4\n"
        "   section_x:\n"
        "    L5: yaml key\n    L6: yaml key\n"
    )
    meta = {}
    assert _grouped_grep_parsed(text, meta) is None
    assert "diagnostic" not in meta
    assert adapt_grep_lines(text, "needle") is None


def test_spaced_filename_with_token_suffix_keeps_orientation_sample():
    # ``src/my jobs,L18`` is a real grouped path containing a space AND
    # an ``L18``-shaped suffix: the whole query exactly names the file,
    # so the exact alias check must win over the whitespace/prose guard
    # and the unbound-``L<N>`` scan must not reinterpret the suffix as
    # a request for line 18. The file keeps its ordinary orientation
    # sample — rows 1–8 — and line 18 is neither specially selected
    # nor dropped as an unbound line request.
    rows = ["src/my jobs,L18  (30 matches)"] + [
        f"  L{i}: job row {i} needle" for i in range(1, 31)
    ]
    text = "\n".join(rows)
    res = adapt_grep_lines(text, "src/my jobs,L18", gap_marker=None)
    assert res is not None
    assert not res.preserve_input
    assert "job row 1 needle" in res.text
    assert "job row 8 needle" in res.text
    assert "job row 18 needle" not in res.text


def test_resolved_line_ref_endpoint_is_not_a_content_selector():
    # ``src/auth.py:999`` resolves its path but line 999 does not exist:
    # the claimed endpoint must not degrade to a generic selector that
    # keeps unrelated ``other.py`` rows merely because they contain
    # ``999``. With no requested row and no other hit the adapter
    # preserves the input rather than reporting a cut that generic
    # scoring would reopen with the unmasked query.
    rows = "\n".join(
        [f"src/auth.py:{n}:needle alpha" for n in range(20, 35)]
        + [f"src/other.py:{n}:needle beta 999" for n in range(20, 35)]
    )
    result = adapt_grep_lines(rows, "src/auth.py:999", gap_marker=None)
    assert result.hit is False
    assert result.preserve_input is True
    assert result.text == rows

    # The word form claims the same span: ``lines 25`` binds auth.py but
    # unrelated rows containing ``25`` are not line-request evidence.
    rows = "\n".join(
        [f"src/auth.py:{n}:needle alpha" for n in range(20, 35)]
        + [f"src/other.py:{n}:needle beta 25 x DB-7" for n in range(20, 35)]
    )
    missing = adapt_grep_lines(rows, "show src/auth.py lines 999", gap_marker=None)
    assert missing.hit is False
    assert missing.preserve_input is True
    present = adapt_grep_lines(rows, "show src/auth.py lines 25", gap_marker=None)
    assert present.hit is True
    assert "L25: needle alpha" in present.text

    # Independent strong content terms still select: masking only
    # removes the claimed endpoint, so ``DB-7`` keeps working alongside
    # the absent line request.
    mixed = adapt_grep_lines(rows, "src/auth.py:999 DB-7", gap_marker=None)
    assert mixed.hit is True
    assert "DB-7" in mixed.text


def test_absent_claimed_line_ref_fails_open_end_to_end():
    # The claimed ``path:line`` endpoint is structural, not a content
    # selector: when the requested row is absent the adapter preserves
    # the input instead of falling through to generic scoring, where
    # ``999`` would select every unrelated ``other.py`` row that happens
    # to contain it. Already-grouped input behaves the same way.
    rows = "\n".join(
        [f"src/auth.py:{n}:needle alpha" for n in range(20, 35)]
        + [f"src/other.py:{n}:needle beta 999" for n in range(20, 35)]
    )
    result = compress_context(rows, "src/auth.py:999", ccr=False, citations=False)
    assert result.compressed_text == rows

    grouped = "\n".join(
        [
            "src/a.py  (3 matches)",
            "  L10: alpha one",
            "  L11: alpha two",
            "  L12: alpha three",
            "src/c.py  (3 matches)",
            "  L20: gamma 999",
            "  L21: gamma two",
            "  L22: gamma three",
        ]
    )
    result = compress_context(grouped, "src/a.py:999", ccr=False, citations=False)
    assert result.compressed_text == grouped
def _cap_fixture_rows() -> str:
    rows = ["f.py:1:needle filler " + "x" * 100]
    rows += [
        f"src/auth.py:{n}:needle alpha " + "x" * 100 for n in range(20, 35)
    ]
    rows += [
        f"src/other.py:{n}:needle beta 999 " + "x" * 100 for n in range(20, 35)
    ]
    return "\n".join(rows)


def test_line_ref_cap_counts_distinct_bindings():
    # The cap bounds distinct ``path:line`` requests, not raw mentions:
    # ``f.py:1`` repeated is one binding, so a later ``src/auth.py:999``
    # still claims its endpoint and ``999`` cannot select the unrelated
    # ``other.py`` rows. Genuinely distinct references past the cap
    # decline the input instead of leaving later endpoints unmasked.
    rows = _cap_fixture_rows()
    dup = adapt_grep_lines(
        rows, " ".join(["f.py:1"] * 128 + ["src/auth.py:999"]), gap_marker=None
    )
    control = adapt_grep_lines(rows, "f.py:1 src/auth.py:999", gap_marker=None)
    assert dup.hit is True
    assert dup.preserve_input is False
    assert dup.text.count("needle beta") == control.text.count("needle beta") == 8

    over = adapt_grep_lines(
        rows, " ".join(f"f.py:{n}" for n in range(1, 130)), gap_marker=None
    )
    assert over.hit is True
    assert over.preserve_input is True
    assert over.text == rows


def test_unbound_line_ref_cap_counts_distinct_ranges():
    # ``lines N`` references dedupe the same way: repeated ``lines 1``
    # mentions are one request, so ``lines 999`` still binds and masks
    # its endpoint. Distinct ranges past the cap preserve the input.
    rows = ["src/auth.py:1:needle alpha filler " + "x" * 100]
    rows += [
        f"src/auth.py:{n}:needle alpha " + "x" * 100 for n in range(20, 35)
    ]
    rows += [
        f"src/other.py:{n}:needle beta 999 " + "x" * 100 for n in range(20, 35)
    ]
    rows = "\n".join(rows)
    dup = adapt_grep_lines(
        rows,
        "src/auth.py " + " ".join(["lines 1"] * 128 + ["lines 999"]),
        gap_marker=None,
    )
    control = adapt_grep_lines(
        rows, "src/auth.py lines 1 lines 999", gap_marker=None
    )
    assert dup.hit is True
    assert dup.preserve_input is False
    assert dup.text.count("needle beta") == control.text.count("needle beta") == 8

    over = adapt_grep_lines(
        rows,
        "src/auth.py " + " ".join(f"lines {n}" for n in range(1, 130)),
        gap_marker=None,
    )
    assert over.hit is True
    assert over.preserve_input is True
    assert over.text == rows


def test_line_ref_cap_overflow_does_not_leak_endpoints_end_to_end():
    # End to end the deduplicated cap keeps the repeated-reference query
    # identical to its two-reference control: the 129th mention's
    # endpoint stays masked, so ``999`` never becomes a content selector
    # and the unrelated ``other.py`` rows are not kept. Genuinely
    # distinct references past the cap preserve the whole input — that
    # contract lives at the adapter boundary (selector preprocessing
    # collapses a query of distinct ``path:line`` mentions before
    # ``apply_agent_adapters`` sees it), and is covered by the
    # ``adapt_grep_lines`` assertions above.
    rows = _cap_fixture_rows()
    dup = compress_context(
        rows, " ".join(["f.py:1"] * 128 + ["src/auth.py:999"]),
        ccr=False, citations=False,
    )
    control = compress_context(
        rows, "f.py:1 src/auth.py:999", ccr=False, citations=False,
    )
    assert dup.compressed_text == control.compressed_text
    assert dup.compressed_text.count("needle beta") == 8

    unbound_rows = "\n".join(
        ["src/auth.py:1:needle alpha filler " + "x" * 100]
        + [
            f"src/auth.py:{n}:needle alpha " + "x" * 100
            for n in range(20, 35)
        ]
        + [
            f"src/other.py:{n}:needle beta 999 " + "x" * 100
            for n in range(20, 35)
        ]
    )
    dup = compress_context(
        unbound_rows,
        "src/auth.py " + " ".join(["lines 1"] * 128 + ["lines 999"]),
        ccr=False, citations=False,
    )
    control = compress_context(
        unbound_rows, "src/auth.py lines 1 lines 999",
        ccr=False, citations=False,
    )
    assert dup.compressed_text == control.compressed_text
    assert dup.compressed_text.count("needle beta") == 8


def test_repeated_path_line_refs_do_not_multiply_selection_work():
    # Deterministic work bound, no wall clock: count line-events inside
    # the ``line_ref_hit`` range walk. ``src/big.py:1`` repeated is one
    # stored binding, so hundreds of mentions must cost the same per-row
    # ``any()`` walk as a single mention; before the dedupe every mention
    # appended a range and the walk multiplied with them.
    text = "\n".join(
        f"src/big.py:{n}:needle alpha " + "x" * 60 for n in range(1, 501)
    )

    def walk_events(query: str) -> int:
        events = [0]

        def tracer(frame, event, arg):
            filename = frame.f_code.co_filename.replace("\\", "/")
            if not filename.endswith("src/tameru/agent_formats.py"):
                return None
            if (
                event == "line"
                and frame.f_code.co_name == "<genexpr>"
                and frame.f_back is not None
                and frame.f_back.f_code.co_name == "line_ref_hit"
            ):
                events[0] += 1
            return tracer

        sys.settrace(tracer)
        try:
            res = adapt_grep_lines(text, query, gap_marker=None)
        finally:
            sys.settrace(None)
        assert res.hit is True
        return events[0]

    single = walk_events("src/big.py:1")
    repeated = walk_events(" ".join(["src/big.py:1"] * 128))
    assert single > 0
    assert repeated <= single * 2


def test_compact_line_ref_lists_do_not_rescan_the_query():
    # Deterministic work bound, no wall clock: count line-events inside
    # ``_grep_line_ref_query_spellings``. A compact comma-separated
    # reference list has no whitespace between references, so expanding
    # every match outward to its raw token boundary used to rescan the
    # whole list once per reference — quadratic work inside
    # ``_prune_query``, before the query-length preflight and the
    # too-many-references fail-open could engage. The whitespace
    # boundaries are now precomputed once, so 4x references cost ~4x
    # boundary work (measured ~4.0; the quadratic scan measured ~16).
    def spellings_events(query: str) -> int:
        events = [0]

        def tracer(frame, event, arg):
            if frame.f_code.co_name == "_grep_line_ref_query_spellings":
                if event == "line":
                    events[0] += 1
                return tracer
            return None

        sys.settrace(tracer)
        try:
            spellings = _grep_line_ref_query_spellings(query)
        finally:
            sys.settrace(None)
        assert spellings, "expected the compact list to produce a spelling"
        return events[0]

    def compact_refs(n: int) -> str:
        return ",".join(f"src/auth.py:{i}" for i in range(1, n + 1))

    small = spellings_events(compact_refs(256))
    large = spellings_events(compact_refs(1024))
    assert large < small * 6


def test_over_width_line_refs_preserve_input_end_to_end():
    # Grouped rows accept wider digit runs than the bounded query patterns
    # (``\d{1,10}``), so ``L10000000000`` names a real row the parsers
    # cannot bind. Each over-width spelling must decline the grep parse
    # instead of degrading to filename/content selection that drops the
    # requested row. Before the guard all three returned an extract with
    # ``WIDE ROW`` missing.
    lines = ["src/big.py (30 matches)"]
    for n in range(1, 31):
        tag = "needle WIDE ROW" if n == 15 else f"filler row {n}"
        num = 10000000000 if n == 15 else n
        lines.append(f"  L{num}: {tag} beta gamma")
    lines += ["src/other.py (6 matches)"]
    lines += [f"  L{n}: decoy row {n} epsilon" for n in range(1, 7)]
    rows = "\n".join(lines)
    for query in (
        "src/big.py:10000000000",
        "src/big.py lines 10000000000",
        "src/big.py L10000000000",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows

    # A normal-width reference to the same file still binds its row.
    res = compress_context(rows, "src/big.py:20", ccr=False, citations=False)
    assert res.compressed_text != rows
    assert "  L20: filler row 20 beta gamma" in res.compressed_text


def test_over_width_line_ref_ranges_preserve_input_end_to_end():
    # A range with an over-width endpoint fails the same ``\d{1,10}``
    # bound on one side: the compact token forms must decline like a
    # standalone over-width reference instead of binding only the
    # normal-width endpoint and letting leftover digits select rows.
    lines = ["src/big.py (30 matches)"]
    for n in range(1, 31):
        tag = "needle WIDE ROW" if n == 15 else f"filler row {n}"
        num = 10000000000 if n == 15 else n
        lines.append(f"  L{num}: {tag} beta gamma")
    rows = "\n".join(lines)
    for query in (
        "src/big.py L100-L10000000000",
        "src/big.py L100-10000000000",
        "src/big.py L10000000000-L10000000002",
        "src/big.py L100 - 10000000000",
        "src/big.py lines 100-10000000000",
        "src/big.py:1-10000000000",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows


def test_bare_unbound_line_ref_preserves_input_end_to_end():
    # ``lines 999`` with no file context parses as a line request but no
    # path can bind it. Before the guard its digits stayed in the selector
    # query and kept every unrelated row containing ``999``.
    rows = "\n".join(
        [f"src/auth.py:{n}:needle alpha" for n in range(20, 35)]
        + [f"src/other.py:{n}:needle beta 999" for n in range(20, 35)]
    )
    for query in ("lines 999", "line 999", "L999"):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows


def test_malformed_path_line_refs_preserve_input_end_to_end():
    # ``path:N`` shapes the parser can only half-bind must decline like
    # the other unparsed guards: ``:101.5`` used to keep the ``:101``
    # prefix and extract its row, ``:101x``/``:-1`` fell through to
    # generic content selection, and malformed range endpoints (``:3-``,
    # ``:3-XY``, ``:3-8abc``, ``:3-8.5``) degraded the same way.
    rows = "\n".join(
        ["src/auth.py:100:alpha needle", "src/auth.py:101:beta 0",
         "src/auth.py:102:gamma needle"]
        + [f"src/auth.py:{n}:filler {n}" for n in range(103, 130)]
    )
    for query in (
        "src/auth.py:101.5",
        "src/auth.py:-1",
        "src/auth.py:101x",
        "src/auth.py:103-8abc",
        "src/auth.py:103-XY",
        "src/auth.py:103-",
        "src/auth.py:100-108.5",
        "src/auth.py:101-105x",
        "src/auth.py:101:x",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows

    # Valid spellings still bind their rows.
    for query in ("src/auth.py:101", "src/auth.py:100-105"):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text != rows


def test_malformed_token_line_refs_preserve_input_end_to_end():
    # The ``L``/``lines`` grammars fail open on the same malformed shapes:
    # ``L-1``/``lines -1`` carry a sign the digit patterns reject, and
    # ``L101.5``/``L101x``/``lines 101.5``/``lines 101x`` leave a decimal
    # or glued follower the boundary checks wave through.
    rows = "\n".join(
        ["src/auth.py:100:alpha needle", "src/auth.py:101:beta 0",
         "src/auth.py:102:gamma needle"]
        + [f"src/auth.py:{n}:filler {n}" for n in range(103, 130)]
    )
    for query in (
        "src/auth.py L-1",
        "src/auth.py L101x",
        "src/auth.py L101.5",
        "src/auth.py lines 101x",
        "src/auth.py lines -1",
        "src/auth.py lines 101.5",
        "src/auth.py lines 100-108.5",
        "src/auth.py lines 100-108-9",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows

    # ``to`` remains a live range separator, so glued ``to`` phrasing is
    # not mistaken for a malformed follower.
    for query in ("src/auth.py L100to105", "src/auth.py lines 100to105"):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text != rows


def test_repeated_path_mentions_do_not_multiply_claimed_scan():
    # Deterministic work bound, no wall clock: count ``<genexpr>``
    # line-events in agent_formats while the normalized reference scan
    # checks each mention against claimed positions. The mentions cycle
    # through distinct bindings so each normalized match overlaps only
    # its own late claimed span — before the position set every check
    # scanned the whole growing claimed-span list, so doubling the
    # mentions must stay well under the ~4x a span-list scan produces.
    text = "\n".join(
        f"src/big.py:{n}:needle alpha " + "x" * 60 for n in range(1, 51)
    )

    def genexpr_events(reps: int) -> int:
        query = " ".join(f"src/big.py:{i % 50 + 1}" for i in range(reps))
        events = [0]

        def tracer(frame, event, arg):
            filename = frame.f_code.co_filename.replace("\\", "/")
            if not filename.endswith("src/tameru/agent_formats.py"):
                return None
            if event == "line" and frame.f_code.co_name == "<genexpr>":
                events[0] += 1
            return tracer

        sys.settrace(tracer)
        try:
            adapt_grep_lines(text, query, gap_marker=None)
        finally:
            sys.settrace(None)
        return events[0]

    single = genexpr_events(180)
    double = genexpr_events(360)
    assert single > 0
    assert double <= single * 3


def test_glued_over_width_line_refs_preserve_input_end_to_end():
    # An over-width digit run followed by a glued word character used to
    # slip every guard: the ``(?!\w)`` boundary rejected the over-width
    # match while the bounded parsers backtracked onto the lower
    # endpoint, so ``lines 100-10000000000x`` extracted only row 100.
    # The over-width guard now fires on any follower — a digit run this
    # wide can never bind, so the whole reference must decline.
    rows = "\n".join(
        ["src/auth.py (130 matches)"]
        + [f"  {n}: alpha beta row {n} needle" for n in range(1, 131)]
    )
    for query in (
        "src/auth.py lines 100-10000000000x",
        "src/auth.py lines 8-10000000000x",
        "src/auth.py L8-10000000000x",
        "src/auth.py:8-10000000000x",
        "src/auth.py lines 10000000000x",
        "src/auth.py L10000000000x",
        "src/auth.py:10000000000x",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows

    # Clean over-width spellings still decline, and a normal range binds.
    for query in (
        "src/auth.py lines 100-10000000000",
        "src/auth.py:8-10000000000",
        "src/auth.py L8-10000000000",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows
    res = compress_context(rows, "src/auth.py:8-10", ccr=False, citations=False)
    assert res.compressed_text != rows
    assert "alpha beta row 8" in res.compressed_text
    assert "alpha beta row 10" in res.compressed_text


def test_terminal_dot_line_refs_bind_or_decline_end_to_end():
    # ``L110.`` is a line request followed by sentence punctuation: the
    # token parser now accepts ``.`` before whitespace/end — the same
    # boundary the range guards already treated as valid — so it binds
    # row 110 instead of falling through to generic scoring. ``L110.x``
    # keeps the dot glued to a word, which reads as a filename-shaped
    # token (``L100.py``) rather than a line reference, so it neither
    # binds nor declines; ``L8-L10.x`` is range-shaped with an invalid
    # endpoint boundary and still declines through the range guard.
    rows = "\n".join(
        ["src/auth.py (130 matches)"]
        + [f"  {n}: alpha beta row {n} needle" for n in range(1, 131)]
    )
    for query in ("src/auth.py L110.", "src/auth.py L8-L10."):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text != rows
    res = compress_context(rows, "src/auth.py L110.", ccr=False, citations=False)
    assert "alpha beta row 110" in res.compressed_text
    assert "alpha beta row 109" not in res.compressed_text
    res = compress_context(rows, "src/auth.py L8-L10.x", ccr=False, citations=False)
    assert res.compressed_text == rows


def test_path_range_l_endpoint_binds_or_declines_end_to_end():
    # The path grammar accepts the same optional ``L`` range endpoint the
    # ``lines``/``L`` token grammars already did: ``src/auth.py:8-L10``
    # binds rows 8-10. A dangling ``-L``, a glued follower, or a decimal
    # tail still declines through the malformed-range guard.
    rows = "\n".join(
        ["src/auth.py (130 matches)"]
        + [f"  {n}: alpha beta row {n} needle" for n in range(1, 131)]
    )
    res = compress_context(rows, "src/auth.py:8-L10", ccr=False, citations=False)
    assert res.compressed_text != rows
    for n in (8, 9, 10):
        assert f"alpha beta row {n}" in res.compressed_text
    assert "alpha beta row 7" not in res.compressed_text
    assert "alpha beta row 11" not in res.compressed_text
    for query in (
        "src/auth.py:8-L",
        "src/auth.py:8-L10x",
        "src/auth.py:8-L10.5",
        "src/auth.py:8-l10",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows


def test_descending_line_ranges_preserve_input_end_to_end():
    # A descending range cannot bind any row: ``first > last`` used to be
    # silently dropped by ``add_line_ref``/the unbound scan, degrading to
    # a filename/content extract. Every spelling now declines preserve.
    rows = "\n".join(
        ["src/auth.py (130 matches)"]
        + [f"  {n}: alpha beta row {n} needle" for n in range(1, 131)]
    )
    for query in (
        "src/auth.py:8-3",
        "src/auth.py:8-L3",
        "src/auth.py lines 8-3",
        "src/auth.py lines 8 to 3",
        "src/auth.py L8-3",
        "src/auth.py L8 - 3",
        "src/auth.py L8-L3",
        "lines 8-3",
        "L8-3",
        "lines 8 to 3",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows

    # Ascending and equal-endpoint ranges still bind.
    for query in ("src/auth.py:8-10", "src/auth.py:8-8", "src/auth.py L8-L10"):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text != rows


def test_column_tail_line_refs_preserve_input_end_to_end():
    # ``path:line:col`` accepts one numeric column and nothing after
    # it: ``:101:3-5`` and ``:101:3:5`` used to bind through ``:3``
    # while ``-5``/``:5`` stayed outside the masked span as unrelated
    # digits — a confident partial extract of an ambiguous reference.
    # The malformed guard now rejects ANY range separator or second
    # colon after the column, digit follower or not — ``:101:3-``,
    # ``:101:3--5``, ``:101:3~`` and ``:101:3 to`` are the same
    # incomplete-shape class — and the same stray-tail shapes behind
    # ``..``/``~``/``to``.
    rows = "\n".join(
        ["src/auth.py (130 matches)"]
        + [f"  {n}: alpha beta row {n} needle" for n in range(1, 131)]
    )
    for query in (
        "src/auth.py:101:3-5",
        "src/auth.py:101:3:5",
        "src/auth.py:105-108:3-7",
        "src/auth.py:105-108:3:7",
        "src/auth.py:101:3 to 5",
        "src/auth.py:101:3~5",
        "src/auth.py:101:3..5",
        "src/auth.py:101:3-",
        "src/auth.py:101:3--5",
        "src/auth.py:101:3~",
        "src/auth.py:101:3 to",
        "src/auth.py:105-108:3-",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows

    # ``:column`` alone and ``range:column`` still bind their rows.
    res = compress_context(rows, "src/auth.py:101:3", ccr=False, citations=False)
    assert res.compressed_text != rows
    assert "alpha beta row 101" in res.compressed_text
    assert "alpha beta row 100" not in res.compressed_text
    res = compress_context(rows, "src/auth.py:100-105:3", ccr=False, citations=False)
    assert res.compressed_text != rows
    assert "alpha beta row 105" in res.compressed_text
    assert "alpha beta row 106" not in res.compressed_text
    # A terminal sentence dot after the column is punctuation, not a
    # range separator: ``:101:3.`` still binds its row.
    res = compress_context(rows, "src/auth.py:101:3.", ccr=False, citations=False)
    assert res.compressed_text != rows
    assert "alpha beta row 101" in res.compressed_text


def test_missing_column_after_range_preserves_input_end_to_end():
    # ``path:range:`` with no numeric column used to bind the range while
    # the dangling colon stayed behind as content: ``:3-8:``, ``:3-8::``,
    # ``:3-8:to`` and ``:3-8:-`` all extracted rows 3-8 of an ambiguous
    # reference. A colon after a bound range is only valid when digits
    # follow it, so the malformed guard now declines the whole spelling.
    rows = "\n".join(
        ["src/auth.py (130 matches)"]
        + [f"  {n}: alpha beta row {n} needle" for n in range(1, 131)]
    )
    for query in (
        "src/auth.py:3-8:",
        "src/auth.py:3-8::",
        "src/auth.py:3-8:to",
        "src/auth.py:3-8:-",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows

    # ``range:column`` and bare ``range`` still bind their rows.
    res = compress_context(rows, "src/auth.py:3-8:2", ccr=False, citations=False)
    assert res.compressed_text != rows
    assert "alpha beta row 8" in res.compressed_text
    assert "alpha beta row 9" not in res.compressed_text
    res = compress_context(rows, "src/auth.py:3-8", ccr=False, citations=False)
    assert res.compressed_text != rows
    assert "alpha beta row 8" in res.compressed_text


def test_unsupported_range_spellings_preserve_input_end_to_end():
    # ``..``/``~``/prose-``to`` read as ranges but are not separators
    # in any line-reference grammar: ``src/auth.py:100..102`` used to
    # bind ``100`` while ``102`` stayed behind as a content selector,
    # keeping the endpoints and dropping the middle row. Every grammar
    # now declines the whole spelling instead of half-binding it.
    rows = "\n".join(
        ["src/auth.py (130 matches)"]
        + [f"  {n}: alpha beta row {n} needle" for n in range(1, 131)]
    )
    for query in (
        "src/auth.py:100..102",
        "src/auth.py:100...102",
        "src/auth.py:100~102",
        "src/auth.py:100 to 102",
        "src/auth.py:100-102..200",
        "src/auth.py lines 100..102",
        "lines 100..102 of src/auth.py",
        "src/auth.py lines 100 .. 102",
        "src/auth.py lines 100~102",
        "src/auth.py L100..102",
        "L100..102 src/auth.py",
        "src/auth.py L100 .. 102",
        "src/auth.py L100~102",
        "src/auth.py L100:3..5",
        # Incomplete tails: the separator never gets its endpoint, so
        # the same unbound spelling must decline instead of keeping
        # the bare endpoint and leaving ``~``/``to`` outside the span.
        "src/auth.py:100~",
        "src/auth.py:100 to",
        "src/auth.py:100-50~200",
        "src/auth.py:100-50 to",
        "src/auth.py lines 100~",
        "src/auth.py lines 100 to",
        "src/auth.py L100~",
        "src/auth.py L100 to",
        "lines 100~ of src/auth.py",
        "L100~ src/auth.py",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows

    # Supported spellings still bind: dash ranges, ``L`` endpoints,
    # ``to`` in the word grammar, and a terminal sentence dot.
    for query in (
        "src/auth.py:100-102",
        "src/auth.py:100-L102",
        "src/auth.py lines 100-102",
        "src/auth.py lines 100 to 102",
        "src/auth.py L100-L102",
        "src/auth.py:100.",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text != rows


def test_fractional_tail_line_refs_preserve_input_end_to_end():
    # ``name:N.x``/``name:N.a``/``name:N.:``/``name:N.-`` keep the integer
    # prefix the same way ``N.5`` does: the dot and its glued follower are
    # outside the line grammar, so honoring only ``N`` emits that one row
    # and drops the rest. The ``lines`` word grammar has the same hole
    # (``lines 101.x``). A dot followed by space or end stays a valid
    # sentence-period boundary. ``L101.x`` is filename-shaped
    # (``L100.py``), which the token grammar deliberately neither binds
    # nor declines; ``L100-105.x`` still declines through the range
    # guard's endpoint boundary.
    rows = "\n".join(
        ["src/auth.py (130 matches)"]
        + [f"  {n}: alpha beta row {n} needle" for n in range(1, 131)]
    )
    for query in (
        "src/auth.py:1.x",
        "src/auth.py:1.a",
        "src/auth.py:1.:",
        "src/auth.py:1.-",
        "src/auth.py:1-5.x",
        "src/auth.py lines 101.x of src/auth.py",
        "src/auth.py lines 101.a",
        "src/auth.py lines 100-105.x",
        "src/auth.py L100-105.x",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows

    # Numeric fractions still decline, valid references still bind, a
    # terminal sentence dot remains a valid boundary, and the
    # filename-shaped ``L101.x`` neither binds nor declines.
    for query in ("src/auth.py:1.5", "src/auth.py lines 101.5", "src/auth.py L101.5"):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text == rows
    for query in (
        "src/auth.py:1", "src/auth.py lines 101", "src/auth.py L101",
        "src/auth.py:1.", "src/auth.py L101.x",
    ):
        res = compress_context(rows, query, ccr=False, citations=False)
        assert res.compressed_text != rows


def test_pruned_query_preserves_line_reference_spellings():
    # ``_prune_query`` used to rewrite a >``_QUERY_TERM_CAP`` query into
    # space-joined terms, destroying ``path:line`` structure before the
    # adapter's caps and fail-open guards could see it: 24 requested rows
    # degraded to the orientation sample, 129 references bypassed the
    # too-many cap, and one unmatched reference inside a long query lost
    # its fail-open. The spellings now survive pruning verbatim, so the
    # adapter behaves exactly as it does for the same references in a
    # short query.
    rows = "\n".join(
        ["src/auth.py (130 matches)"]
        + [f"  L{n}: alpha beta gamma delta value {n}" for n in range(1, 131)]
    )

    # Every explicitly requested row survives a 24-reference query.
    res = compress_context(
        rows, " ".join(f"src/auth.py:{n}" for n in range(1, 25)),
        ccr=False, citations=False)
    assert res.compressed_text != rows
    for n in range(1, 25):
        assert f"L{n}: alpha beta" in res.compressed_text
    assert "L25:" not in res.compressed_text

    # The same 24 references in compact comma-separated form — no
    # whitespace inside the list — bind the same rows: separator
    # normalization splits the list for the adapter while the carried
    # spelling stays whole.
    res = compress_context(
        rows, ",".join(f"src/auth.py:{n}" for n in range(1, 25)),
        ccr=False, citations=False)
    assert res.compressed_text != rows
    for n in range(1, 25):
        assert f"L{n}: alpha beta" in res.compressed_text
    assert "L25:" not in res.compressed_text

    # 129 distinct references engage the too-many fail-open instead of
    # bypassing it through the pruned terms.
    res = compress_context(
        rows, " ".join(f"src/auth.py:{n}" for n in range(1, 130)),
        ccr=False, citations=False)
    assert res.compressed_text == rows

    # One unmatched reference inside a naturally long query fails open
    # exactly like the same reference in a short query.
    filler = " ".join(f"w{i}x" for i in range(24))
    for ref in ("src/auth.py:999", "src/missing.py:25"):
        res = compress_context(rows, f"{filler} {ref}", ccr=False, citations=False)
        assert res.compressed_text == rows
