"""E5: pytest / jest / go test / cargo test output keeps failures + summary."""
import re

from tameru.agent_formats import detect_test_runner, preprocess_test_output
from tameru.compress_context import (
    _strip_artifact_noise,
    compress_context,
    preprocess_test_runner,
)


def _pytest(n_pass: int = 300, verbose: bool = False) -> str:
    head = [
        "============================= test session starts ==============================",
        "platform linux -- Python 3.11.15, pytest-9.1.1, pluggy-1.6.0",
        "rootdir: /work/proj",
        f"collected {n_pass + 2} items",
        "",
    ]
    if verbose:
        body = [f"tests/test_mod.py::test_case_{i} PASSED{' ' * 20}[{i % 100:3d}%]" for i in range(n_pass)]
        body.insert(40, "tests/test_mod.py::test_broken FAILED                          [ 13%]")
    else:
        body = [f"tests/test_mod_{k}.py " + "." * 50 for k in range(n_pass // 50)]
        body.append("tests/test_mod_x.py .F.F" + "." * 20 + "  [100%]")
    tail = [
        "",
        "=================================== FAILURES ===================================",
        "________________________________ test_broken ________________________________",
        "",
        ">   def test_broken(): assert compute(41) == 42",
        "E   assert 41 == 42",
        "E    +  where 41 = compute(41)",
        "",
        "tests/test_mod_x.py:9: AssertionError",
        "________________________________ test_other _________________________________",
        "",
        "E   KeyError: 'session_token_77'",
        "",
        "tests/test_mod_x.py:21: KeyError",
        "=============================== warnings summary ===============================",
        "tests/test_mod_0.py::test_deprecated",
        "  /work/proj/tests/test_mod_0.py:3: DeprecationWarning: old api",
        "",
        "-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html",
        "=========================== short test summary info ============================",
        "FAILED tests/test_mod_x.py::test_broken - assert 41 == 42",
        "FAILED tests/test_mod_x.py::test_other - KeyError: 'session_token_77'",
        f"=================== 2 failed, {n_pass} passed, 1 warning in 3.21s ====================",
    ]
    return "\n".join(head + body + tail)


JEST = "\n".join(
    [f"PASS src/suite_{i}.test.js\n  ✓ case a of suite {i} (2 ms)\n  ✓ case b of suite {i} (1 ms)" for i in range(60)]
    + [
        "FAIL src/billing.test.js",
        "  ● invoices › rounds half up",
        "",
        "    expect(received).toBe(expected) // Object.is equality",
        "",
        "    Expected: 10.13",
        "    Received: 10.12",
        "",
        "      14 |   expect(round(10.125)).toBe(10.13);",
        "",
        "      at Object.<anonymous> (src/billing.test.js:14:29)",
        "",
        "  ● Console",
        "",
        "    console.log",
        "      noisy debug output",
        "",
        "PASS src/last.test.js",
        "",
        "Test Suites: 1 failed, 61 passed, 62 total",
        "Tests:       1 failed, 120 passed, 121 total",
        "Snapshots:   0 total",
        "Time:        4.2 s",
        "Ran all test suites.",
    ]
)

GO = "\n".join(
    ["=== RUN   TestAlpha", "    a_test.go:3: fine", "--- PASS: TestAlpha (0.00s)"]
    + [
        line
        for i in range(120)
        for line in (
            f"=== RUN   TestCase{i}",
            f"    case_test.go:{i}: log line {i}",
            f"--- PASS: TestCase{i} (0.00s)",
        )
    ]
    + [
        "=== RUN   TestBad",
        "    a_test.go:4: want 1 got 2",
        "--- FAIL: TestBad (0.00s)",
        "=== RUN   TestSub",
        "=== RUN   TestSub/a",
        "--- PASS: TestSub (0.00s)",
        "    --- PASS: TestSub/a (0.00s)",
        "FAIL",
        "FAIL\texample.com/ex\t0.012s",
        "ok  \texample.com/other\t0.004s",
        "FAIL",
    ]
)

CARGO = "\n".join(
    [
        "   Compiling ex v0.1.0 (/work/ex)",
        "    Finished `test` profile [unoptimized + debuginfo] target(s) in 5.92s",
        "     Running unittests src/lib.rs (target/debug/deps/ex-1d5eddbe27cf7782)",
        "",
        "running 152 tests",
    ]
    + [f"test tests::ok_{i} ... ok" for i in range(150)]
    + [
        "test tests::bad_one ... FAILED",
        "test tests::skipped ... ignored",
        "",
        "failures:",
        "",
        "---- tests::bad_one stdout ----",
        "",
        "thread 'tests::bad_one' panicked at src/lib.rs:5:28:",
        "assertion `left == right` failed: numbers differ",
        "  left: 1",
        " right: 2",
        "",
        "",
        "failures:",
        "    tests::bad_one",
        "",
        "test result: FAILED. 150 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s",
    ]
)


def test_runner_detection():
    assert detect_test_runner(_pytest()) == "pytest"
    assert detect_test_runner(JEST) == "jest"
    assert detect_test_runner(GO) == "go"
    assert detect_test_runner(CARGO) == "cargo"
    assert detect_test_runner("just some\nplain log lines\n") is None
    assert detect_test_runner("Test Files  1 passed (1)\nTests  5 passed (5)") is None


def test_pytest_keeps_failures_short_summary_and_final_line():
    for verbose in (False, True):
        text = _pytest(verbose=verbose)
        out = preprocess_test_output(text, "")
        assert out is not None and len(out) < len(text) / 2
        assert "= FAILURES =" in out
        assert "E   assert 41 == 42" in out
        assert "KeyError: 'session_token_77'" in out
        assert "short test summary info" in out
        assert "FAILED tests/test_mod_x.py::test_other - KeyError: 'session_token_77'" in out
        assert out.rstrip().endswith("2 failed, 300 passed, 1 warning in 3.21s ====================")
        assert "DeprecationWarning" not in out and "platform linux" not in out
        assert re.search(r"\[… \d+ passing tests? omitted …\]", out)


def test_pytest_passing_count_in_marker_matches():
    out = preprocess_test_output(_pytest(n_pass=300, verbose=True), "")
    counts = [int(n) for n in re.findall(r"\[… (\d+) passing tests? omitted …\]", out)]
    assert sum(counts) == 300  # the failing verbose line is kept, not counted


def test_pytest_all_passing_reduces_to_the_summary():
    text = "\n".join(
        ["=" * 30 + " test session starts " + "=" * 30, "collected 200 items", ""]
        + ["tests/test_a.py " + "." * 50] * 4
        + ["", "=" * 20 + " 200 passed in 1.10s " + "=" * 20]
    )
    out = preprocess_test_output(text, "")
    assert out.rstrip().endswith("200 passed in 1.10s " + "=" * 20)
    assert "[… 200 passing tests omitted …]" in out


def test_quiet_pytest_summary_line_is_kept():
    text = "\n".join(["." * 60] * 3 + ["tests/t.py ....."] * 5 + ["2 passed in 0.10s"])
    # round 5: quiet pytest (summary + progress lines) is recognised
    out = preprocess_test_output(text, "")
    assert out is not None and "2 passed in 0.10s" in out


def test_jest_keeps_failure_blocks_and_summary():
    out = preprocess_test_output(JEST, "")
    assert out is not None and len(out) < len(JEST) / 2
    assert "● invoices › rounds half up" in out
    assert "Expected: 10.13" in out and "Received: 10.12" in out
    assert "FAIL src/billing.test.js" in out
    assert "Test Suites: 1 failed, 61 passed, 62 total" in out
    assert "Tests:       1 failed, 120 passed, 121 total" in out
    assert "PASS src/suite_3.test.js" not in out
    assert "noisy debug output" not in out
    assert re.search(r"\[… 120 passing tests omitted …\]", out)


def test_go_keeps_fail_blocks_and_package_lines():
    out = preprocess_test_output(GO, "")
    assert out is not None and len(out) < len(GO) / 3
    assert "--- FAIL: TestBad (0.00s)" in out
    assert "    a_test.go:4: want 1 got 2" in out
    assert "FAIL\texample.com/ex\t0.012s" in out
    assert "ok  \texample.com/other\t0.004s" in out
    assert "=== RUN" not in out and "--- PASS" not in out and "log line 7" not in out
    counts = [int(n) for n in re.findall(r"\[… (\d+) passing tests? omitted …\]", out)]
    assert sum(counts) == 1 + 120 + 1 + 1  # TestAlpha, 120 cases, TestSub and TestSub/a


def test_cargo_keeps_failure_blocks_failures_list_and_result():
    out = preprocess_test_output(CARGO, "")
    assert out is not None and len(out) < len(CARGO) / 2
    assert "---- tests::bad_one stdout ----" in out
    assert "assertion `left == right` failed: numbers differ" in out
    assert "failures:\n    tests::bad_one" in out
    assert "test tests::bad_one ... FAILED" in out
    assert "test result: FAILED. 150 passed; 1 failed" in out
    assert "tests::ok_17 ... ok" not in out
    assert "[… 150 passing tests omitted …]" in out


def test_repeating_a_cargo_extract_preserves_its_exact_bytes():
    query = "why did bad_one fail?"
    first = compress_context(CARGO, query, ccr=False, citations=False)
    assert len(first.compressed_text) < len(CARGO)
    assert "assertion `left == right` failed: numbers differ" in first.compressed_text
    second = compress_context(first.compressed_text, query, ccr=False, citations=False)
    # Marker-only lines emitted by the engine are treated as artifact noise on
    # re-input and dropped before scoring; every distinct content line must
    # survive, though dedup may collapse an exact duplicate.
    expected = set(_strip_artifact_noise(first.compressed_text).split("\n"))
    assert expected <= set(second.compressed_text.split("\n"))


def test_standalone_elision_is_preserved_but_inline_mentions_are_not_a_guard():
    for marker in ("[…]", "[… 150 passing tests omitted …]"):
        source = "A retained line\r\n" + marker + "\r\nERROR checkout_failed\r\n"
        result = compress_context(source, "checkout_failed", ccr=False, citations=False)
        assert result.compressed_text == source
        assert result.policy_name == "local-noop-recursion"
    source = "The literal […] appears inside this sentence.\nERROR checkout_failed"
    result = compress_context(source, "checkout_failed", ccr=False, citations=False)
    assert result.policy_name != "local-noop-recursion"


def test_query_naming_a_passing_test_keeps_its_line():
    out = preprocess_test_output(CARGO, "did ok_77 pass?")
    assert "test tests::ok_77 ... ok" in out
    assert "tests::ok_78 ... ok" not in out


def test_gap_marker_replaces_the_count_marker():
    out = preprocess_test_output(CARGO, "", gap_marker=lambda o, t: f"<<gap {o}>>")
    assert "<<gap" in out and "passing tests" not in out


def test_vitest_legacy_path_still_works():
    text = "\n".join(
        ["✓ src/a.test.ts (3 tests) 4ms"] * 20 + ["Tests  60 passed (60)", "Test Files  20 passed (20)"]
    )
    out = preprocess_test_runner(text, "")
    assert "Tests  60 passed (60)" in out and "✓ src/a.test.ts" not in out


def test_through_compress_context_with_hint_and_detection():
    for text in (_pytest(), JEST, GO, CARGO):
        for hint in (None, "test"):
            result = compress_context(
                text, "why did the test fail?", ccr=False, citations=False, content_hint=hint
            )
            assert len(result.compressed_text) < len(text) * 0.6
            assert result.receipt["content_hint"] == hint
    result = compress_context(
        CARGO, "why did bad_one fail?", ccr=False, citations=False, content_hint="test"
    )
    assert "numbers differ" in result.compressed_text
    assert "test result: FAILED" in result.compressed_text


def test_reduced_jest_run_keeps_failing_test_names_through_scoring():
    """Block scoring must not drop the failing test's file/name lines that the
    reduction kept ("which tests failed?" used to lose 9 of 12 names)."""
    from tameru.compress_context import compress_context

    text = "".join(f"PASS src/c{i}.test.js (1.{i % 9} s)\n" for i in range(120))
    for i in range(12):
        text += (
            f"FAIL src/f{i}.test.js\n  ● Suite {i} › does thing {i}\n\n"
            f"    expect(received).toBe(expected)\n\n    Expected: {i}\n"
            f"    Received: {i + 1}\n\n      at Object.<anonymous> (src/f{i}.test.js:11:20)\n\n"
        )
    text += "Test Suites: 12 failed, 120 passed, 132 total\nTests:       12 failed, 480 passed, 492 total\n"
    for query in ("which tests failed?", "continue"):
        out = compress_context(text, query, ccr=False, citations=False).compressed_text
        assert len(out) < len(text)
        for i in range(12):
            assert f"does thing {i}" in out and f"f{i}.test.js" in out


# --- QA pass (1.4.0): errors around / inside a run are never reduced away ---


def test_pytest_equals_rule_in_captured_output_does_not_end_the_failure_section():
    text = "\n".join(
        [
            "=" * 25 + " test session starts " + "=" * 25,
            "collected 30 items",
            "",
            "tests/test_a.py " + "." * 28 + "FF [100%]",
            "",
            "=" * 33 + " FAILURES " + "=" * 33,
            "_" * 20 + " test_one " + "_" * 20,
            "E   AssertionError: first failure",
            "------------------------------ Captured stdout call ------------------------------",
            "===== Report =====",
            "_" * 20 + " test_two " + "_" * 20,
            "E   ValueError: second failure body",
            "tests/test_a.py:30: ValueError",
            "=" * 20 + " short test summary info " + "=" * 20,
            "FAILED tests/test_a.py::test_one - AssertionError",
            "FAILED tests/test_a.py::test_two - ValueError",
            "=" * 20 + " 2 failed, 28 passed in 1.23s " + "=" * 20,
        ]
    )
    out = preprocess_test_output(text, "")
    assert out is not None
    assert "===== Report =====" in out
    assert "E   ValueError: second failure body" in out
    assert "tests/test_a.py:30: ValueError" in out


def test_pytest_captured_warning_and_timing_banners_do_not_drop_failures():
    """Captured output banners mentioning 'warning(s)' or 'in <N>s' inside
    === FAILURES === must not flip section='drop' and lose later tracebacks."""
    banners = [
        "=== Warning: cache mismatch ===",
        "===== 3 warnings detected =====",
        "=== Done in 1.2s ===",
        "=== Retried step in 0.05s (ok) ===",
        "=== no tests ran: skipped by flag ===",
    ]
    for banner in banners:
        text = "\n".join(
            [
                "=" * 25 + " test session starts " + "=" * 25,
                "collected 30 items",
                "",
                "tests/test_a.py " + "." * 28 + "FF [100%]",
                "",
                "=" * 33 + " FAILURES " + "=" * 33,
                "_" * 20 + " test_one " + "_" * 20,
                "    def test_one():",
                ">       assert actual == expected",
                "E       assert 1 == 2",
                "tests/test_a.py:10: AssertionError",
                "----------------------------- Captured stdout call -----------------------------",
                banner,
                "_" * 20 + " test_two " + "_" * 20,
                "    def test_two():",
                "        x = compute_value()",
                ">       assert x == 42",
                "E       assert 41 == 42",
                "tests/test_a.py:30: AssertionError",
                "=" * 20 + " short test summary info " + "=" * 20,
                "FAILED tests/test_a.py::test_one - assert 1 == 2",
                "FAILED tests/test_a.py::test_two - assert 41 == 42",
                "=" * 20 + " 2 failed, 28 passed in 1.23s " + "=" * 20,
            ]
        )
        out = preprocess_test_output(text, "")
        assert out is not None, banner
        assert banner in out, banner
        assert "test_two" in out, banner
        assert "def test_two():" in out, banner
        assert "x = compute_value()" in out, banner
        assert ">       assert x == 42" in out, banner
        assert "E       assert 41 == 42" in out, banner
        assert "tests/test_a.py:30: AssertionError" in out, banner


def test_pytest_real_post_failure_sections_still_drop_noise():
    """Real pytest section headers after FAILURES still end the kept section."""
    text = "\n".join(
        [
            "=" * 25 + " test session starts " + "=" * 25,
            "collected 30 items",
            "",
            "tests/test_a.py " + "." * 29 + "F [100%]",
            "",
            "=" * 33 + " FAILURES " + "=" * 33,
            "_" * 20 + " test_one " + "_" * 20,
            "E       assert 1 == 2",
            "tests/test_a.py:10: AssertionError",
            "=" * 22 + " warnings summary (final) " + "=" * 22,
            "tests/test_a.py::test_ok",
            "  /work/tests/test_a.py:5: DeprecationWarning: old api",
            "=" * 25 + " slowest 10 durations " + "=" * 25,
            "0.42s call     tests/test_a.py::test_ok",
            "=" * 20 + " short test summary info " + "=" * 20,
            "FAILED tests/test_a.py::test_one - assert 1 == 2",
            "=" * 20 + " 1 failed, 29 passed, 1 warning in 1.23s " + "=" * 20,
        ]
    )
    out = preprocess_test_output(text, "")
    assert out is not None
    assert "E       assert 1 == 2" in out
    assert "DeprecationWarning" not in out
    assert "0.42s call" not in out
    assert "FAILED tests/test_a.py::test_one - assert 1 == 2" in out


def test_errors_printed_around_a_run_survive():
    """``make test`` / ``tox`` / a compiler wrap the runner and say why it failed."""
    pytest_run = [
        "=" * 25 + " test session starts " + "=" * 25,
        "collected 12 items",
        "",
        "tests/test_a.py " + "." * 12 + " [100%]",
        "",
        "=" * 25 + " 12 passed in 0.80s " + "=" * 25,
    ]
    text = "\n".join(
        ["$ make test", "foo.c:3: error: expected ';' before '}' token"]
        + pytest_run
        + ["make: *** [Makefile:12: test] Error 1", "ERROR: py311: commands failed"]
    )
    out = preprocess_test_output(text, "")
    assert out is not None
    for line in (
        "foo.c:3: error: expected ';' before '}' token",
        "make: *** [Makefile:12: test] Error 1",
        "ERROR: py311: commands failed",
    ):
        assert line in out
    assert "collected 12 items" not in out

    cargo = "\n".join(
        [
            "   Compiling a v0.1.0",
            "error[E0432]: unresolved import `x`",
            " --> src/main.rs:1:5",
            "",
            "error: could not compile `a` (bin \"a\") due to 1 previous error",
            "     Running unittests src/lib.rs",
            "running 2 tests",
            "test a ... ok",
            "test b ... ok",
            "test result: ok. 2 passed; 0 failed; 0 ignored; finished in 0.00s",
            "error: test failed, to rerun pass `--lib`",
        ]
    )
    out = preprocess_test_output(cargo, "")
    assert out is not None
    assert "error[E0432]: unresolved import `x`" in out and " --> src/main.rs:1:5" in out
    assert "could not compile `a`" in out and "error: test failed, to rerun" in out
    assert "Compiling a" not in out

    jest = JEST + "\nnpm ERR! Test failed.  See above for more details.\n"
    out = preprocess_test_output(jest, "")
    assert out is not None and "npm ERR! Test failed." in out
    assert "noisy debug output" not in out and "PASS src/suite_3.test.js" not in out


def test_cargo_without_running_banner_keeps_complete_failure_evidence():
    from tameru.compress_context import compress_context
    from tameru.format_adapters import detect_format

    source = "\n".join(line for line in CARGO.splitlines()
                       if not line.startswith("running "))
    assert detect_test_runner(source) == "cargo"
    assert detect_format(source) == "test_output"
    result = compress_context(source, "which test failed", ccr=False, citations=False)
    assert "thread 'tests::bad_one' panicked at src/lib.rs:5:28:" in result.compressed_text
    assert "assertion `left == right` failed: numbers differ" in result.compressed_text
    assert "  left: 1\n right: 2" in result.compressed_text
    assert "tests::ok_17 ... ok" not in result.compressed_text
    assert result.receipt["adapter"]["name"] == "test_output"


def test_cargo_summary_without_banner_or_test_rows_does_not_claim_the_format():
    assert detect_test_runner("test result: FAILED. 2 passed; 1 failed; 0 ignored") != "cargo"


def test_failure_evidence_is_not_folded_after_runner_selection():
    from tameru.compress_context import compress_context

    evidence = "F" * 64
    source = CARGO.replace("  left: 1", evidence + "\n  left: 1")
    reduced = preprocess_test_output(source, "which test failed")
    assert evidence in reduced
    result = compress_context(source, "which test failed", ccr=False, citations=False)
    assert evidence in result.compressed_text
    assert "src/lib.rs:5:28" in result.compressed_text


# Captured from `go test -v` (go 1.27) and shortened: three tests using t.Parallel(),
# one of which logs its failure before the others finish.
GO_PARALLEL = "\n".join(
    [
        "=== RUN   TestFetchOrders",
        "=== PAUSE TestFetchOrders",
        "=== RUN   TestFetchUsers",
        "=== PAUSE TestFetchUsers",
        "=== RUN   TestFetchItems",
        "=== PAUSE TestFetchItems",
        "=== CONT  TestFetchOrders",
        "=== CONT  TestFetchItems",
        "=== NAME  TestFetchOrders",
        "    client_test.go:3: GET /orders: got status 502, want 200",
        "=== CONT  TestFetchUsers",
        "=== NAME  TestFetchUsers",
        "    client_test.go:4: users fetched",
        "--- PASS: TestFetchUsers (0.02s)",
        "=== NAME  TestFetchItems",
        "    client_test.go:5: items fetched",
        "--- PASS: TestFetchItems (0.03s)",
        "--- FAIL: TestFetchOrders (0.08s)",
        "FAIL",
        "FAIL\texample.com/shop/client\t0.260s",
        "FAIL",
    ]
)

# Captured from `go test -v` (go 1.27): a table-driven test with one failing subtest,
# followed by a passing test that logs.
GO_SUBTEST = "\n".join(
    [
        "=== RUN   TestParseAmount",
        "=== RUN   TestParseAmount/plain",
        "=== RUN   TestParseAmount/with_comma",
        '    money_test.go:8: parse("1,200") = -1, want 1200',
        "--- FAIL: TestParseAmount (0.00s)",
        "    --- PASS: TestParseAmount/plain (0.00s)",
        "    --- FAIL: TestParseAmount/with_comma (0.00s)",
        "=== RUN   TestFormatAmount",
        "    money_test.go:12: formatted 1200 as 1,200",
        "--- PASS: TestFormatAmount (0.00s)",
        "=== RUN   TestRound",
        "--- PASS: TestRound (0.00s)",
        "FAIL",
        "FAIL\texample.com/shop/money\t0.213s",
        "FAIL",
    ]
)

# Captured from `cargo test -- --nocapture` (cargo 1.9x) and shortened. With
# --nocapture the panic report is printed live, between the test rows, and the
# `failures:` section lists only the test names.
CARGO_NOCAPTURE = "\n".join(
    [
        "   Compiling demo v0.1.0 (/work/rs)",
        "    Finished `test` profile [unoptimized + debuginfo] target(s) in 2.21s",
        "     Running unittests src/lib.rs (target/debug/deps/demo-8326a0c2f4f6dd2c)",
        "",
        "running 31 tests",
    ]
    + [f"test tests::ok_{i} ... ok" for i in range(1, 16)]
    + [
        "",
        "thread 'tests::parses_header' (20672957) panicked at src/lib.rs:33:30:",
        "assertion `left == right` failed: header length mismatch",
        "  left: 17",
        " right: 16",
        "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace",
    ]
    + [f"test tests::ok_{i} ... ok" for i in range(16, 31)]
    + [
        "test tests::parses_header ... FAILED",
        "",
        "failures:",
        "",
        "failures:",
        "    tests::parses_header",
        "",
        "test result: FAILED. 30 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
        "",
        "error: test failed, to rerun pass `--lib`",
    ]
)

# Captured from `cargo test` (cargo 1.9x) and shortened: the unit tests pass,
# then the integration test binary aborts.
CARGO_ABORT = "\n".join(
    [
        "   Compiling demo v0.1.0 (/work/rs2)",
        "    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.13s",
        "     Running unittests src/lib.rs (target/debug/deps/demo-8326a0c2f4f6dd2c)",
        "",
        "running 40 tests",
    ]
    + [f"test tests::ok_{i} ... ok" for i in range(1, 41)]
    + [
        "",
        "test result: ok. 40 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
        "",
        "     Running tests/it.rs (target/debug/deps/it-fc3e94bc8badf938)",
        "",
        "running 2 tests",
        "error: test failed, to rerun pass `--test it`",
        "",
        "Caused by:",
        "  process didn't exit successfully: `/work/rs2/target/debug/deps/it-fc3e94bc8badf938` (signal: 6, SIGABRT: process abort signal)",
    ]
)


def test_go_parallel_failure_log_survives_another_tests_pass():
    out = preprocess_test_output(GO_PARALLEL, "")
    assert out is not None
    assert "    client_test.go:3: GET /orders: got status 502, want 200" in out
    assert "--- FAIL: TestFetchOrders (0.08s)" in out
    assert "users fetched" not in out and "items fetched" not in out
    counts = [int(n) for n in re.findall(r"\[… (\d+) passing tests? omitted …\]", out)]
    assert sum(counts) == 2  # TestFetchUsers and TestFetchItems


def test_go_failed_subtest_survives_a_later_passing_test():
    out = preprocess_test_output(GO_SUBTEST, "")
    assert out is not None
    assert '    money_test.go:8: parse("1,200") = -1, want 1200' in out
    assert "--- FAIL: TestParseAmount (0.00s)" in out
    assert "    --- FAIL: TestParseAmount/with_comma (0.00s)" in out
    assert "formatted 1200" not in out
    counts = [int(n) for n in re.findall(r"\[… (\d+) passing tests? omitted …\]", out)]
    assert sum(counts) == 3  # TestParseAmount/plain, TestFormatAmount, TestRound


def test_cargo_nocapture_keeps_the_live_panic_report():
    out = preprocess_test_output(CARGO_NOCAPTURE, "")
    assert out is not None and len(out) < len(CARGO_NOCAPTURE) / 2
    assert "thread 'tests::parses_header' (20672957) panicked at src/lib.rs:33:30:" in out
    assert "assertion `left == right` failed: header length mismatch" in out
    assert "  left: 17\n right: 16" in out
    assert "test tests::parses_header ... FAILED" in out
    assert "tests::ok_17 ... ok" not in out
    counts = [int(n) for n in re.findall(r"\[… (\d+) passing tests? omitted …\]", out)]
    assert sum(counts) == 30
    result = compress_context(CARGO_NOCAPTURE, "why did the test fail?", ccr=False, citations=False)
    assert "header length mismatch" in result.compressed_text
    assert "  left: 17\n right: 16" in result.compressed_text


def test_cargo_keeps_the_cause_of_a_crashed_test_binary():
    out = preprocess_test_output(CARGO_ABORT, "")
    assert out is not None
    assert "error: test failed, to rerun pass `--test it`" in out
    assert "Caused by:" in out
    assert "(signal: 6, SIGABRT: process abort signal)" in out
    assert "tests::ok_17 ... ok" not in out


def _terraform_plan(n_subnets: int = 20) -> str:
    lines = ["Terraform will perform the following actions:", ""]
    for i in range(1, n_subnets + 1):
        lines += [
            f"  # aws_subnet.private_{i} will be created",
            f'  + resource "aws_subnet" "private_{i}" {{',
            f'      + cidr_block = "10.0.{i}.0/24"',
            "    }",
            "",
        ]
    lines.append(f"Plan: {n_subnets} to add, 0 to change, 0 to destroy.")
    return "\n".join(lines)


def _kubectl_pods(n_workers: int = 24) -> str:
    lines = ["NAME                          READY   STATUS    RESTARTS   AGE"]
    for i in range(1, n_workers + 1):
        name = "checkout-api-abc" if i == 7 else f"worker-{i}-xyz"
        lines.append(f"{name:<30}1/1     Running   0          5d")
    lines.append("payments-bad-1                0/1     CrashLoopBackOff   5   1d")
    return "\n".join(lines)


def test_selectivity_cap_is_evaluated_per_selector_terraform_plan():
    text = _terraform_plan(20)
    assert detect_test_runner(text) == "terraform_plan"
    query = "what is the cidr_block for private_4?"
    out = preprocess_test_output(text, query)
    assert out is not None
    assert "private_4" in out
    assert "private_5" not in out
    assert '10.0.5.0/24' not in out
    result = compress_context(text, query, ccr=False, citations=False)
    assert "private_4" in result.compressed_text


def test_selectivity_cap_is_evaluated_per_selector_kubectl_pods():
    text = _kubectl_pods(24)
    assert detect_test_runner(text) == "kubectl_pods"
    query = "which Running pod is checkout?"
    out = preprocess_test_output(text, query)
    assert out is not None
    assert "checkout-api-abc" in out
    assert "worker-2-xyz" not in out
    assert "payments-bad-1" in out
    result = compress_context(text, query, ccr=False, citations=False)
    assert "checkout-api-abc" in result.compressed_text


def test_selectivity_cap_is_evaluated_per_selector_rust_build():
    lines = ["   Compiling demo v0.1.0 (/work/demo)"]
    for i in range(1, 26):
        mod = "parser" if i == 11 else f"mod_{i}"
        lines += [
            f"warning: unused variable `x_{i}` in {mod}",
            f" --> src/{mod}.rs:{i}:9",
        ]
    lines.append("warning: `demo` (lib) generated 25 warnings")
    lines.append("    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.20s")
    text = "\n".join(lines)
    assert detect_test_runner(text) == "rust_build"
    out = preprocess_test_output(text, "what warning is in parser?")
    assert out is not None
    assert "in parser" in out
    assert "src/parser.rs:11:9" in out
    assert "in mod_1\n" not in out


def test_selectivity_cap_still_ignores_when_all_selectors_are_saturated():
    pods = _kubectl_pods(24)
    out = preprocess_test_output(pods, "which Running pods?")
    assert out is not None
    assert "worker-2-xyz" not in out
    assert "checkout-api-abc" not in out
    assert "payments-bad-1" in out


def test_selectivity_cap_keeps_multiple_selective_selectors():
    cargo_20 = "\n".join(
        ["running 20 tests"]
        + [f"test tests::ok_{i} ... ok" for i in range(1, 21)]
        + ["test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s"]
    )
    out = preprocess_test_output(cargo_20, "did ok_1 ok_2 ok_3 ok_4 ok_5 pass?")
    assert out is not None
    for i in range(1, 6):
        assert f"test tests::ok_{i} ... ok" in out
    assert "test tests::ok_6 ... ok" not in out


def test_selectivity_cap_per_selector_with_non_ascii_selector():
    lines = ["Terraform will perform the following actions:", ""]
    for i in range(1, 21):
        name = "café_4" if i == 4 else f"private_{i}"
        lines += [
            f"  # aws_subnet.{name} will be created",
            f'  + resource "aws_subnet" "{name}" {{',
            f'      + cidr_block = "10.0.{i}.0/24"',
            "    }",
            "",
        ]
    lines.append("Plan: 20 to add, 0 to change, 0 to destroy.")
    text = "\n".join(lines)
    out = preprocess_test_output(text, "what is the cidr_block for café_4?")
    assert out is not None
    assert "café_4" in out
    assert "private_5" not in out
    assert "10.0.5.0/24" not in out
