"""1.4.1: grep output under a caller's (long) gap marker, and command-line options in the query."""
from tameru.agent_formats import adapt_grep_lines
from tameru.compress_context import InliningGapMarker, compress_context
from tameru.format_adapters import _query_selectors

HOST_MARKER = "\u27eaHOST-CONTEXT-COMPRESSION: {0:,} of {1:,} chars omitted here by the host's context compressor.\u27eb"


def host_marker(omitted: int, total: int) -> str:
    return HOST_MARKER.format(omitted, total)


def _grep_text() -> str:
    uses = [
        "raise StockConflict(sku)",
        "except StockConflict as exc:",
        "from shop.errors import StockConflict",
        "with pytest.raises(StockConflict):",
    ]
    rows = []
    for f in range(12):
        for j in range(5):
            rows.append(f"src/pkg{f:02d}/mod.py:{10 + j}:    {uses[(f + j) % 4]}")
    rows.insert(30, "src/errors.py:12:class StockConflict(RuntimeError):")
    return "\n".join(rows) + "\n"


def test_cli_flags_are_not_query_selectors():
    selectors = _query_selectors("rg -n StockConflict src")
    assert "-n" not in selectors and "stockconflict" in selectors
    assert "--stat" not in _query_selectors("git log --stat ORD-1234")
    assert "ord-1234" in _query_selectors("git log --stat ORD-1234")


def test_flag_in_query_no_longer_hides_the_searched_name():
    text = _grep_text()
    res = adapt_grep_lines(text, "terminal rg -n StockConflict src where is StockConflict defined?")
    assert res is not None and res.hit
    assert "class StockConflict(RuntimeError):" in res.text
    assert res.kept_records < res.total_records


def test_fully_omitted_files_share_one_host_marker():
    text = _grep_text()
    res = adapt_grep_lines(text, "where is StockConflict defined?", gap_marker=host_marker)
    assert res is not None
    body = res.text
    # every file keeps its header line (where the name is used, and how often)
    for f in range(12):
        assert f"src/pkg{f:02d}/mod.py  (5 matches)" in body
    assert "src/errors.py  (1 match)" in body
    assert "L12: class StockConflict(RuntimeError):" in body
    per_file = adapt_grep_lines(text, "where is StockConflict defined?")
    # the default marker keeps one per file (unchanged); the host marker is shared per run
    assert per_file.text.count("[…") > body.count("HOST-CONTEXT-COMPRESSION")
    assert body.count("HOST-CONTEXT-COMPRESSION") <= 4


def test_inlining_marker_inlines_a_short_grep_run():
    text = "\n".join(f"a.py:{i}:    use Needle{i}" if i != 3 else "a.py:3:Needle zz" for i in range(1, 8)) + "\n"
    long_marker = InliningGapMarker(lambda o, t: "#" * 200)
    res = adapt_grep_lines(text, "zz", gap_marker=long_marker)
    assert res is not None
    # the omitted runs are shorter than the marker, so they are inlined: nothing is lost
    assert "#" * 200 not in res.text
    assert res.kept_records == res.total_records


def test_grouped_cross_file_omission_inlines_short_no_hit_groups():
    """A no-hit grouped file whose rows are shorter than the omission marker
    stays inline instead of being aggregated into the cross-file summary."""
    lines = []
    for i in range(20):
        hit = i % 2 == 0
        path = f"src/handler{i}.py" if hit else f"src/routine{i}.py"
        lines.append(f"{path}  (1 match)")
        lines.append(f"  L1: {'handler42 needle' if hit else 'routine step'}")
    text = "\n".join(lines)
    marker = InliningGapMarker(lambda o, t: "#" * 200)
    res = adapt_grep_lines(text, "handler42", gap_marker=marker)
    assert res is not None
    assert res.text.count("handler42 needle") == 10
    assert res.text.count("routine step") == 10
    assert "#" * 200 not in res.text


def test_cross_file_run_inlining_decides_at_run_granularity():
    """Twenty consecutive no-hit groups share ONE omission marker; the
    inlining check compares that shared marker against the whole run's
    verbatim text — per-file checks would inline every tiny group and lose
    the compression the shared marker exists for."""
    lines = ["src/handler42.py  (1 match)", "  L1: handler42 needle"]
    for i in range(20):
        lines.append(f"src/routine{i}.py  (1 match)")
        lines.append("  L1: routine step")
    text = "\n".join(lines)
    marker = InliningGapMarker(lambda o, t: "#" * 70)
    res = adapt_grep_lines(text, "handler42", gap_marker=marker)
    assert res is not None
    assert len(res.text) < len(text)
    assert "src/handler42.py  (1 match)\n  L1: handler42 needle" in res.text
    assert "routine step" not in res.text
    assert "#" * 70 in res.text


def test_compress_context_grep_with_host_marker_keeps_the_definition():
    text = _grep_text()
    res = compress_context(
        text, ["terminal", "rg -n StockConflict src", "where is StockConflict defined?"],
        ccr=False, citations=False, content_hint="grep", gap_marker=host_marker,
    )
    assert not res.fail_open
    assert "class StockConflict(RuntimeError):" in res.compressed_text
    assert len(res.compressed_text) < 0.6 * len(text)


def test_alternating_short_misses_collapse_to_one_summary_marker():
    """Interleaved short no-hit files make per-run markers cost more than the
    rows they omit; the extract must stay shorter than the input or the adapter
    rejects its own grouping. The budget collapse keeps every hit group with
    its source path and emits a single compact summary instead. A wide caller
    marker is the documented trigger: the default summary is now cheap enough
    at top level that per-run markers fit the budget on their own."""
    def wide_marker(omitted, total):
        return f"[WIDE {omitted} chars omitted]" + "-" * 60

    lines = []
    for i in range(20):
        body = "x" if i % 2 == 0 else f"# FIXME: stage {i}"
        lines.append(f"d/{i}  (1 match)")
        lines.append(f"  L1: {body}")
    text = "\n".join(lines)

    result = adapt_grep_lines(text, "FIXME", gap_marker=wide_marker)

    assert result is not None
    assert len(result.text) < len(text)
    # every hit group survives with its source path
    for i in range(1, 20, 2):
        assert f"d/{i}  (1 match)" in result.text
        assert f"FIXME: stage {i}" in result.text
    # one compact summary for the dropped files, not one marker per run
    assert result.text.count("omitted") == 1
    assert result.text.count("[WIDE") == 1
    # the cross-file summary is a top-level marker at the first omitted file,
    # not an indented trailing gap under the final retained file
    assert result.text.startswith("[WIDE")
    assert "\n  [WIDE" not in result.text


def test_per_run_markers_kept_when_they_fit_the_budget():
    """When per-run markers do not consume the savings, the positional markers
    stay: they carry information about where omissions happened."""
    lines = []
    for i in range(20):
        body = "x" * 40 if i % 2 == 0 else f"# FIXME: stage {i}"
        lines.append(f"dir/file{i}.py  (1 match)")
        lines.append(f"  L1: {body}")
    text = "\n".join(lines)

    result = adapt_grep_lines(text, "FIXME")

    assert result is not None
    assert len(result.text) < len(text)
    assert result.text.count("omitted") > 1
