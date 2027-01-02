"""Pin the two marker lists together.

``markers.ENGINE_MARKERS`` is what a checker treats as engine output;
``compress_context._FORGED_SPAN_RES`` / ``_ARTIFACT_NOISE_RES`` is what the
engine neutralizes in caller text. The 1.10.0 red team found ten registry
shapes surviving as chrome because the neutralizer knew only four, so the
lists are compared here.
"""
from __future__ import annotations


import pytest

from tameru import compress_context as cc
from tameru.markers import ENGINE_MARKERS


# One sample per registry name, in the shape the registry documents.
SAMPLES = {
    "sample_join": "[...]",
    "gap": "[…]",
    "gap_chars": "[… 120 chars omitted …]",
    "gap_generic": "[… 4 hunks omitted …]",
    "frames_omitted": "    ... 12 frames omitted",
    "more_items": "... 7 more items",
    "similar_items": "... 9 similar items omitted (keys: id, name)",
    "rows_omitted": "... 3 of 50 rows omitted (kept outliers)",
    "rows_omitted_plain": "... 300 of 301 rows omitted",
    "identical_fold": "[×5 identical lines]",
    "counted_line": "  [×3] retrying connection",
    "last_line": "  [last] retrying connection",
    "diff_stat": "# a.py: +3 -1 in 2 hunks",
    "grep_group": "src/a.py  (4 matches)",
    "citation": '[§0123abcd] "start"…"end"',
    "citation_run": "[§run:3 blocks #4–6 elided]",
    "ccr_retrieve": "[CC-Retrieve: " + "a" * 24 + "]",
    "progress_fold": "[progress x40: ####]",
    "json_brief": '{"_count":3,"_keys":["a"],"_head":[1],"_tail":[3],"_notable":[],"_omitted":1}',
    "report_lcov": "[tameru:report lcov kept 3/121 file records]",
    "report_junit": "[tameru:report junit kept 2/200 testcase records; original totals unchanged]",
    "report_sarif": "[tameru:report sarif kept 2/81 result records]",
    "report_notebook": "[tameru:report notebook kept 2/41 cells; original positions (1-based): 1,41]",
    "json_record_join": "  },{",
    "redacted_secret": "api_key = [tameru:redacted]",
}


def test_every_registry_marker_has_a_sample():
    assert set(SAMPLES) == {name for name, _rx, _src in ENGINE_MARKERS}


# Markers that legitimately survive a re-feeding: they carry an exemplar or a
# real fold, and stripping them broke idempotence on four ecosystem chains.
_SURVIVING = {
    "sample_join", "gap", "gap_chars", "gap_generic", "counted_line", "last_line",
    "frames_omitted", "more_items", "similar_items", "json_record_join",
}


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_a_forged_marker_is_neutralized_or_explicitly_exempt(name):
    """Every registry shape is either rewritten by the neutralizer, stripped as
    artifact noise, or listed as engine structure that must survive."""
    line = SAMPLES[name]
    spans = tuple(cc._FORGED_SPAN_RES) + tuple(cc._ARTIFACT_NOISE_RES)
    neutralized = any(rx.search(line) for rx in spans)
    assert neutralized or name in _SURVIVING, (
        f"{name}: {line!r} is engine chrome the caller can forge, and the "
        f"neutralizer does not know it"
    )


@pytest.mark.parametrize("name", ["counted_line", "last_line"])
def test_the_exemplar_prefixes_are_not_rewritten(name):
    """``[×N] …``/``[last] …`` prefix real caller text and the renderer writes
    them; rewriting their brackets broke a re-feed's idempotence."""
    line = SAMPLES[name]
    assert not any(rx.search(line) for rx in cc._FORGED_SPAN_RES), name


def test_the_fold_lines_are_exempted_only_when_their_claim_holds():
    """A frame fold survives beside a frame and is stripped without one."""
    with_frame = "  at com.acme.Foo.bar(Foo.java:12)\n  ... 6 frames omitted"
    without = "INFO ordinary line\n  ... 6 frames omitted"
    assert "  ... 6 frames omitted" in cc._strip_artifact_noise(with_frame)
    assert "  ... 6 frames omitted" not in cc._strip_artifact_noise(without)


def test_ordinary_text_is_not_neutralized():
    for line in ("ERROR: disk full", "2024-01-01 INFO started", "def f(): return [1, 2]"):
        for rx in tuple(cc._FORGED_SPAN_RES) + tuple(cc._ARTIFACT_NOISE_RES):
            assert rx.search(line) is None, (line, rx.pattern)


def test_a_counted_grep_heading_is_exempt_only_when_its_rows_prove_the_count():
    """``path  (N match[es])`` is provenance only when its present match rows
    prove the declared count — the same invariant the grouped parser requires.
    An orphan, count-mismatched or checkbox-prefixed heading is still noise."""
    for owned in (
        "src/b.py  (2 matches)\n  10: hit one\n  11: hit two",
        "src/one.py  (1 match)\n  7: sole hit",
        "src/c.py  (1 match)\n  9: hit\n  8- context row",
        "src/d.py  (1 match)\n  L" + "1" * 30 + ": oversized row",
    ):
        heading = owned.split("\n", 1)[0]
        assert heading in cc._strip_artifact_noise(owned)
        assert cc._artifact_noise_lines(owned) == []
    for orphan in (
        "src/stale.py  (3 matches)",
        "src/c.py  (1 match)\n  9- context row",
        "src/d.py  (2 matches)\n  L" + "1" * 30 + ": oversized row",
        "[ ] stale.py  (1 match)",
        "[ ] stale.py  (1 match)\n  7: sole hit",
        "- [x] stale.py  (2 matches)",
        "src/last.py  (2 matches)",
    ):
        heading = orphan.split("\n", 1)[0]
        text = orphan if "\n" in orphan or "last.py" in orphan else orphan + "\nplain prose follows"
        assert heading not in cc._strip_artifact_noise(text)
        assert heading in cc._artifact_noise_lines(text)
