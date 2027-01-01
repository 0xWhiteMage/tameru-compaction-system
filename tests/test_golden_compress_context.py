"""``compress_context`` produces byte-identical results for a fixed corpus (a safety net for refactors; see golden_compress)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from golden_compress import capture, corpus

GOLDEN = Path(__file__).resolve().parent / "golden" / "compress_context.json"
CORPUS = corpus()


def test_golden_file_covers_exactly_the_corpus(tmp_path):
    if os.environ.get("TAMERU_WRITE_GOLDEN") == "1":
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(capture(tmp_path / "ccr"), indent=0, sort_keys=True) + "\n", encoding="utf-8")
    assert {key.rsplit("|", 1)[0] for key in json.loads(GOLDEN.read_text(encoding="utf-8"))} == set(CORPUS)


# One test per input: this is most of the suite's run time, and pytest-xdist can only spread whole tests.
@pytest.mark.parametrize("name", CORPUS)
def test_compress_context_output_is_unchanged(tmp_path, name):
    got = capture(tmp_path / "ccr", {name: CORPUS[name]})
    want = {k: v for k, v in json.loads(GOLDEN.read_text(encoding="utf-8")).items() if k.rsplit("|", 1)[0] == name}
    changed = sorted(key for key in set(got) | set(want) if got.get(key) != want.get(key))
    assert not changed, (
        f"compress_context output changed for {len(changed)} of {len(want)} corpus entries (first: {changed[:5]}). If the change is "
        "intended, regenerate with TAMERU_WRITE_GOLDEN=1 and review the diff of tests/golden/compress_context.json."
    )
