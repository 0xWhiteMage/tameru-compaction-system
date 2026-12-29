"""H-2/H-3: Multi-pass compaction stability across scripts and v2 ContextSession."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tameru.api import (
    AuthContext,
    ContextSession,
    MemoryStore,
    PolicySnapshot,
)
from tameru.compress_context import compress_context
from tameru.storage.port import STORAGE_RIGHTS

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
MULTILINGUAL_ITEMS = json.loads(
    (FIXTURES / "industrial-multilingual.json").read_text(encoding="utf-8")
)


def _projection_text(projection: object) -> str:
    if projection is None:
        return ""
    chunks: list[str] = []
    for msg in getattr(projection, "messages", ()):
        for part in getattr(msg, "parts", ()):
            text = getattr(part, "text", None)
            if text:
                chunks.append(text)
    return "\n".join(chunks)


@pytest.mark.parametrize("item", MULTILINGUAL_ITEMS, ids=lambda x: x["script"])
def test_compress_context_five_pass_multilingual_stability(item: dict[str, str]) -> None:
    doc = "\n".join(
        [f"{item['filler']} {i}" for i in range(40)]
        + [item["answer"]]
        + [f"{item['filler']} {i}" for i in range(40, 80)]
    )
    cur = doc
    lengths: list[int] = [len(cur)]
    for _ in range(5):
        res = compress_context(cur, item["query"], ccr=False, citations=False)
        cur = res.compressed_text
        lengths.append(len(cur))
        assert item["answer"] in cur, f"{item['script']} dropped answer on pass {len(lengths) - 1}"
    # After pass 1, repeated passes must never grow or drift.
    assert all(b == lengths[1] for b in lengths[2:]), f"{item['script']} lengths drifted: {lengths}"


@pytest.mark.parametrize(
    "script",
    ["Arabic", "Hebrew", "Devanagari", "Thai", "Chinese", "Japanese", "Korean", "Armenian"],
)
def test_context_session_four_pass_multilingual_stability(script: str) -> None:
    item = next(x for x in MULTILINGUAL_ITEMS if x["script"] == script)
    doc = "\n".join(
        [f"{item['filler']} {i}" for i in range(40)]
        + [item["answer"]]
        + [f"{item['filler']} {i}" for i in range(40, 80)]
    )
    auth = AuthContext(
        principal="alice",
        rights=frozenset(STORAGE_RIGHTS),
        branch="main",
        epoch=1,
        tenant=None,
    )
    sess = ContextSession(
        MemoryStore(),
        auth,
        PolicySnapshot(strategy="extract", budget_tokens=400, pin_count=0),
        session_id=f"s-{script}",
    )
    cur = doc
    lengths: list[int] = []
    for _ in range(4):
        decision = sess.step(lossy_compress=True, original_input=cur, query=item["query"])
        assert decision.reject_reason is None, f"{script} rejected: {decision.reject_reason}"
        cur = _projection_text(decision.projection)
        lengths.append(len(cur))
        assert item["answer"] in cur, f"{script} dropped answer: {lengths}"
    assert len(set(lengths)) == 1, f"{script} ContextSession drifted: {lengths}"


@pytest.mark.parametrize(
    ("fixture", "query", "needle"),
    [
        ("shape-jp-musubi.txt", "dit", "dit"),
        ("shape-ko-readme.txt", "ko", "ko"),
    ],
)
def test_context_session_four_pass_fixture_stability(fixture: str, query: str, needle: str) -> None:
    doc = (FIXTURES / fixture).read_text(encoding="utf-8")
    auth = AuthContext(
        principal="alice",
        rights=frozenset(STORAGE_RIGHTS),
        branch="main",
        epoch=1,
        tenant=None,
    )
    sess = ContextSession(
        MemoryStore(),
        auth,
        PolicySnapshot(strategy="extract", budget_tokens=4000, pin_count=0),
        session_id=f"s-{fixture}",
    )
    cur = doc
    lengths: list[int] = []
    for _ in range(4):
        decision = sess.step(lossy_compress=True, original_input=cur, query=query)
        assert decision.reject_reason is None, f"{fixture} rejected: {decision.reject_reason}"
        cur = _projection_text(decision.projection)
        lengths.append(len(cur))
        assert needle in cur
    assert len(set(lengths)) == 1, f"{fixture} ContextSession drifted: {lengths}"
