"""WP-P0-05: receipt/2 emission contracts."""
from __future__ import annotations

import pytest

from tameru.core.receipts2 import build_receipt2, content_digest
from tameru.core.tokenizer import DEFAULT_TOKENIZER, TokenCount
from tameru.model.validate import load_schema, validate


def test_receipt2_schema_valid_and_zero_calls():
    r = build_receipt2(correlation_id="c1", input_text="x" * 400, output_text="x" * 100,
                       selected=["1", "2"], considered=["1", "2", "3"], realised=["1"],
                       reason_codes=["ok"])
    out = r.to_dict()
    validate(out, load_schema("receipt/2"))
    assert out["additional_llm_calls"] == 0


def test_receipt2_zero_raw_content():
    r = build_receipt2(correlation_id="c1", input_text="secret payload text", output_text="short")
    out = r.to_dict()
    blob = str(out)
    assert "secret payload text" not in blob and "short" not in blob
    assert out["input_digest"] == content_digest("secret payload text")


def test_receipt2_estimates_marked_inexact_by_default():
    r = build_receipt2(correlation_id="c1", input_text="abcde", output_text="ab")
    assert r.tokens_before.exact is False
    assert r.tokens_before.source == "estimate:v1"


def test_receipt2_exact_when_host_tokenizer_injected():
    class ExactPort:
        def count(self, text):
            return TokenCount(value=len(text) // 2, exact=True, source="tokenizer")

    r = build_receipt2(correlation_id="c1", input_text="abcdefgh", output_text="ab",
                       tokenizer=ExactPort())
    assert r.tokens_before.exact is True and r.tokens_before.value == 4
    assert r.tokens_after.value == 1


def test_receipt2_deterministic_ids_for_identical_calls():
    r1 = build_receipt2(correlation_id="c1", input_text="a", output_text="b")
    r2 = build_receipt2(correlation_id="c1", input_text="a", output_text="b")
    assert r1.receipt_id == r2.receipt_id  # determinism charter
    r3 = build_receipt2(correlation_id="c1", input_text="different", output_text="b")
    assert r3.receipt_id != r1.receipt_id  # distinct content, distinct id


def test_counter_invariant_additional_llm_calls():
    """The counter test: deterministic paths can never emit nonzero calls."""
    for i in range(8):
        r = build_receipt2(correlation_id=f"c{i}", input_text="x" * (i + 1), output_text="y")
        assert r.to_dict()["additional_llm_calls"] == 0


def _receipt2_text() -> str:
    return "\n".join(
        [f"2026-11-05 10:00:{i % 60:02d} INFO request handled ok id={1000 + i}" for i in range(50)]
        + ["ERROR real failure: out of disk quota"]
    )


def test_compress_context_default_preserves_v1_receipt_shape():
    from tameru.core.pipeline import compress_context

    res = compress_context(_receipt2_text(), "what is the real failure", ccr=False, citations=False)
    assert "receipt2" not in res.receipt


def test_compress_context_emit_receipt2_opt_in():
    from tameru.core.pipeline import compress_context

    kwargs = dict(ccr=False, citations=False, emit_receipt2=True)
    r1 = compress_context(_receipt2_text(), "what is the real failure", **kwargs)
    r2 = compress_context(_receipt2_text(), "what is the real failure", **kwargs)
    receipt2 = r1.receipt["receipt2"]
    validate(receipt2, load_schema("receipt/2"))
    assert receipt2["additional_llm_calls"] == 0
    assert receipt2["receipt_id"] == r2.receipt["receipt2"]["receipt_id"]
