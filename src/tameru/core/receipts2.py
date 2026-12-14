"""receipt/2 emission (WP-P0-05) — exact-provenance accounting records.

Builds schema-valid ``receipt/2`` records from compaction outcomes. Hard
contracts enforced here rather than by convention:

* zero raw content — only digests, ids, counts and closed enums cross the
  boundary (TSB-21); this module never sees the text itself, only hashes;
* ``additional_llm_calls`` is fixed at zero by the Receipt type — the value
  cannot be represented otherwise;
* selected/considered/realised are id lists as provided by the pipeline —
  ordering is the pipeline's, canonical form is the serialiser's job.
"""
from __future__ import annotations

import hashlib
from dataclasses import replace
from typing import Iterable

from ..foundation.canonical_json import canonical_dumps
from ..model.records import Receipt
from .tokenizer import DEFAULT_TOKENIZER, TokenizerPort

def content_digest(text: str) -> str:
    """SHA-256 of exact content — the only form in which content leaves."""
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()


def build_receipt2(
    *,
    correlation_id: str,
    input_text: str,
    output_text: str,
    selected: Iterable[str] = (),
    considered: Iterable[str] = (),
    realised: Iterable[str] = (),
    reason_codes: Iterable[str] = (),
    veto: bool = False,
    risk_summary: str | None = None,
    tokenizer: TokenizerPort = DEFAULT_TOKENIZER,
) -> Receipt:
    """Assemble a schema-valid Receipt from a compaction outcome.

    The tokenizer port decides exactness: with the default port both counts
    are estimates; a host-injected exact tokenizer flips the flags without
    any change here. The assembled record is round-tripped through the
    schema-validating constructor before returning, so a buggy or hostile
    counter cannot smuggle an invalid receipt out under a valid claim.
    """
    receipt = Receipt(
        receipt_id="r-pending",
        correlation_id=correlation_id,
        input_digest=content_digest(input_text),
        output_digest=content_digest(output_text),
        tokens_before=tokenizer.count(input_text),
        tokens_after=tokenizer.count(output_text),
        selected=tuple(selected),
        considered=tuple(considered),
        realised=tuple(realised),
        reason_codes=tuple(reason_codes),
        risk_summary=risk_summary,
        veto=veto,
    )
    # receipt_id binds the complete receipt evidence: a canonical encoding
    # of every field except the id itself — ids, reason codes, token
    # provenance, risk and veto all move the digest, so two contradictory
    # receipts can never share an id. Deterministic: identical calls
    # produce identical receipts (the engine determinism charter).
    body = receipt.to_dict()
    body.pop("receipt_id")
    stable = hashlib.sha256(canonical_dumps(body).encode("utf-8")).hexdigest()
    return Receipt.from_dict(replace(receipt, receipt_id="r" + stable[:24]).to_dict())
