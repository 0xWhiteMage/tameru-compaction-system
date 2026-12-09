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
import itertools
from typing import Iterable

from ..model.records import Receipt, TokenCount
from .tokenizer import DEFAULT_TOKENIZER, TokenizerPort

_counter = itertools.count(1)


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
    any change here.
    """
    return Receipt(
        receipt_id=f"r{next(_counter):012d}",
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
