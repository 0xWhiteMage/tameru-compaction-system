"""Canonical JSON serialisation for contract surfaces.

One byte-stable shape for every object the engine serialises into a contract,
a receipt or a digest input: sorted keys, compact separators, UTF-8, no
extraneous whitespace, LF line endings. Determinism is the charter — the same
object must serialise to the same bytes on every platform and Python minor.
"""
from __future__ import annotations

import json
from typing import Any


def canonical_dumps(obj: Any) -> str:
    """The canonical string form: sorted keys, compact separators, ensure_ascii.

    Non-finite floats are rejected (JSON has no portable spelling for them)
    and keys are coerced the way json does it natively, so the output is
    exactly what a plain json.loads reads back to an equal object.
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def canonical_bytes(obj: Any) -> bytes:
    """The canonical byte form: UTF-8 of the canonical string."""
    return canonical_dumps(obj).encode("utf-8")
