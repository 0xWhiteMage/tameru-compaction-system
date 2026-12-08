"""SHA-256 digest helpers over canonical serialisations and byte payloads.

Digests bind contract surfaces to exact content: a manifest, a receipt or a
cache key names exactly one byte sequence. All helpers are deterministic and
platform-independent.
"""
from __future__ import annotations

import hashlib
from typing import Any

from .canonical_json import canonical_bytes


def sha256_bytes(payload: bytes) -> str:
    """Hex digest of a byte payload."""
    return hashlib.sha256(payload).hexdigest()


def sha256_text(text: str) -> str:
    """Hex digest of a text string encoded as UTF-8."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_canonical(obj: Any) -> str:
    """Hex digest of an object's canonical JSON byte form."""
    return sha256_bytes(canonical_bytes(obj))
