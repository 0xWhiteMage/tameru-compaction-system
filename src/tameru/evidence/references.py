"""Evidence references (WP-P0-03): digest-addressed typed spans.

A reference binds (digest, span, class, authority) — never raw content.
Spans are byte offsets into the evidence payload the digest addresses;
construction validates shape, not content. The golden vector set pins the
exact serialisation so cross-language implementations cannot drift.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .classify import CLASSES

AUTHORITIES = (
    "system", "developer", "user_pin", "user",
    "assistant", "tool", "observation", "observation_untrusted",
)

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class ReferenceError(ValueError):
    """Malformed reference: bad digest, inverted span, unknown class."""


@dataclass(frozen=True)
class EvidenceRef:
    """One typed reference from canonical state to evidence."""

    ref_id: str
    evidence_digest: str
    cls: str
    span_start: int
    span_end: int
    authority: str

    def __post_init__(self) -> None:
        if not _DIGEST_RE.match(self.evidence_digest):
            raise ReferenceError("evidence_digest must be lowercase sha256 hex")
        if self.cls not in CLASSES:
            raise ReferenceError(f"cls must be one of {CLASSES}")
        if self.authority not in AUTHORITIES:
            raise ReferenceError(f"authority must be one of {AUTHORITIES}")
        if self.span_start < 0 or self.span_end < self.span_start:
            raise ReferenceError("span must be non-negative with end >= start")
        if not 1 <= len(self.ref_id) <= 128:
            raise ReferenceError("ref_id length must be 1..128")

    @property
    def span_len(self) -> int:
        return self.span_end - self.span_start

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": "tameru.evidence-ref/1",
            "ref_id": self.ref_id,
            "evidence_digest": self.evidence_digest,
            "cls": self.cls,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "authority": self.authority,
        }


def digest_payload(payload: bytes) -> str:
    """The canonical digest binding: sha256 of the exact evidence bytes."""
    return hashlib.sha256(payload).hexdigest()


def make_ref(
    ref_id: str,
    payload: bytes,
    cls: str,
    span_start: int,
    span_end: int,
    authority: str,
) -> EvidenceRef:
    """Construct a reference against the payload's canonical digest."""
    return EvidenceRef(
        ref_id=ref_id, evidence_digest=digest_payload(payload),
        cls=cls, span_start=span_start, span_end=span_end, authority=authority,
    )
