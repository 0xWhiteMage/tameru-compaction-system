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

_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")


class ReferenceError(ValueError):
    """Malformed reference: bad digest, inverted span, unknown class."""


@dataclass(frozen=True)
class EvidenceRef:
    """One typed reference from canonical state to evidence.

    Construction is shape-only: the digest binds content but the payload
    length is unknown here, so ``span_end`` is NOT checked against it.
    Resolver-side invariant: a reference is resolvable only when
    ``span_end <= len(payload)`` for the payload ``evidence_digest``
    addresses — dereference paths must enforce that before slicing.
    :func:`make_ref` enforces it at construction time.
    """

    ref_id: str
    evidence_digest: str
    cls: str
    span_start: int
    span_end: int
    authority: str

    def __post_init__(self) -> None:
        if not isinstance(self.evidence_digest, str) or not (
            _DIGEST_RE.fullmatch(self.evidence_digest)
        ):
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
    """Construct a reference against the payload's canonical digest.

    The span must address bytes that exist: ``span_end`` may not exceed
    ``len(payload)`` (end-exclusive, so ``span_end == len(payload)`` is the
    last valid bound). Out-of-range spans raise :class:`ReferenceError` —
    a digest-addressed reference to absent bytes could never resolve.
    """
    if span_end > len(payload):
        raise ReferenceError(
            f"span_end {span_end} exceeds payload length {len(payload)}")
    return EvidenceRef(
        ref_id=ref_id, evidence_digest=digest_payload(payload),
        cls=cls, span_start=span_start, span_end=span_end, authority=authority,
    )
