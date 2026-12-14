"""Provider-neutral transcript envelope (C05, WP-P1-00).

The envelope is the canonical in-process representation of a conversation:
every message is a tuple of typed parts, and every part carries provenance
and an authority label from the ADR-007 lattice, because mixed-authority
content (a screenshot of a terminal pasted by a user, a tool result embedded
in a user turn) is the norm rather than the exception.

Opaque/signed reasoning items are the hard invariant: they are carried
byte-exact, never reinterpreted, never transferred across providers. The
envelope stores them as a digest-addressed handle plus the verbatim blob;
when the envelope crosses a protocol boundary only the handle crosses — the
blob stays with the originating session store. An envelope whose opaque part
is presented to a different provider than its origin must decline rather
than reinterpret: ``OpaquePart.for_provider`` is the single checkpoint.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..foundation.canonical_json import canonical_dumps
from ..model.authority import Authority

# Closed part vocabulary. Adding a kind is a schema-version event, never a
# silent extension: mappers decline parts they do not know.
PART_KINDS = (
    "text",
    "image",
    "audio",
    "tool_call",
    "tool_result",
    "reasoning_opaque",
    "reference",
)

PROVENANCES = (
    "user_authored",
    "host_injected",
    "tool_output",
    "model_generated",
    "system_generated",
)


@dataclass(frozen=True)
class OpaquePart:
    """A provider-signed reasoning item carried byte-exact.

    ``blob`` is the verbatim provider bytes; ``digest`` is the sha256 of the
    exact bytes, hex-encoded — the handle by which the part crosses protocol
    boundaries. The part is meaningful only to its originating provider.
    """

    digest: str
    provider: str
    blob: bytes

    @classmethod
    def capture(cls, blob: bytes, *, provider: str) -> "OpaquePart":
        if not isinstance(blob, bytes):
            raise TypeError("opaque items are captured as exact bytes")
        return cls(
            digest=hashlib.sha256(blob).hexdigest(),
            provider=provider,
            blob=blob,
        )

    def verify_integrity(self) -> bool:
        """The blob still matches its handle — anything else is corruption."""
        return hashlib.sha256(self.blob).hexdigest() == self.digest

    def for_provider(self, provider: str) -> "OpaquePart":
        """The single transfer checkpoint: same provider or decline.

        Reinterpretation across providers is never attempted — a signed
        reasoning item's meaning is the provider's own, and guessing is how
        fabricated reasoning enters a transcript.
        """
        if provider != self.provider:
            raise ValueError(
                f"opaque reasoning of provider {self.provider!r} cannot be "
                f"transferred to {provider!r}; decline or echo unchanged"
            )
        if not self.verify_integrity():
            raise ValueError("opaque part digest mismatch — corrupted bytes")
        return self


@dataclass(frozen=True)
class Part:
    """One typed fragment of a message, with provenance and authority.

    ``wire_meta`` is the provider-fidelity channel: ordered ``(key, value)``
    string pairs a mapper uses to remember wire shape the canonical fields
    cannot express (cache breakpoints, item ids, content shapes). It never
    enters ``Envelope.digest()`` — identity stays content, not wire trivia.
    """

    kind: str
    text: str | None
    provenance: str
    authority: str
    opaque: OpaquePart | None = None
    media_type: str | None = None
    digest: str | None = None
    call_id: str | None = None
    wire_meta: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.kind not in PART_KINDS:
            raise ValueError(f"unknown part kind: {self.kind!r}")
        if self.provenance not in PROVENANCES:
            raise ValueError(f"unknown provenance: {self.provenance!r}")
        Authority.parse(self.authority)  # closed lattice wire names only
        if self.kind == "reasoning_opaque" and self.opaque is None:
            raise ValueError("reasoning_opaque parts carry an OpaquePart")
        if self.kind in ("text", "tool_call", "tool_result") and self.text is None:
            raise ValueError(f"{self.kind} parts carry text")
        if self.kind in ("tool_call", "tool_result") and not self.call_id:
            raise ValueError(f"{self.kind} parts carry a provider call_id")
        for entry in self.wire_meta:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not all(isinstance(item, str) for item in entry)
            ):
                raise ValueError("wire_meta entries are (str, str) pairs")

    def meta(self, key: str) -> str | None:
        """First ``wire_meta`` value for ``key``, or ``None`` when absent."""
        for meta_key, value in self.wire_meta:
            if meta_key == key:
                return value
        return None

    @classmethod
    def text_part(
        cls,
        text: str,
        *,
        provenance: str,
        authority: str,
        wire_meta: tuple[tuple[str, str], ...] = (),
    ) -> "Part":
        return cls(
            kind="text", text=text, provenance=provenance, authority=authority,
            wire_meta=wire_meta,
        )


@dataclass(frozen=True)
class Message:
    """One transcript turn: an ordered tuple of parts under one role."""

    role: str
    parts: tuple[Part, ...]

    def __post_init__(self) -> None:
        if not self.parts:
            raise ValueError("a message carries at least one part")

    @property
    def text(self) -> str:
        """Concatenated text parts — the projection most consumers want."""
        return "".join(p.text or "" for p in self.parts if p.kind == "text")

    def parts_of(self, kind: str) -> tuple[Part, ...]:
        return tuple(p for p in self.parts if p.kind == kind)


@dataclass(frozen=True)
class Envelope:
    """A provider-neutral transcript: ordered messages plus session identity."""

    messages: tuple[Message, ...]
    provider: str
    model: str | None = None

    def digest(self) -> str:
        """Canonical content digest over every semantic field.

        The preimage is the canonical-JSON rendering of the whole envelope —
        sorted keys, self-delimiting strings, explicit nulls — so distinct
        transcripts cannot collide through concatenation ambiguity, and
        provenance, call ids, media data, part digests and the session
        provider/model all bind identity. An ``OpaquePart`` contributes its
        provider and digest (the blob's sha256 handle), never the blob.
        Strings pass through ``_injective_strings`` first: canonical JSON's
        ``ensure_ascii`` escapes a non-BMP character and a literal surrogate
        pair identically, which would let two different texts share a digest.
        """
        doc = {
            "provider": self.provider,
            "model": self.model,
            "messages": [
                {
                    "role": message.role,
                    "parts": [
                        {
                            "kind": part.kind,
                            "text": part.text,
                            "provenance": part.provenance,
                            "authority": part.authority,
                            "opaque": (
                                {
                                    "provider": part.opaque.provider,
                                    "digest": part.opaque.digest,
                                }
                                if part.opaque is not None
                                else None
                            ),
                            "media_type": part.media_type,
                            "digest": part.digest,
                            "call_id": part.call_id,
                        }
                        for part in message.parts
                    ],
                }
                for message in self.messages
            ],
        }
        return hashlib.sha256(
            canonical_dumps(_injective_strings(doc)).encode("utf-8")
        ).hexdigest()


def _injective_strings(node: object) -> object:
    """Rewrite every string so distinct values cannot share a digest.

    UTF-8 with ``surrogatepass`` keeps real characters and lone surrogate
    code units apart — characters take their UTF-8 form, surrogate units
    their reserved three-byte form — and hex makes each string a plain
    canonical-JSON value.
    """
    if isinstance(node, str):
        return node.encode("utf-8", "surrogatepass").hex()
    if isinstance(node, dict):
        return {
            _injective_strings(key): _injective_strings(value)
            for key, value in node.items()
        }
    if isinstance(node, (list, tuple)):
        return [_injective_strings(value) for value in node]
    return node
