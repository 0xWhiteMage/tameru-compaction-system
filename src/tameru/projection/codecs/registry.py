"""Opt-in codec qualification registry (C18a, WP-P3-03).

No codec is qualified by default: a :class:`CodecRegistry` starts empty and
only renders an opt-in codec for the exact ``(codec_id, codec_version,
model_id, tokenizer_id, chat_template_id, triple)`` profile a maintainer
registered. Every other request fails open to the ``canonical_en``
baseline with a closed reason — the same fail-open contract the rest of
the engine uses, with the reason recorded so callers can audit why.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ...foundation.digest import sha256_text
from .structured import (
    CODEC_VERSION,
    CODECS,
    StructuredPayload,
    encode_canonical_en,
    verify_verbatim_spans,
)


@dataclass(frozen=True)
class CodecQualification:
    """One codec qualified for one exact model/tokenizer/template/triple."""

    codec_id: str
    codec_version: str
    model_id: str
    tokenizer_id: str
    chat_template_id: str
    triple: tuple[str, str, str]
    qualified_at_revision: int


@dataclass(frozen=True)
class CodecDecision:
    """What the registry decided and the text it produced (or fell back to)."""

    applied: bool
    codec_id: str
    codec_version: str
    rendered_text: str
    fallback_used: bool
    reason: str
    digest: str
    preserved_spans: int


class CodecRegistry:
    """Qualification store; empty means every opt-in codec declines."""

    def __init__(self) -> None:
        self._qualifications: list[CodecQualification] = []

    def register(self, qualification: CodecQualification) -> None:
        if qualification.codec_id not in CODECS:
            raise ValueError(f"unknown codec: {qualification.codec_id!r}")
        if qualification.codec_version != CODEC_VERSION:
            raise ValueError(
                f"codec_version must be {CODEC_VERSION!r}, "
                f"got {qualification.codec_version!r}"
            )
        for field in ("model_id", "tokenizer_id", "chat_template_id"):
            if (
                not isinstance(getattr(qualification, field), str)
                or not getattr(qualification, field)
            ):
                raise ValueError(f"{field} is a non-empty string")
        if (
            not isinstance(qualification.triple, tuple)
            or len(qualification.triple) != 3
            or not all(
                isinstance(item, str) and item for item in qualification.triple
            )
        ):
            raise ValueError("triple is a tuple of three non-empty strings")
        if (
            isinstance(qualification.qualified_at_revision, bool)
            or not isinstance(qualification.qualified_at_revision, int)
            or qualification.qualified_at_revision < 0
        ):
            raise ValueError("qualified_at_revision is a non-negative int")
        for existing in self._qualifications:
            if (
                existing.codec_id == qualification.codec_id
                and existing.codec_version == qualification.codec_version
                and existing.model_id == qualification.model_id
                and existing.tokenizer_id == qualification.tokenizer_id
                and existing.chat_template_id == qualification.chat_template_id
                and existing.triple == qualification.triple
                and existing.qualified_at_revision
                > qualification.qualified_at_revision
            ):
                raise ValueError(
                    "re-registering a profile at a LOWER qualification "
                    "revision is never legitimate — qualifications only "
                    "move forward"
                )
        self._qualifications = [
            q
            for q in self._qualifications
            if not (
                q.codec_id == qualification.codec_id
                and q.codec_version == qualification.codec_version
                and q.model_id == qualification.model_id
                and q.tokenizer_id == qualification.tokenizer_id
                and q.chat_template_id == qualification.chat_template_id
                and q.triple == qualification.triple
            )
        ]
        self._qualifications.append(qualification)

    def is_qualified(
        self,
        codec_id: str,
        codec_version: str,
        *,
        model_id: str,
        tokenizer_id: str,
        chat_template_id: str,
        triple: tuple[str, str, str],
    ) -> bool:
        return any(
            q.codec_id == codec_id
            and q.codec_version == codec_version
            and q.model_id == model_id
            and q.tokenizer_id == tokenizer_id
            and q.chat_template_id == chat_template_id
            and q.triple == triple
            for q in self._qualifications
        )

    def _model_qualified(self, codec_id: str, model_id: str) -> bool:
        return any(
            q.codec_id == codec_id
            and q.codec_version == CODEC_VERSION
            and q.model_id == model_id
            for q in self._qualifications
        )

    def _decision(
        self,
        payload: StructuredPayload,
        *,
        applied: bool,
        codec_id: str,
        codec_version: str,
        rendered_text: str,
        fallback_used: bool,
        reason: str,
    ) -> CodecDecision:
        return CodecDecision(
            applied=applied,
            codec_id=codec_id,
            codec_version=codec_version,
            rendered_text=rendered_text,
            fallback_used=fallback_used,
            reason=reason,
            digest=sha256_text(rendered_text),
            preserved_spans=len(payload.verbatim_spans),
        )

    def _canonical_fallback(
        self, payload: StructuredPayload, reason: str
    ) -> CodecDecision:
        rendered = encode_canonical_en(payload)
        return self._decision(
            payload,
            applied=False,
            codec_id="canonical_en",
            codec_version=CODEC_VERSION,
            rendered_text=rendered,
            fallback_used=True,
            reason=reason,
        )

    def select_and_render(
        self,
        payload: StructuredPayload,
        *,
        requested_codec: str | None,
        model_id: str,
        tokenizer_id: str,
        chat_template_id: str,
        triple: tuple[str, str, str],
        opt_in: bool = False,
        positive_ev: bool = False,
        _override_encoder: Callable[[StructuredPayload], str] | None = None,
    ) -> CodecDecision:
        """Render ``payload`` with an opt-in codec or fail open to baseline.

        ``requested_codec`` of ``None``/``"canonical_en"`` always renders the
        baseline. Anything else must pass opt-in, positive evidence, codec
        knowledge, exact-profile qualification, a lossless roundtrip and the
        verbatim-span check — each failure falls back with a closed reason.
        """
        if requested_codec is None or requested_codec == "canonical_en":
            rendered = encode_canonical_en(payload)
            return self._decision(
                payload,
                applied=True,
                codec_id="canonical_en",
                codec_version=CODEC_VERSION,
                rendered_text=rendered,
                fallback_used=False,
                reason="canonical_baseline",
            )

        if opt_in is not True:
            return self._canonical_fallback(payload, "opt_in_required")
        if positive_ev is not True:
            return self._canonical_fallback(payload, "non_positive_ev")
        if requested_codec not in CODECS:
            return self._canonical_fallback(payload, "unknown_codec")
        if not self.is_qualified(
            requested_codec,
            CODEC_VERSION,
            model_id=model_id,
            tokenizer_id=tokenizer_id,
            chat_template_id=chat_template_id,
            triple=triple,
        ):
            reason = (
                "qualification_invalidated"
                if self._model_qualified(requested_codec, model_id)
                else "unqualified_profile"
            )
            return self._canonical_fallback(payload, reason)

        encoder = _override_encoder or CODECS[requested_codec][0]
        decoder = CODECS[requested_codec][1]
        try:
            rendered = encoder(payload)
            decoded = decoder(rendered)
        except Exception:
            return self._canonical_fallback(payload, "roundtrip_failed")
        if decoded != payload:
            return self._canonical_fallback(payload, "roundtrip_failed")
        if verify_verbatim_spans(rendered, payload.verbatim_spans):
            return self._canonical_fallback(payload, "excluded_span_mutated")

        return self._decision(
            payload,
            applied=True,
            codec_id=requested_codec,
            codec_version=CODEC_VERSION,
            rendered_text=rendered,
            fallback_used=False,
            reason="qualified_applied",
        )
