"""Structured codecs (C18a): deterministic payload codecs + opt-in registry."""
from __future__ import annotations

from .registry import CodecDecision as CodecDecision
from .registry import CodecQualification as CodecQualification
from .registry import CodecRegistry as CodecRegistry
from .structured import CODEC_VERSION as CODEC_VERSION
from .structured import CODECS as CODECS
from .structured import EXCLUDED_CLASSES as EXCLUDED_CLASSES
from .structured import StructuredPayload as StructuredPayload
from .structured import VerbatimSpan as VerbatimSpan
from .structured import (
    decode_canonical_en as decode_canonical_en,
    decode_minified_json as decode_minified_json,
    decode_modal_telegraphic_en as decode_modal_telegraphic_en,
    decode_telegraphic_en as decode_telegraphic_en,
    decode_typed_kv_s06 as decode_typed_kv_s06,
    encode_canonical_en as encode_canonical_en,
    encode_minified_json as encode_minified_json,
    encode_modal_telegraphic_en as encode_modal_telegraphic_en,
    encode_telegraphic_en as encode_telegraphic_en,
    encode_typed_kv_s06 as encode_typed_kv_s06,
    verify_verbatim_spans as verify_verbatim_spans,
)
