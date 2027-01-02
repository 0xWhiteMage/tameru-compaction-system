"""WP-P3-03 tests: C18a deterministic structured codecs + opt-in registry.

Pins byte-stable roundtrips across scripts and hostile content, the
duplicate-key/unknown-key/malformed-header tamper guards, and the
fail-closed qualification ladder: opt-in -> positive evidence -> known
codec -> exact-profile qualification -> lossless roundtrip -> verbatim
spans, with ``canonical_en`` as the always-available baseline.
"""
from __future__ import annotations

import pytest

from tameru.projection.codecs import (
    CODECS,
    EXCLUDED_CLASSES,
    CodecQualification,
    CodecRegistry,
    StructuredPayload,
    VerbatimSpan,
    decode_canonical_en,
    decode_minified_json,
    decode_typed_kv_s06,
    encode_canonical_en,
    encode_minified_json,
    encode_typed_kv_s06,
    verify_verbatim_spans,
)

MODEL = "model-x"
TOKENIZER = "tok-1"
TEMPLATE = "tmpl-1"
TRIPLE = ("engine-1.0", "3.12.9", "15.1.0")
OTHER_TRIPLE = ("engine-1.1", "3.12.9", "15.1.0")

MULTILINGUAL = (
    " ship naïve café  오류 corregir corriger "
    " 한국어 테스트"
)
TRICKY = 'quotes "double" and \'single\' plus = equals\nand a newline\ttab'


def _payload(**overrides: object) -> StructuredPayload:
    base: dict[str, object] = {
        "checkpoint_id": "cp-001",
        "branch": "main",
        "revision": 7,
        "goal": f"ship the {MULTILINGUAL} fix",
        "constraints": ("do not leak secrets", "never skip = checks"),
        "decisions": (f"chose {TRICKY} approach", "keep order"),
        "open_tasks": ("task = one", "task two"),
        "evidence_refs": ("ev:alpha", "ev:beta"),
        "verbatim_spans": tuple(
            VerbatimSpan(kind, f"{kind} value {i}")
            for i, kind in enumerate(EXCLUDED_CLASSES)
        ),
        "extra_fields": (("owner", "team-a"), ("unicode", MULTILINGUAL)),
    }
    base.update(overrides)
    return StructuredPayload(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize("codec_id", sorted(CODECS))
def test_codec_roundtrip_multilingual_and_hostile(codec_id: str) -> None:
    payload = _payload()
    encode, decode = CODECS[codec_id]
    rendered = encode(payload)
    assert isinstance(rendered, str)
    assert decode(rendered) == payload


@pytest.mark.parametrize("codec_id", sorted(CODECS))
def test_codec_roundtrip_empty_payload(codec_id: str) -> None:
    payload = StructuredPayload(
        checkpoint_id="", branch="", revision=0, goal="",
    )
    encode, decode = CODECS[codec_id]
    assert decode(encode(payload)) == payload


@pytest.mark.parametrize("codec_id", sorted(CODECS))
def test_codec_deterministic_bytes(codec_id: str) -> None:
    payload = _payload()
    encode, _decode = CODECS[codec_id]
    assert encode(payload) == encode(payload)


def test_verbatim_spans_survive_byte_exact() -> None:
    spans = tuple(
        VerbatimSpan(kind, f"raw {kind} = payload\nwith newline")
        for kind in EXCLUDED_CLASSES
    )
    payload = _payload(verbatim_spans=spans)
    for codec_id in ("canonical_en", "typed_kv_s06"):
        rendered = CODECS[codec_id][0](payload)
        assert verify_verbatim_spans(rendered, spans) == ()
        for span in spans:
            assert span.value in rendered


def test_minified_json_escapes_defeat_verbatim_check() -> None:
    # JSON escaping is lossless for decode but not a verbatim substring —
    # the registry must decline such payloads rather than claim preservation.
    spans = (VerbatimSpan("raw_log", "line one\nline \"two\""),)
    payload = _payload(verbatim_spans=spans)
    rendered = encode_minified_json(payload)
    assert decode_minified_json(rendered) == payload
    assert verify_verbatim_spans(rendered, spans) == ("raw_log",)


def test_verbatim_span_kind_validation() -> None:
    with pytest.raises(ValueError):
        VerbatimSpan("not_a_class", "x")
    with pytest.raises(ValueError):
        VerbatimSpan("code", 123)  # type: ignore[arg-type]


def test_payload_validation() -> None:
    with pytest.raises(ValueError):
        StructuredPayload("a", "b", -1, "g")
    with pytest.raises(ValueError):
        StructuredPayload("a", "b", True, "g")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        _payload(extra_fields=(("k", "v"), ("k", "w")))
    with pytest.raises(ValueError):
        _payload(extra_fields=(("", "v"),))


def test_minified_json_duplicate_key_rejected() -> None:
    rendered = encode_minified_json(_payload())
    # sorted keys put "branch" first; inject a second branch member.
    tampered = rendered.replace('{"branch":', '{"branch":"evil","branch":', 1)
    assert '"branch"' in tampered
    with pytest.raises(ValueError, match="duplicate key"):
        decode_minified_json(tampered)


def test_minified_json_unknown_and_missing_keys_rejected() -> None:
    payload = _payload()
    rendered = encode_minified_json(payload)
    with pytest.raises(ValueError):
        decode_minified_json(rendered[:-1] + ',"zzz":1}')
    # drop the goal member entirely
    import json as _json

    data = _json.loads(rendered)
    del data["goal"]
    with pytest.raises(ValueError):
        decode_minified_json(_json.dumps(data))
    with pytest.raises(ValueError):
        decode_minified_json("not json")
    with pytest.raises(ValueError):
        decode_minified_json("[1,2,3]")


def test_typed_kv_duplicate_and_unknown_keys_rejected() -> None:
    rendered = encode_typed_kv_s06(_payload())
    lines = rendered.split("\n")
    # duplicate the branch line right after the schema header
    dup = "\n".join([lines[0], 'branch="evil"'] + lines[1:])
    with pytest.raises(ValueError):
        decode_typed_kv_s06(dup)
    # unknown key appended at the end
    with pytest.raises(ValueError):
        decode_typed_kv_s06(rendered + "\nbogus=1")


def test_typed_kv_malformed_header_and_lines_rejected() -> None:
    rendered = encode_typed_kv_s06(_payload())
    with pytest.raises(ValueError):
        decode_typed_kv_s06(rendered.replace(
            "schema=tameru.codec.kv/1", "schema=tameru.codec.kv/2", 1,
        ))
    with pytest.raises(ValueError):
        decode_typed_kv_s06(rendered.replace("revision=7", "revision=-1", 1))
    with pytest.raises(ValueError):
        decode_typed_kv_s06("")
    with pytest.raises(ValueError):
        decode_typed_kv_s06(rendered + "\ntrailing=line")


def test_canonical_en_malformed_rejected() -> None:
    rendered = encode_canonical_en(_payload())
    with pytest.raises(ValueError):
        decode_canonical_en(rendered.replace(
            "codec=tameru.codec.en/1", "codec=other", 1,
        ))
    with pytest.raises(ValueError):
        decode_canonical_en(rendered + "\nextra: 1")


def test_telegraphic_en_hostile_edges_and_tampering_rejected() -> None:
    from tameru.projection.codecs import decode_telegraphic_en, encode_telegraphic_en

    hostile = StructuredPayload(
        checkpoint_id="ck 1",
        branch='b "x"',
        revision=0,
        goal='"quoted goal"\nline2',
        constraints=("a; b", " lead ", "", '"q"', "plain"),
        decisions=("d1",),
        open_tasks=("t1; t2",),
        evidence_refs=("ref:1",),
        verbatim_spans=(
            VerbatimSpan("error_signature", "V:fake 0\ntrail\n"),
            VerbatimSpan("raw_log", "end without newline"),
        ),
        extra_fields=(("k=1", "v 2"), ("plain", "ok")),
    )
    rendered = encode_telegraphic_en(hostile)
    assert decode_telegraphic_en(rendered) == hostile
    assert verify_verbatim_spans(rendered, hostile.verbatim_spans) == ()
    with pytest.raises(ValueError):
        decode_telegraphic_en("bad header\nG:x")
    with pytest.raises(ValueError):
        decode_telegraphic_en(rendered + "\n")
    with pytest.raises(ValueError):
        decode_telegraphic_en(rendered + "\nX:z=1")
    with pytest.raises(ValueError):
        decode_telegraphic_en("t1 ck main 1\nG:ok\nD:first\nC:out_of_order")
    with pytest.raises(ValueError):
        decode_telegraphic_en("t1 ck main 1\nG:ok\nC:one\nC:dup")
    with pytest.raises(ValueError):
        decode_telegraphic_en("t1 ck main 1\nG:ok\nX:a=1 a=2")
    with pytest.raises(ValueError):
        decode_telegraphic_en("t1 ck main 1\nG:ok\nC:trailing; ")
    # Remains unqualified by default in an empty CodecRegistry.
    reg = CodecRegistry()
    dec = reg.select_and_render(
        hostile,
        requested_codec="telegraphic_en",
        opt_in=True,
        positive_ev=True,
        model_id=MODEL,
        tokenizer_id=TOKENIZER,
        chat_template_id=TEMPLATE,
        triple=TRIPLE,
    )
    assert dec.applied is False and dec.fallback_used is True and dec.reason == "unqualified_profile"


def _qualified_registry(codec_id: str = "minified_json") -> CodecRegistry:
    registry = CodecRegistry()
    registry.register(CodecQualification(
        codec_id=codec_id,
        codec_version="1",
        model_id=MODEL,
        tokenizer_id=TOKENIZER,
        chat_template_id=TEMPLATE,
        triple=TRIPLE,
        qualified_at_revision=1,
    ))
    return registry


def _select(
    registry: CodecRegistry,
    payload: StructuredPayload,
    **overrides: object,
):
    kwargs: dict[str, object] = {
        "requested_codec": "minified_json",
        "model_id": MODEL,
        "tokenizer_id": TOKENIZER,
        "chat_template_id": TEMPLATE,
        "triple": TRIPLE,
        "opt_in": True,
        "positive_ev": True,
    }
    kwargs.update(overrides)
    return registry.select_and_render(payload, **kwargs)  # type: ignore[arg-type]


def test_baseline_codec_always_applies() -> None:
    registry = CodecRegistry()
    payload = _payload()
    for requested in (None, "canonical_en"):
        decision = _select(registry, payload, requested_codec=requested)
        assert decision.applied is True
        assert decision.codec_id == "canonical_en"
        assert decision.fallback_used is False
        assert decision.reason == "canonical_baseline"
        assert decision.rendered_text == encode_canonical_en(payload)
        assert decision.digest
        assert decision.preserved_spans == len(payload.verbatim_spans)


def test_unqualified_codec_declines_to_canonical() -> None:
    registry = CodecRegistry()  # empty: nothing is qualified by default
    payload = _payload()
    decision = _select(registry, payload)
    assert decision.applied is False
    assert decision.fallback_used is True
    assert decision.codec_id == "canonical_en"
    assert decision.reason == "unqualified_profile"
    assert decision.rendered_text == encode_canonical_en(payload)


def test_opt_in_required_declines() -> None:
    registry = _qualified_registry()
    decision = _select(registry, _payload(), opt_in=False)
    assert decision.reason == "opt_in_required"
    assert decision.fallback_used is True
    assert decision.applied is False


def test_non_positive_ev_declines() -> None:
    registry = _qualified_registry()
    decision = _select(registry, _payload(), positive_ev=False)
    assert decision.reason == "non_positive_ev"
    assert decision.fallback_used is True


def test_unknown_codec_declines() -> None:
    registry = _qualified_registry()
    decision = _select(registry, _payload(), requested_codec="bogus")
    assert decision.reason == "unknown_codec"
    assert decision.fallback_used is True


@pytest.mark.parametrize("field,value", [
    ("tokenizer_id", "tok-2"),
    ("chat_template_id", "tmpl-2"),
    ("triple", OTHER_TRIPLE),
])
def test_qualification_invalidated_on_profile_change(field: str, value: object) -> None:
    registry = _qualified_registry()
    decision = _select(registry, _payload(), **{field: value})
    assert decision.reason == "qualification_invalidated"
    assert decision.fallback_used is True


def test_unqualified_profile_when_codec_unknown_to_model() -> None:
    registry = _qualified_registry(codec_id="typed_kv_s06")
    # typed_kv qualified but minified_json requested for same model
    decision = _select(registry, _payload(), requested_codec="minified_json")
    assert decision.reason == "unqualified_profile"


def test_qualified_codec_applies() -> None:
    registry = _qualified_registry()
    payload = _payload()
    decision = _select(registry, payload)
    assert decision.applied is True
    assert decision.codec_id == "minified_json"
    assert decision.reason == "qualified_applied"
    assert decision.fallback_used is False
    assert decision.rendered_text == encode_minified_json(payload)
    assert decode_minified_json(decision.rendered_text) == payload
    assert decision.preserved_spans == len(payload.verbatim_spans)


def test_register_rejects_unknown_codec_and_version() -> None:
    registry = CodecRegistry()
    with pytest.raises(ValueError):
        registry.register(CodecQualification(
            codec_id="bogus", codec_version="1", model_id=MODEL,
            tokenizer_id=TOKENIZER, chat_template_id=TEMPLATE,
            triple=TRIPLE, qualified_at_revision=1,
        ))
    with pytest.raises(ValueError):
        registry.register(CodecQualification(
            codec_id="minified_json", codec_version="2", model_id=MODEL,
            tokenizer_id=TOKENIZER, chat_template_id=TEMPLATE,
            triple=TRIPLE, qualified_at_revision=1,
        ))


def test_override_encoder_broken_roundtrip_falls_back() -> None:
    registry = _qualified_registry()
    decision = _select(
        registry, _payload(), _override_encoder=lambda p: "not json",
    )
    assert decision.reason == "roundtrip_failed"
    assert decision.fallback_used is True
    assert decision.codec_id == "canonical_en"
    assert decision.applied is False


def test_override_encoder_mutated_span_falls_back() -> None:
    registry = _qualified_registry()
    payload = _payload(
        verbatim_spans=(VerbatimSpan("raw_log", "naïve café"),),
    )

    def mutating_encoder(p: StructuredPayload) -> str:
        # Lossless for JSON decode (\\u escapes round-trip) but the raw
        # span value no longer appears verbatim in the rendered text.
        return encode_minified_json(p).replace(
            "naïve café", "na\\u00efve caf\\u00e9",
        )

    decision = _select(
        registry, payload, _override_encoder=mutating_encoder,
    )
    # the mutation is a non-canonical wire form (the hardened encoder
    # never emits \u00ef for ï), so it is now caught one layer earlier —
    # same fail-closed fallback, more precise reason.
    assert decision.reason == "roundtrip_failed"
    assert decision.fallback_used is True
    assert decision.codec_id == "canonical_en"
    assert decision.applied is False


def test_canonical_wire_with_invisible_span_falls_back_excluded() -> None:
    # A newline inside a JSON string is the canonical escape — decode
    # roundtrips losslessly and the wire IS canonical, yet the raw span
    # bytes never appear in the rendered text: the verbatim check fires.
    registry = _qualified_registry()
    payload = _payload(
        verbatim_spans=(VerbatimSpan("raw_log", "line one\nline two"),),
    )
    decision = _select(registry, payload)
    assert decision.reason == "excluded_span_mutated"
    assert decision.fallback_used is True
    assert decision.applied is False


def test_canonical_en_payload_with_hostile_spans_qualifies() -> None:
    # canonical_en keeps span values raw, so even newline/quote spans pass
    # the verbatim check — but it is the baseline, never an opt-in codec.
    registry = CodecRegistry()
    payload = _payload(
        verbatim_spans=(
            VerbatimSpan("raw_log", "a\nb \"c\" = d"),
            VerbatimSpan("code", "x = 1\n"),
        ),
    )
    decision = _select(
        registry, payload, requested_codec="typed_kv_s06",
        opt_in=False,
    )
    assert decision.reason == "opt_in_required"
    rendered = encode_typed_kv_s06(payload)
    assert verify_verbatim_spans(rendered, payload.verbatim_spans) == ()
    assert decode_typed_kv_s06(rendered) == payload
