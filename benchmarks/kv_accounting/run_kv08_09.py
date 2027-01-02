"""Reproducible offline KV08-09 diagnostic runner against Tameru V2 modules.

Stdlib-only, deterministic, exact integer/rational arithmetic, zero GPU,
zero network. Exercises the real Tameru V2 code paths:
  - ``tameru.context_planner.v2.capability`` (KV08 architecture geometry)
  - ``tameru.context_planner.v2.cost`` (ADT03 conservative cost accounting)
  - ``tameru.context_planner.v2.cache`` (KV09 block rounding & identity gate)
  - ``tameru.context_planner.v2.select`` (ADT02 joint suffix union charge)
  - ``tameru.projection.render`` + ``tameru.projection.diff`` (prefix layout)

NOTE: Every measurement produced here is synthetic / exact-arithmetic offline
verification. Live GPU / serving KV benchmarks (KV01-07, KV10-13, and live
backend qualification of KV08-09) remain UNMEASURED.

Usage:
    PYTHONPATH=src python benchmarks/kv_accounting/run_kv08_09.py
    PYTHONPATH=src python benchmarks/kv_accounting/run_kv08_09.py --out result.json
    PYTHONPATH=src python benchmarks/kv_accounting/run_kv08_09.py --check

Without ``--out`` the deterministic JSON report goes to stdout and tracked
``result.json`` is not overwritten. ``--check`` compares fresh output with
the committed ``result.json`` without writing.
"""
from __future__ import annotations

import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

from tameru.context_planner.v2.cache import (
    CacheIdentity,
    reusable_prefix,
    unknown_prefix,
)
from tameru.context_planner.v2.capability import (
    ArchitectureProfile,
    LatentGeometryForbidden,
    full_attention_bytes_per_position,
    kv_payload_bytes,
)
from tameru.context_planner.v2.cost import (
    CLOUD_CACHED,
    LOCAL_CONCURRENT,
    LOCAL_SINGLE_STREAM,
    MEMORY_CONSTRAINED,
    transaction_cost,
)
from tameru.context_planner.v2.select import (
    HostTransaction,
    joint_suffix_charge,
)
from tameru.model.records import Checkpoint
from tameru.projection.diff import diff as projection_diff
from tameru.projection.render import (
    EvidenceView,
    PinnedItem,
    RenderTarget,
    StateNote,
    render,
)
from tameru.transcript.envelope import Envelope, Message, Part

GIB = 1 << 30
LENGTHS = (16384, 32768, 65536, 131072)
PRECISIONS = (("BF16", 16), ("FP8_ideal", 8), ("INT4_ideal", 4))
EDIT_POSITIONS = (0, 4096, 16384, 32768, 49135)
BLOCK_SIZES = (16, 64)
ORIGINAL_LEN = 65536
EDIT_SKIP = 16384
CANDIDATE_LEN = 49152
REPORT_PATH = Path(__file__).resolve().parent / "result.json"


def _require(condition: bool, message: str) -> None:
    """Evidence check that stays active under python -O."""
    if not condition:
        raise RuntimeError(message)


def _gib_str(byte_count: int) -> str:
    frac = Fraction(byte_count, GIB)
    if frac.denominator == 1:
        return str(frac.numerator)
    return f"{float(frac):.4f}".rstrip("0").rstrip(".")


def _gib_exact(byte_count: int) -> str:
    frac = Fraction(byte_count, GIB)
    return f"{frac.numerator}/{frac.denominator}"


def _oracle_full_attention_bytes(
    positions: int,
    layers_full: int,
    kv_heads: int,
    head_dim: int,
    bits_key: int,
    bits_value: int,
) -> int:
    total_bits = positions * layers_full * kv_heads * (
        head_dim * bits_key + head_dim * bits_value
    )
    _require(total_bits % 8 == 0, 'KV diagnostic check failed: total_bits % 8 == 0')
    return total_bits // 8


def _make_qwen3_8b(bits: int) -> ArchitectureProfile:
    return ArchitectureProfile(
        model_ref="Qwen/Qwen3-8B",
        backend_ref="diagnostic-exact",
        template_ref="qwen3-chat-v1",
        attention_class="full_attention",
        layers_total=36,
        layers_full_attention=36,
        sliding_window_tokens=0,
        kv_heads=8,
        head_dim=128,
        bits_key=bits,
        bits_value=bits,
        max_positions=40960,
        cache_block_size=16,
    )


def _make_qwen35_27b(bits: int) -> ArchitectureProfile:
    return ArchitectureProfile(
        model_ref="Qwen/Qwen3.5-27B",
        backend_ref="diagnostic-exact",
        template_ref="qwen3.5-chat-v1",
        attention_class="hybrid_recurrent",
        layers_total=64,
        layers_full_attention=16,
        sliding_window_tokens=0,
        kv_heads=4,
        head_dim=256,
        bits_key=bits,
        bits_value=bits,
        max_positions=262144,
        cache_block_size=16,
        recurrent_state_bytes=0,  # excluded / unmeasured; full-attention portion only
    )


def _make_deepseek_v3_mla() -> ArchitectureProfile:
    return ArchitectureProfile(
        model_ref="deepseek-ai/DeepSeek-V3",
        backend_ref="diagnostic-exact",
        template_ref="deepseek-v3-chat-v1",
        attention_class="latent_attention",
        layers_total=61,
        layers_full_attention=0,
        sliding_window_tokens=0,
        kv_heads=128,
        head_dim=128,
        bits_key=16,
        bits_value=16,
        max_positions=163840,
        cache_block_size=64,
    )


def run_kv08() -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for model_label, factory, full_only in (
        ("Qwen3-8B", _make_qwen3_8b, False),
        ("Qwen3.5-27B", _make_qwen35_27b, True),
    ):
        for positions in LENGTHS:
            bf16_bytes = kv_payload_bytes(positions, factory(16))
            for prec_label, bits in PRECISIONS:
                profile = factory(bits)
                got_bytes = kv_payload_bytes(positions, profile)
                oracle_bytes = _oracle_full_attention_bytes(
                    positions,
                    profile.layers_full_attention,
                    profile.kv_heads,
                    profile.head_dim,
                    bits,
                    bits,
                )
                _require(got_bytes == oracle_bytes, 'KV diagnostic check failed: got_bytes == oracle_bytes')
                if prec_label == "FP8_ideal":
                    _require(got_bytes * 2 == bf16_bytes, 'KV diagnostic check failed: got_bytes * 2 == bf16_bytes')
                elif prec_label == "INT4_ideal":
                    _require(got_bytes * 4 == bf16_bytes, 'KV diagnostic check failed: got_bytes * 4 == bf16_bytes')
                rows.append({
                    "model": model_label,
                    "attention_class": profile.attention_class,
                    "layers_total": profile.layers_total,
                    "layers_full_attention": profile.layers_full_attention,
                    "kv_heads": profile.kv_heads,
                    "head_dim": profile.head_dim,
                    "positions": positions,
                    "max_positions": profile.max_positions,
                    "hypothetical_extended": positions > profile.max_positions,
                    "full_attention_portion_only": full_only,
                    "precision": prec_label,
                    "bits": bits,
                    "bytes_per_pos_per_layer": full_attention_bytes_per_position(profile),
                    "payload_bytes": got_bytes,
                    "payload_gib": _gib_str(got_bytes),
                    "payload_gib_exact": _gib_exact(got_bytes),
                    "excludes_scales_metadata": prec_label != "BF16",
                })

    qwen3_32k = kv_payload_bytes(32768, _make_qwen3_8b(16))
    qwen35_32k = kv_payload_bytes(32768, _make_qwen35_27b(16))
    reduction_frac = Fraction(qwen3_32k - qwen35_32k, qwen3_32k)
    _require(reduction_frac == Fraction(5, 9), 'KV diagnostic check failed: reduction_frac == Fraction(5, 9)')

    # Guardrail checks: latent_attention, unknown, and partial/missing metadata
    guardrails: list[dict[str, Any]] = []

    def _expect_error(
        name: str, exc_type: type[BaseException], profile: ArchitectureProfile, pos: int = 16384
    ) -> None:
        try:
            kv_payload_bytes(pos, profile)
        except exc_type as exc:
            guardrails.append({
                "case": name,
                "attention_class": profile.attention_class,
                "rejected": True,
                "error_type": type(exc).__name__,
                "error": str(exc),
            })
        else:
            raise AssertionError(f"{name}: expected {exc_type.__name__}, got value")

    _expect_error("deepseek_v3_mla_latent_forbidden", LatentGeometryForbidden, _make_deepseek_v3_mla())
    _expect_error(
        "unknown_attention_class_forbidden",
        LatentGeometryForbidden,
        ArchitectureProfile(
            model_ref="unknown-model",
            backend_ref="diagnostic-exact",
            template_ref="unknown",
            attention_class="unknown",
            layers_total=0,
            layers_full_attention=0,
            sliding_window_tokens=0,
            kv_heads=0,
            head_dim=0,
            bits_key=0,
            bits_value=0,
            max_positions=0,
            cache_block_size=16,
        ),
    )
    _expect_error(
        "partial_full_attention_zero_layers",
        ValueError,
        ArchitectureProfile(
            model_ref="partial-model",
            backend_ref="diagnostic-exact",
            template_ref="t",
            attention_class="full_attention",
            layers_total=36,
            layers_full_attention=0,
            sliding_window_tokens=0,
            kv_heads=8,
            head_dim=128,
            bits_key=16,
            bits_value=16,
            max_positions=40960,
            cache_block_size=16,
        ),
    )
    _expect_error(
        "partial_full_attention_zero_bits",
        ValueError,
        ArchitectureProfile(
            model_ref="partial-model",
            backend_ref="diagnostic-exact",
            template_ref="t",
            attention_class="full_attention",
            layers_total=36,
            layers_full_attention=36,
            sliding_window_tokens=0,
            kv_heads=8,
            head_dim=128,
            bits_key=0,
            bits_value=0,
            max_positions=40960,
            cache_block_size=16,
        ),
    )
    _expect_error(
        "partial_full_attention_zero_kv_heads",
        ValueError,
        ArchitectureProfile(
            model_ref="partial-model",
            backend_ref="diagnostic-exact",
            template_ref="t",
            attention_class="full_attention",
            layers_total=36,
            layers_full_attention=36,
            sliding_window_tokens=0,
            kv_heads=0,
            head_dim=128,
            bits_key=16,
            bits_value=16,
            max_positions=40960,
            cache_block_size=16,
        ),
    )
    _expect_error(
        "partial_sliding_window_zero_window",
        ValueError,
        ArchitectureProfile(
            model_ref="partial-swa",
            backend_ref="diagnostic-exact",
            template_ref="t",
            attention_class="sliding_window",
            layers_total=32,
            layers_full_attention=32,
            sliding_window_tokens=0,
            kv_heads=8,
            head_dim=128,
            bits_key=16,
            bits_value=16,
            max_positions=32768,
            cache_block_size=16,
        ),
    )

    # Pure recurrent model with 0 full-attention layers and fixed recurrent state
    pure_recurrent = ArchitectureProfile(
        model_ref="pure-recurrent-ref",
        backend_ref="diagnostic-exact",
        template_ref="t",
        attention_class="hybrid_recurrent",
        layers_total=32,
        layers_full_attention=0,
        sliding_window_tokens=0,
        kv_heads=0,
        head_dim=0,
        bits_key=0,
        bits_value=0,
        max_positions=131072,
        cache_block_size=16,
        recurrent_state_bytes=16 * 1024 * 1024,
    )
    pure_rec_bytes = kv_payload_bytes(65536, pure_recurrent)
    _require(pure_rec_bytes == 16 * 1024 * 1024, 'KV diagnostic check failed: pure_rec_bytes == 16 * 1024 * 1024')

    # Sliding window caps at window size
    swa_profile = ArchitectureProfile(
        model_ref="swa-ref",
        backend_ref="diagnostic-exact",
        template_ref="t",
        attention_class="sliding_window",
        layers_total=32,
        layers_full_attention=32,
        sliding_window_tokens=4096,
        kv_heads=8,
        head_dim=128,
        bits_key=16,
        bits_value=16,
        max_positions=65536,
        cache_block_size=16,
    )
    swa_4k = kv_payload_bytes(4096, swa_profile)
    swa_64k = kv_payload_bytes(65536, swa_profile)
    _require(swa_4k == swa_64k, 'KV diagnostic check failed: swa_4k == swa_64k')

    # Asymmetric K/V bit widths (K=FP8, V=INT4)
    asym_profile = ArchitectureProfile(
        model_ref="asym-kv-ref",
        backend_ref="diagnostic-exact",
        template_ref="t",
        attention_class="full_attention",
        layers_total=36,
        layers_full_attention=36,
        sliding_window_tokens=0,
        kv_heads=8,
        head_dim=128,
        bits_key=8,
        bits_value=4,
        max_positions=40960,
        cache_block_size=16,
    )
    asym_16k = kv_payload_bytes(16384, asym_profile)
    _require(asym_16k == _oracle_full_attention_bytes(16384, 36, 8, 128, 8, 4), 'KV diagnostic check failed: asym_16k == _oracle_full_attention_bytes(16384, 36, 8, 128, 8, 4)')

    return {
        "rows": rows,
        "row_count": len(rows),
        "comparison_32k_bf16": {
            "qwen3_8b_bytes": qwen3_32k,
            "qwen3_8b_gib": _gib_str(qwen3_32k),
            "qwen35_27b_full_attention_bytes": qwen35_32k,
            "qwen35_27b_full_attention_gib": _gib_str(qwen35_32k),
            "reduction_fraction": f"{reduction_frac.numerator}/{reduction_frac.denominator}",
            "reduction_pct": f"{float(reduction_frac * 100):.2f}%",
            "note": (
                "Growing full-attention portion only; NOT a claim of lower total memory, "
                "lower compute, or higher speed."
            ),
        },
        "guardrails": guardrails,
        "pure_recurrent_fixed_state_bytes": pure_rec_bytes,
        "sliding_window_cap_check": {
            "window_tokens": 4096,
            "bytes_at_4k": swa_4k,
            "bytes_at_64k": swa_64k,
            "capped": swa_4k == swa_64k,
        },
        "asymmetric_kv_bits_check": {
            "bits_key": 8,
            "bits_value": 4,
            "bytes_at_16k": asym_16k,
            "gib_at_16k": _gib_str(asym_16k),
        },
    }


def _target(**over: Any) -> RenderTarget:
    base: dict[str, Any] = {
        "provider": "prov-a",
        "model": "Qwen/Qwen3-8B",
        "chat_template_id": "qwen3-chat-v1",
        "tokenizer_id": "qwen3-tok-v1",
        "cache_block_size": 16,
        "consolidated_revision": 7,
    }
    base.update(over)
    return RenderTarget(**base)


def _checkpoint(seq: int) -> Checkpoint:
    return Checkpoint(f"cp{seq}", "main", "ab" * 32, seq, 3)


def _user_msg(text: str) -> Message:
    return Message(
        "user",
        (Part.text_part(text, provenance="user_authored", authority="user"),),
    )


def _note(rid: str, summary: str, rev: int = 2) -> StateNote:
    return StateNote(rid, "task", "active", summary, rev, "system", ("ev-1",))


def _stream(proj: Any) -> list[int]:
    ids: list[int] = []
    for m in proj.messages:
        base = int.from_bytes(
            hashlib.sha256(m.text.encode("utf-8")).digest()[:4], "big"
        )
        ids.extend([base] * max(1, len(m.text) // 4))
    return ids


def run_kv09() -> dict[str, Any]:
    # 1. Synthetic 65536-token stream edits through projection_diff + reusable_prefix
    old_ids = list(range(ORIGINAL_LEN))
    base_proj = render(
        _checkpoint(1),
        EvidenceView(pinned=(PinnedItem("p1", "pin"),)),
        Envelope(messages=(_user_msg("base"),), provider="prov-a"),
        _target(),
        system_prompt="You are a careful assistant.",
        tool_schemas=("tool_a",),
    )
    cand_proj = render(
        _checkpoint(2),
        EvidenceView(pinned=(PinnedItem("p1", "pin"),)),
        Envelope(messages=(_user_msg("edited"),), provider="prov-a"),
        _target(),
        system_prompt="You are a careful assistant.",
        tool_schemas=("tool_a",),
    )

    edit_rows: list[dict[str, Any]] = []
    for block_size in BLOCK_SIZES:
        for pos in EDIT_POSITIONS:
            candidate_ids = old_ids[:pos] + [-1] + old_ids[pos + EDIT_SKIP + 1:]
            _require(len(candidate_ids) == CANDIDATE_LEN, 'KV diagnostic check failed: len(candidate_ids) == CANDIDATE_LEN')
            change = projection_diff(
                base_proj,
                cand_proj,
                tokenizer_ref="qwen3-tok-v1",
                provider_tokens=(old_ids, candidate_ids),
            )
            _require(change.exact is True, 'KV diagnostic check failed: change.exact is True')
            _require(change.index == pos, 'KV diagnostic check failed: change.index == pos')
            reuse = reusable_prefix(
                total_tokens=len(candidate_ids),
                earliest_changed_token=change.index,
                cache_block_size=block_size,
                identity_matches=True,
            )
            expected_eligible = (pos // block_size) * block_size
            _require(reuse.eligible_tokens == expected_eligible, 'KV diagnostic check failed: reuse.eligible_tokens == expected_eligible')
            _require(reuse.unmatched_tokens == CANDIDATE_LEN - expected_eligible, 'KV diagnostic check failed: reuse.unmatched_tokens == CANDIDATE_LEN - expected_eligible')
            edit_rows.append({
                "block_size": block_size,
                "edit_start": pos,
                "diff_index": change.index,
                "diff_exact": change.exact,
                "diff_reason": change.reason,
                "eligible_tokens": reuse.eligible_tokens,
                "unmatched_tokens": reuse.unmatched_tokens,
                "cache_state": reuse.state,
            })

    # Append 4096 and remove tail 16384
    append_tail_rows: list[dict[str, Any]] = []
    for block_size in BLOCK_SIZES:
        appended = old_ids + list(range(ORIGINAL_LEN, ORIGINAL_LEN + 4096))
        ch_app = projection_diff(
            base_proj,
            cand_proj,
            tokenizer_ref="qwen3-tok-v1",
            provider_tokens=(old_ids, appended),
        )
        ru_app = reusable_prefix(
            total_tokens=len(appended),
            earliest_changed_token=ch_app.index,
            cache_block_size=block_size,
            identity_matches=True,
        )
        _require(ru_app.eligible_tokens == ORIGINAL_LEN, 'KV diagnostic check failed: ru_app.eligible_tokens == ORIGINAL_LEN')
        append_tail_rows.append({
            "case": "append_4096",
            "block_size": block_size,
            "total_tokens": len(appended),
            "diff_index": ch_app.index,
            "eligible_tokens": ru_app.eligible_tokens,
            "unmatched_tokens": ru_app.unmatched_tokens,
            "cache_state": ru_app.state,
        })

        truncated = old_ids[:CANDIDATE_LEN]
        ch_trunc = projection_diff(
            base_proj,
            cand_proj,
            tokenizer_ref="qwen3-tok-v1",
            provider_tokens=(old_ids, truncated),
        )
        ru_trunc = reusable_prefix(
            total_tokens=len(truncated),
            earliest_changed_token=ch_trunc.index,
            cache_block_size=block_size,
            identity_matches=True,
        )
        _require(ru_trunc.eligible_tokens == CANDIDATE_LEN, 'KV diagnostic check failed: ru_trunc.eligible_tokens == CANDIDATE_LEN')
        append_tail_rows.append({
            "case": "remove_tail_16384",
            "block_size": block_size,
            "total_tokens": len(truncated),
            "diff_index": ch_trunc.index,
            "eligible_tokens": ru_trunc.eligible_tokens,
            "unmatched_tokens": ru_trunc.unmatched_tokens,
            "cache_state": ru_trunc.state,
        })

    # 2. Append-only sparse_state_notes preserves stable_prefix AND history_window
    env = Envelope(
        messages=(_user_msg("turn one " * 20), _user_msg("turn two " * 20)),
        provider="prov-a",
    )
    pa = render(
        _checkpoint(1),
        EvidenceView(
            pinned=(PinnedItem("p1", "keep byte-exact"),),
            active_snapshot=(_note("s1", "frozen snapshot"),),
            sparse_notes=(_note("n1", "initial sparse note"),),
        ),
        env,
        _target(),
        system_prompt="Stable system prompt. " * 4,
        tool_schemas=("read", "write"),
    )
    pb = render(
        _checkpoint(2),
        EvidenceView(
            pinned=(PinnedItem("p1", "keep byte-exact"),),
            active_snapshot=(_note("s1", "frozen snapshot"),),
            sparse_notes=(
                _note("n1", "initial sparse note"),
                _note("n2", "appended sparse note"),
            ),
        ),
        env,
        _target(),
        system_prompt="Stable system prompt. " * 4,
        tool_schemas=("read", "write"),
    )
    sa = _stream(pa)
    sb = _stream(pb)
    ch_sparse_exact = projection_diff(
        pa, pb, tokenizer_ref="qwen3-tok-v1", provider_tokens=(sa, sb)
    )
    ch_sparse_cons = projection_diff(pa, pb, tokenizer_ref="qwen3-tok-v1")
    sp_a, hw_a, sn_a = pa.layout_map
    sp_b, hw_b, sn_b = pb.layout_map
    stable_identical = (
        pa.messages[sp_a.start_message:sp_a.end_message]
        == pb.messages[sp_b.start_message:sp_b.end_message]
        and sp_a.digest == sp_b.digest
    )
    history_identical = (
        pa.messages[hw_a.start_message:hw_a.end_message]
        == pb.messages[hw_b.start_message:hw_b.end_message]
        and hw_a.digest == hw_b.digest
    )
    _require(stable_identical is True, 'KV diagnostic check failed: stable_identical is True')
    _require(history_identical is True, 'KV diagnostic check failed: history_identical is True')
    _require(sn_a.digest != sn_b.digest, 'KV diagnostic check failed: sn_a.digest != sn_b.digest')
    _require(ch_sparse_exact.index == len(sa), 'KV diagnostic check failed: ch_sparse_exact.index == len(sa)')
    _require(ch_sparse_exact.exact is True, 'KV diagnostic check failed: ch_sparse_exact.exact is True')
    _require(ch_sparse_cons.index == 0, 'KV diagnostic check failed: ch_sparse_cons.index == 0')
    _require(ch_sparse_cons.exact is False, 'KV diagnostic check failed: ch_sparse_cons.exact is False')

    sparse_append_check = {
        "stable_prefix_identical": stable_identical,
        "history_window_identical": history_identical,
        "sparse_section_changed": sn_a.digest != sn_b.digest,
        "prev_stream_tokens": len(sa),
        "new_stream_tokens": len(sb),
        "exact_diff_index": ch_sparse_exact.index,
        "exact_diff_reason": ch_sparse_exact.reason,
        "conservative_diff_index": ch_sparse_cons.index,
        "conservative_diff_reason": ch_sparse_cons.reason,
        "invalidated_prefix_tokens": len(sa) - ch_sparse_exact.index,
    }

    # 3. Incompatible identities gate reuse to 0
    base_id = CacheIdentity(
        model_ref="Qwen/Qwen3-8B",
        backend_ref="vllm-0",
        template_ref="qwen3-chat-v1",
        adapter_ref="none",
        scope="tenant-a/session-1",
        modality="text",
        codec="qwen3-tok-v1",
    )
    identity_rows: list[dict[str, Any]] = []
    for field in (
        "model_ref",
        "backend_ref",
        "template_ref",
        "adapter_ref",
        "scope",
        "modality",
        "codec",
    ):
        mutated = CacheIdentity(**{**base_id.__dict__, field: getattr(base_id, field) + "-alt"})
        matches = base_id.matches(mutated)
        ru = reusable_prefix(
            total_tokens=CANDIDATE_LEN,
            earliest_changed_token=32768,
            cache_block_size=16,
            identity_matches=matches,
        )
        _require(matches is False, 'KV diagnostic check failed: matches is False')
        _require(ru.eligible_tokens == 0, 'KV diagnostic check failed: ru.eligible_tokens == 0')
        _require(ru.state == "cold", 'KV diagnostic check failed: ru.state == "cold"')
        identity_rows.append({
            "changed_field": field,
            "identity_matches": matches,
            "eligible_tokens": ru.eligible_tokens,
            "unmatched_tokens": ru.unmatched_tokens,
            "cache_state": ru.state,
        })

    # Also test projection.diff declared prefix-input invalidations
    prefix_input_rows: list[dict[str, Any]] = []
    for label, other_proj in (
        (
            "system_prompt",
            render(
                _checkpoint(2),
                EvidenceView(pinned=(PinnedItem("p1", "pin"),)),
                Envelope(messages=(_user_msg("base"),), provider="prov-a"),
                _target(),
                system_prompt="Different system prompt.",
                tool_schemas=("tool_a",),
            ),
        ),
        (
            "tool_schemas",
            render(
                _checkpoint(2),
                EvidenceView(pinned=(PinnedItem("p1", "pin"),)),
                Envelope(messages=(_user_msg("base"),), provider="prov-a"),
                _target(),
                system_prompt="You are a careful assistant.",
                tool_schemas=("tool_b",),
            ),
        ),
        (
            "chat_template_id",
            render(
                _checkpoint(2),
                EvidenceView(pinned=(PinnedItem("p1", "pin"),)),
                Envelope(messages=(_user_msg("base"),), provider="prov-a"),
                _target(chat_template_id="qwen3-chat-v2"),
                system_prompt="You are a careful assistant.",
                tool_schemas=("tool_a",),
            ),
        ),
        (
            "tokenizer_id",
            render(
                _checkpoint(2),
                EvidenceView(pinned=(PinnedItem("p1", "pin"),)),
                Envelope(messages=(_user_msg("base"),), provider="prov-a"),
                _target(tokenizer_id="qwen3-tok-v2"),
                system_prompt="You are a careful assistant.",
                tool_schemas=("tool_a",),
            ),
        ),
    ):
        ch = projection_diff(
            base_proj,
            other_proj,
            tokenizer_ref="qwen3-tok-v1",
            provider_tokens=(old_ids, old_ids),
        )
        ru = reusable_prefix(
            total_tokens=ORIGINAL_LEN,
            earliest_changed_token=ch.index,
            cache_block_size=16,
            identity_matches=True,
        )
        _require(ch.index == 0 and ch.exact is True and ru.eligible_tokens == 0, 'KV diagnostic check failed: ch.index == 0 and ch.exact is True and ru.eligible_tokens == 0')
        prefix_input_rows.append({
            "changed_input": label,
            "diff_index": ch.index,
            "diff_exact": ch.exact,
            "diff_reason": ch.reason,
            "eligible_tokens": ru.eligible_tokens,
        })

    # 4. Overlapping edits at 4096 and 32768 -> single-count union
    edits = (4096, 32768)
    independent_sum = sum(ORIGINAL_LEN - p for p in edits)
    union_charge = joint_suffix_charge(edits, ORIGINAL_LEN)
    overcount_frac = Fraction(independent_sum - union_charge, union_charge)
    _require(independent_sum == 94208, 'KV diagnostic check failed: independent_sum == 94208')
    _require(union_charge == 61440, 'KV diagnostic check failed: union_charge == 61440')
    _require(overcount_frac == Fraction(8, 15), 'KV diagnostic check failed: overcount_frac == Fraction(8, 15)')

    overlap_check = {
        "original_tokens": ORIGINAL_LEN,
        "edits_at": list(edits),
        "independent_suffix_sum": independent_sum,
        "union_suffix_charge": union_charge,
        "overcount_tokens": independent_sum - union_charge,
        "overcount_fraction": f"{overcount_frac.numerator}/{overcount_frac.denominator}",
        "overcount_pct": f"{float(overcount_frac * 100):.2f}%",
    }

    # 5. Volatile wrapper ahead of prefix kills reuse
    wrapped_sys = render(
        _checkpoint(2),
        EvidenceView(pinned=(PinnedItem("p1", "pin"),)),
        Envelope(messages=(_user_msg("base"),), provider="prov-a"),
        _target(),
        system_prompt="[ts=1735776001] You are a careful assistant.",
        tool_schemas=("tool_a",),
    )
    ch_wrap_sys = projection_diff(
        base_proj, wrapped_sys, tokenizer_ref="qwen3-tok-v1", provider_tokens=(old_ids, old_ids)
    )
    ru_wrap_sys = reusable_prefix(
        total_tokens=ORIGINAL_LEN,
        earliest_changed_token=ch_wrap_sys.index,
        cache_block_size=16,
        identity_matches=True,
    )
    _require(ch_wrap_sys.index == 0 and ru_wrap_sys.eligible_tokens == 0, 'KV diagnostic check failed: ch_wrap_sys.index == 0 and ru_wrap_sys.eligible_tokens == 0')

    wrapped_stream = [999999] + old_ids[:-1]
    ch_wrap_tok = projection_diff(
        base_proj,
        cand_proj,
        tokenizer_ref="qwen3-tok-v1",
        provider_tokens=(old_ids, wrapped_stream),
    )
    ru_wrap_tok = reusable_prefix(
        total_tokens=len(wrapped_stream),
        earliest_changed_token=ch_wrap_tok.index,
        cache_block_size=16,
        identity_matches=True,
    )
    _require(ch_wrap_tok.index == 0 and ru_wrap_tok.eligible_tokens == 0, 'KV diagnostic check failed: ch_wrap_tok.index == 0 and ru_wrap_tok.eligible_tokens == 0')

    volatile_wrapper_check = {
        "system_prompt_wrapper": {
            "diff_index": ch_wrap_sys.index,
            "diff_reason": ch_wrap_sys.reason,
            "eligible_tokens": ru_wrap_sys.eligible_tokens,
            "cache_state": ru_wrap_sys.state,
        },
        "leading_token_wrapper": {
            "diff_index": ch_wrap_tok.index,
            "diff_reason": ch_wrap_tok.reason,
            "eligible_tokens": ru_wrap_tok.eligible_tokens,
            "cache_state": ru_wrap_tok.state,
        },
    }

    # 6. Unknown cache state prices as uncached (conservative ADT03)
    unk = unknown_prefix(CANDIDATE_LEN)
    _require(unk.state == "unknown" and unk.eligible_tokens == 0 and unk.verified is False, 'KV diagnostic check failed: unk.state == "unknown" and unk.eligible_tokens == 0 and unk.verified is False')
    cost_checks: list[dict[str, Any]] = []
    htxn = HostTransaction(
        action="compact",
        content_digest="ab" * 32,
        rendered_tokens=CANDIDATE_LEN,
        verified_prefix_tokens=32768,
        rebuild_tokens=16384,
    )
    for prof in (CLOUD_CACHED, LOCAL_SINGLE_STREAM, LOCAL_CONCURRENT, MEMORY_CONSTRAINED):
        warm_cost = transaction_cost(
            profile=prof,
            reused_tokens=32768,
            reprocessed_tokens=0,
            suffix_rebuilt_tokens=16384,
            cache_state="warm",
        )
        cold_cost = transaction_cost(
            profile=prof,
            reused_tokens=32768,
            reprocessed_tokens=0,
            suffix_rebuilt_tokens=16384,
            cache_state="cold",
        )
        unk_cost = transaction_cost(
            profile=prof,
            reused_tokens=32768,
            reprocessed_tokens=0,
            suffix_rebuilt_tokens=16384,
            cache_state="unknown",
        )
        stale_cost = transaction_cost(
            profile=prof,
            reused_tokens=32768,
            reprocessed_tokens=0,
            suffix_rebuilt_tokens=16384,
            cache_state="stale",
        )
        _require(cold_cost == unk_cost == stale_cost > warm_cost, 'KV diagnostic check failed: cold_cost == unk_cost == stale_cost > warm_cost')
        _require(htxn.net_cost(prof, "warm") == warm_cost, 'KV diagnostic check failed: htxn.net_cost(prof, "warm") == warm_cost')
        _require(htxn.net_cost(prof, "unknown") == unk_cost, 'KV diagnostic check failed: htxn.net_cost(prof, "unknown") == unk_cost')
        _require(htxn.net_cost(prof, "stale") == stale_cost, 'KV diagnostic check failed: htxn.net_cost(prof, "stale") == stale_cost')
        cost_checks.append({
            "profile": prof.name,
            "warm_utok": warm_cost,
            "cold_utok": cold_cost,
            "unknown_utok": unk_cost,
            "stale_utok": stale_cost,
            "unknown_equals_cold": unk_cost == cold_cost,
            "stale_equals_cold": stale_cost == cold_cost,
            "host_tx_agrees": (
                htxn.net_cost(prof, "warm") == warm_cost
                and htxn.net_cost(prof, "unknown") == unk_cost
                and htxn.net_cost(prof, "stale") == stale_cost
            ),
        })

    return {
        "edit_rows": edit_rows,
        "append_tail_rows": append_tail_rows,
        "sparse_append_check": sparse_append_check,
        "identity_mismatch_rows": identity_rows,
        "prefix_input_invalidation_rows": prefix_input_rows,
        "overlap_check": overlap_check,
        "volatile_wrapper_check": volatile_wrapper_check,
        "unknown_prefix": {
            "state": unk.state,
            "eligible_tokens": unk.eligible_tokens,
            "unmatched_tokens": unk.unmatched_tokens,
            "verified": unk.verified,
        },
        "adt03_cost_checks": cost_checks,
    }


def _lf_sha256(path: Path) -> str:
    data = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(data).hexdigest()


def script_sha256() -> str:
    return _lf_sha256(Path(__file__))


def build_report() -> dict[str, Any]:
    return {
        "schema": "tameru.kv08-09-diagnostic-report/1",
        "script_sha256": script_sha256(),
        "evidence_class": "offline_synthetic_exact_arithmetic",
        "gpu_used": False,
        "network_used": False,
        "unmeasured_live_experiments": [
            "KV01-KV07 (live KV quantisation quality/speed/memory on real backend)",
            "KV08-09 live GPU/serving qualification (actual allocated blocks, counters, TTFT, TPS)",
            "KV10 (QUEST-like sparse read vs full attention read)",
            "KV11 (CacheBlend/Leyline non-prefix recomputation/edits)",
            "KV12 (keep resident vs offload/reload vs recompute during tool waits)",
            "KV13 (observed lifecycle-aware advisory scheduling)",
        ],
        "fixed_in_branch": [
            "src/tameru/context_planner/v2/cost.py — transaction_cost uses the verified allowlist ('warm', 'partial') and documents that every other cache state is priced uncached.",
            "src/tameru/context_planner/v2/capability.py — full_attention_bytes_per_position and kv_payload_bytes reject latent/unknown attention classes and incomplete/zero geometry; pure hybrid_recurrent requires positive recurrent_state_bytes.",
        ],
        "gaps_flagged_not_fixed": [
            "src/tameru/runtime/session.py:1434 — passes only (self._tokenizer_ref == self._target.tokenizer_id) as identity_matches instead of full CacheIdentity comparison (model, backend, template, adapter, scope, modality, codec). Outside this branch's edit scope.",
            "src/tameru/context_planner/v2/cache.py:17-29 — CacheIdentity has no dedicated tokenizer_ref or position_scheme field (positions is length axis, tokenizer must ride codec/template_ref).",
            "src/tameru/context_planner/v2/cache.py:66-72 — reusable_prefix always sets verified=True and does not propagate EarliestChange.exact from projection.diff.",
            "src/tameru/context_planner/v2/capability.py:28-44 — ArchitectureProfile lacks separate key_head_dim/value_head_dim, per-layer local/global window splits, quantization scale/metadata overhead bytes, and a recurrent_state_unknown flag (0 conflates excluded vs measured zero).",
            "src/tameru/projection/diff.py:88-96 — diff() checks prefix_inputs only, not target.model/target.provider (callers must gate with CacheIdentity separately; intentional per test_diff_matching_digest_does_not_hide_token_differences).",
        ],
        "kv08": run_kv08(),
        "kv09": run_kv09(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Write JSON report to PATH (default: stdout; tracked result.json untouched).",
    )
    output.add_argument(
        "--check",
        action="store_true",
        help="Compare fresh deterministic report with committed result.json without writing.",
    )
    args = parser.parse_args()
    report = build_report()
    rendered = json.dumps(report, indent=2, sort_keys=False) + "\n"
    if args.check:
        committed = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
        if committed != report:
            print(
                f"{REPORT_PATH} does not match the deterministic generator output; "
                "rerun with --out to regenerate it",
                file=sys.stderr,
            )
            return 1
        print(f"{REPORT_PATH} matches deterministic generator output")
    elif args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        print(f"Wrote {args.out}")
    else:
        sys.stdout.write(rendered)
    if args.check or args.out is not None:
        print(f"KV08 rows: {report['kv08']['row_count']}, guardrails: {len(report['kv08']['guardrails'])}")
        print(
            f"KV09 edit rows: {len(report['kv09']['edit_rows'])}, "
            f"identity mismatch rows: {len(report['kv09']['identity_mismatch_rows'])}, "
            f"overlap overcount avoided: {report['kv09']['overlap_check']['overcount_pct']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
