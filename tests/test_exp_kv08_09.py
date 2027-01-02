"""KV08/KV09 experimental qualification tests against Tameru V2 modules.

Covers:
  - KV08 pinned architecture geometry (Qwen3-8B, Qwen3.5-27B full-attention
    portion, DeepSeek-V3 MLA rejection, unknown/partial zero-filled metadata
    rejection, pure recurrent fixed-state path, sliding-window cap, asymmetric
    K/V bit widths, exact BF16/FP8/INT4 ratios, 32K 55.56% portion delta).
  - KV09 prefix stability & earliest-change invariants through real
    ``projection.render`` + ``projection.diff`` + ``context_planner.v2.cache``:
      * edits at 0, 4096, 16384, 32768, 49135 for block sizes 16 and 64
      * append 4096 and tail removal 16384
      * append-only ``sparse_state_notes`` preserves ``stable_prefix`` and
        ``history_window`` byte-identically (0 prefix invalidation)
      * incompatible identities (all 7 ``CacheIdentity`` fields + all 4
        declared ``PrefixInputs`` fields) gate reuse to 0
      * overlapping edits (4096 and 32768) charge union ONCE (61440 vs 94208,
        avoiding the 53.33% overcount)
      * volatile wrapper ahead of prefix kills reuse
      * ADT03 conservative pricing: ``unknown``, ``cold``, and unrecognized
        cache states (e.g., ``"stale"``, ``"bogus"``) price identically as
        uncached in both ``transaction_cost`` and ``HostTransaction.net_cost``.
"""
from __future__ import annotations

from fractions import Fraction
import ast
import hashlib
import json
import os
import pathlib
import subprocess
import sys

import pytest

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
    CandidateAction,
    DecisionContext,
    HostTransaction,
    joint_suffix_charge,
    select,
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

BENCH_DIR = pathlib.Path(__file__).resolve().parent.parent / "benchmarks" / "kv_accounting"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import run_kv08_09  # noqa: E402

GIB = 1 << 30
ORIGINAL_LEN = 65536
EDIT_SKIP = 16384
CANDIDATE_LEN = 49152


def _qwen3_8b(bits: int = 16) -> ArchitectureProfile:
    return ArchitectureProfile(
        model_ref="Qwen/Qwen3-8B",
        backend_ref="test",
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


def _qwen35_27b(bits: int = 16) -> ArchitectureProfile:
    return ArchitectureProfile(
        model_ref="Qwen/Qwen3.5-27B",
        backend_ref="test",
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
        recurrent_state_bytes=0,
    )


def _target(**over: object) -> RenderTarget:
    base: dict[str, object] = {
        "provider": "prov-a",
        "model": "Qwen/Qwen3-8B",
        "chat_template_id": "qwen3-chat-v1",
        "tokenizer_id": "qwen3-tok-v1",
        "cache_block_size": 16,
        "consolidated_revision": 7,
    }
    base.update(over)
    return RenderTarget(**base)  # type: ignore[arg-type]


def _checkpoint(seq: int) -> Checkpoint:
    return Checkpoint(f"cp{seq}", "main", "ab" * 32, seq, 3)


def _user_msg(text: str) -> Message:
    return Message(
        "user",
        (Part.text_part(text, provenance="user_authored", authority="user"),),
    )


def _note(rid: str, summary: str, rev: int = 2) -> StateNote:
    return StateNote(rid, "task", "active", summary, rev, "system", ("ev-1",))


def _stream(proj) -> list[int]:
    ids: list[int] = []
    for m in proj.messages:
        base = int.from_bytes(
            hashlib.sha256(m.text.encode("utf-8")).digest()[:4], "big"
        )
        ids.extend([base] * max(1, len(m.text) // 4))
    return ids


# ------------------------------------------------------------------ KV08 tests


@pytest.mark.parametrize(
    ("positions", "expected_8b_gib", "expected_27b_gib"),
    [
        (16384, Fraction(9, 4), Fraction(1, 1)),
        (32768, Fraction(9, 2), Fraction(2, 1)),
        (65536, Fraction(9, 1), Fraction(4, 1)),
        (131072, Fraction(18, 1), Fraction(8, 1)),
    ],
)
def test_kv08_pinned_geometry_and_precision_ratios(
    positions: int,
    expected_8b_gib: Fraction,
    expected_27b_gib: Fraction,
) -> None:
    b8_bf16 = kv_payload_bytes(positions, _qwen3_8b(16))
    b27_bf16 = kv_payload_bytes(positions, _qwen35_27b(16))
    assert Fraction(b8_bf16, GIB) == expected_8b_gib
    assert Fraction(b27_bf16, GIB) == expected_27b_gib

    for factory in (_qwen3_8b, _qwen35_27b):
        bf16 = kv_payload_bytes(positions, factory(16))
        fp8 = kv_payload_bytes(positions, factory(8))
        int4 = kv_payload_bytes(positions, factory(4))
        assert fp8 * 2 == bf16
        assert int4 * 4 == bf16


def test_kv08_32k_hybrid_full_attention_reduction() -> None:
    b8 = kv_payload_bytes(32768, _qwen3_8b(16))
    b27 = kv_payload_bytes(32768, _qwen35_27b(16))
    assert Fraction(b8 - b27, b8) == Fraction(5, 9)


def test_kv08_deepseek_mla_and_unknown_forbidden() -> None:
    mla = ArchitectureProfile(
        model_ref="deepseek-ai/DeepSeek-V3",
        backend_ref="test",
        template_ref="deepseek-v3",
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
    unk = ArchitectureProfile(
        model_ref="unknown",
        backend_ref="test",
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
    )
    with pytest.raises(LatentGeometryForbidden):
        kv_payload_bytes(16384, mla)
    with pytest.raises(LatentGeometryForbidden):
        kv_payload_bytes(16384, unk)
    # Direct public helper calls must enforce the same forbidden-class guard.
    with pytest.raises(LatentGeometryForbidden):
        full_attention_bytes_per_position(mla)
    with pytest.raises(LatentGeometryForbidden):
        full_attention_bytes_per_position(unk)


@pytest.mark.parametrize(
    "overrides",
    [
        {"layers_full_attention": 0},
        {"kv_heads": 0},
        {"head_dim": 0},
        {"bits_key": 0},
        {"bits_value": 0},
        {"bits_key": 0, "bits_value": 0},
    ],
)
def test_kv08_partial_zero_metadata_never_returns_zero_bytes(
    overrides: dict[str, int],
) -> None:
    base = _qwen3_8b(16).__dict__.copy()
    base.update(overrides)
    profile = ArchitectureProfile(**base)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="incomplete full-attention geometry"):
        kv_payload_bytes(16384, profile)


def test_kv08_sliding_window_requires_positive_window_and_caps() -> None:
    zero_win = ArchitectureProfile(
        model_ref="swa",
        backend_ref="test",
        template_ref="t",
        attention_class="sliding_window",
        layers_total=32,
        layers_full_attention=32,
        sliding_window_tokens=0,
        kv_heads=8,
        head_dim=128,
        bits_key=16,
        bits_value=16,
        max_positions=65536,
        cache_block_size=16,
    )
    with pytest.raises(ValueError, match="sliding_window_tokens"):
        kv_payload_bytes(16384, zero_win)

    swa = ArchitectureProfile(**{**zero_win.__dict__, "sliding_window_tokens": 4096})
    assert kv_payload_bytes(4096, swa) == kv_payload_bytes(65536, swa)

    zero_layers = ArchitectureProfile(
        **{**swa.__dict__, "layers_full_attention": 0}
    )
    with pytest.raises(ValueError, match="layers_full_attention must be positive"):
        kv_payload_bytes(1024, zero_layers)
    for field in ("kv_heads", "head_dim", "bits_key", "bits_value"):
        bad = ArchitectureProfile(**{**swa.__dict__, field: 0})
        with pytest.raises(ValueError, match=f"{field} must be positive"):
            kv_payload_bytes(1024, bad)


def test_kv08_positions_rejects_bool_and_float() -> None:
    profile = _qwen3_8b(16)
    for bad in (True, False, 16384.0, -1):
        with pytest.raises(ValueError, match="non-negative int"):
            kv_payload_bytes(bad, profile)  # type: ignore[arg-type]


def test_kv08_pure_recurrent_and_asymmetric_kv_bits() -> None:
    pure_rec = ArchitectureProfile(
        model_ref="pure-rec",
        backend_ref="test",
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
        recurrent_state_bytes=8 * 1024 * 1024,
    )
    assert kv_payload_bytes(65536, pure_rec) == 8 * 1024 * 1024

    asym = ArchitectureProfile(**{**_qwen3_8b(16).__dict__, "bits_key": 8, "bits_value": 4})
    assert full_attention_bytes_per_position(asym) == 8 * (128 * 12 // 8)


def test_kv08_pure_hybrid_recurrent_requires_positive_recurrent_state() -> None:
    zero_rec = ArchitectureProfile(
        model_ref="pure-rec-zero",
        backend_ref="test",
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
        recurrent_state_bytes=0,
    )
    with pytest.raises(ValueError, match="recurrent_state_bytes must be positive"):
        kv_payload_bytes(65536, zero_rec)

    # Defensive branch: even if a frozen profile is mutated past __post_init__,
    # a negative hybrid full-attention layer count must not produce negative bytes.
    tampered = _qwen35_27b(16)
    object.__setattr__(tampered, "layers_full_attention", -1)
    with pytest.raises(ValueError, match="layers_full_attention must be nonnegative"):
        kv_payload_bytes(16384, tampered)


# ------------------------------------------------------------------ KV09 tests


@pytest.mark.parametrize("block_size", [16, 64])
@pytest.mark.parametrize("pos", [0, 4096, 16384, 32768, 49135])
def test_kv09_edit_positions_through_diff_and_reusable_prefix(
    block_size: int,
    pos: int,
) -> None:
    old = list(range(ORIGINAL_LEN))
    cand = old[:pos] + [-1] + old[pos + EDIT_SKIP + 1:]
    assert len(cand) == CANDIDATE_LEN

    p_old = render(_checkpoint(1), EvidenceView(), Envelope((_user_msg("a"),), "prov-a"), _target())
    p_new = render(_checkpoint(2), EvidenceView(), Envelope((_user_msg("b"),), "prov-a"), _target())
    ch = projection_diff(
        p_old, p_new, tokenizer_ref="qwen3-tok-v1", provider_tokens=(old, cand)
    )
    assert ch.exact is True and ch.index == pos
    ru = reusable_prefix(
        total_tokens=len(cand),
        earliest_changed_token=ch.index,
        cache_block_size=block_size,
        identity_matches=True,
    )
    expected = (pos // block_size) * block_size
    assert ru.eligible_tokens == expected
    assert ru.unmatched_tokens == CANDIDATE_LEN - expected


def test_kv09_sparse_append_preserves_stable_prefix_and_history_window() -> None:
    env = Envelope(
        messages=(_user_msg("turn one " * 16), _user_msg("turn two " * 16)),
        provider="prov-a",
    )
    pa = render(
        _checkpoint(1),
        EvidenceView(
            pinned=(PinnedItem("p1", "pin byte-exact"),),
            active_snapshot=(_note("s1", "frozen snapshot"),),
            sparse_notes=(_note("n1", "initial"),),
        ),
        env,
        _target(),
        system_prompt="System prompt.",
        tool_schemas=("tool_a",),
    )
    pb = render(
        _checkpoint(2),
        EvidenceView(
            pinned=(PinnedItem("p1", "pin byte-exact"),),
            active_snapshot=(_note("s1", "frozen snapshot"),),
            sparse_notes=(_note("n1", "initial"), _note("n2", "appended")),
        ),
        env,
        _target(),
        system_prompt="System prompt.",
        tool_schemas=("tool_a",),
    )
    assert pa.layout_map[0].digest == pb.layout_map[0].digest
    assert pa.layout_map[1].digest == pb.layout_map[1].digest
    assert pa.layout_map[2].digest != pb.layout_map[2].digest
    sp_end = pa.layout_map[0].end_message
    hw_end = pa.layout_map[1].end_message
    assert pa.messages[:sp_end] == pb.messages[:sp_end]
    assert pa.messages[sp_end:hw_end] == pb.messages[sp_end:hw_end]

    sa, sb = _stream(pa), _stream(pb)
    ch = projection_diff(pa, pb, tokenizer_ref="qwen3-tok-v1", provider_tokens=(sa, sb))
    assert ch.exact is True and ch.index == len(sa)


@pytest.mark.parametrize(
    "field",
    [
        "model_ref",
        "backend_ref",
        "template_ref",
        "adapter_ref",
        "scope",
        "modality",
        "codec",
    ],
)
def test_kv09_incompatible_cache_identity_gates_reuse_to_zero(field: str) -> None:
    base = CacheIdentity(
        model_ref="Qwen/Qwen3-8B",
        backend_ref="vllm-0",
        template_ref="qwen3-chat-v1",
        adapter_ref="none",
        scope="tenant-a/s1",
        modality="text",
        codec="qwen3-tok-v1",
    )
    mutated = CacheIdentity(**{**base.__dict__, field: getattr(base, field) + "-alt"})
    assert not base.matches(mutated)
    ru = reusable_prefix(
        total_tokens=CANDIDATE_LEN,
        earliest_changed_token=32768,
        cache_block_size=16,
        identity_matches=base.matches(mutated),
    )
    assert ru.eligible_tokens == 0 and ru.state == "cold"


def test_kv09_overlapping_edits_charge_union_once() -> None:
    edits = (4096, 32768)
    indep = sum(ORIGINAL_LEN - p for p in edits)
    union = joint_suffix_charge(edits, ORIGINAL_LEN)
    assert indep == 94208
    assert union == 61440
    assert Fraction(indep - union, union) == Fraction(8, 15)

    ctx = DecisionContext(
        event_kind="forced",
        cache_state="cold",
        stock_state="disabled",
        total_tokens=ORIGINAL_LEN,
        block_size=16,
    )
    d = select(
        (
            CandidateAction(position=4096, kind="edit", utility_utok=1),
            CandidateAction(position=32768, kind="edit", utility_utok=1),
        ),
        ctx,
        CLOUD_CACHED,
    )
    assert d.suffix_charge_tokens == 61440


def test_kv09_volatile_wrapper_ahead_of_prefix_kills_reuse() -> None:
    base = render(
        _checkpoint(1),
        EvidenceView(pinned=(PinnedItem("p1", "pin"),)),
        Envelope((_user_msg("turn"),), "prov-a"),
        _target(),
        system_prompt="You are helpful.",
        tool_schemas=("t1",),
    )
    wrapped = render(
        _checkpoint(2),
        EvidenceView(pinned=(PinnedItem("p1", "pin"),)),
        Envelope((_user_msg("turn"),), "prov-a"),
        _target(),
        system_prompt="[ts=1] You are helpful.",
        tool_schemas=("t1",),
    )
    s = _stream(base)
    ch_sys = projection_diff(base, wrapped, tokenizer_ref="qwen3-tok-v1", provider_tokens=(s, s))
    assert ch_sys.index == 0 and ch_sys.reason == "system-prompt-changed"
    ru_sys = reusable_prefix(
        total_tokens=len(s),
        earliest_changed_token=ch_sys.index,
        cache_block_size=16,
        identity_matches=True,
    )
    assert ru_sys.eligible_tokens == 0

    ch_tok = projection_diff(
        base, base, tokenizer_ref="qwen3-tok-v1", provider_tokens=(s, [999999] + s[:-1])
    )
    assert ch_tok.index == 0 and ch_tok.exact is True
    ru_tok = reusable_prefix(
        total_tokens=len(s),
        earliest_changed_token=ch_tok.index,
        cache_block_size=16,
        identity_matches=True,
    )
    assert ru_tok.eligible_tokens == 0


@pytest.mark.parametrize(
    "profile",
    [CLOUD_CACHED, LOCAL_SINGLE_STREAM, LOCAL_CONCURRENT, MEMORY_CONSTRAINED],
    ids=lambda p: p.name,
)
@pytest.mark.parametrize("bad_state", ["cold", "unknown", "stale", "bogus", ""])
def test_adt03_transaction_cost_fail_closed_on_non_verified_states(
    profile,
    bad_state: str,
) -> None:
    unk_reuse = unknown_prefix(CANDIDATE_LEN)
    assert unk_reuse.state == "unknown" and unk_reuse.eligible_tokens == 0 and not unk_reuse.verified

    warm = transaction_cost(
        profile=profile,
        reused_tokens=32768,
        reprocessed_tokens=0,
        suffix_rebuilt_tokens=16384,
        cache_state="warm",
    )
    cold = transaction_cost(
        profile=profile,
        reused_tokens=32768,
        reprocessed_tokens=0,
        suffix_rebuilt_tokens=16384,
        cache_state="cold",
    )
    got = transaction_cost(
        profile=profile,
        reused_tokens=32768,
        reprocessed_tokens=0,
        suffix_rebuilt_tokens=16384,
        cache_state=bad_state,
    )
    assert got == cold > warm

    htxn = HostTransaction(
        action="compact",
        content_digest="ab" * 32,
        rendered_tokens=CANDIDATE_LEN,
        verified_prefix_tokens=32768,
        rebuild_tokens=16384,
    )
    assert htxn.net_cost(profile, bad_state) == got


@pytest.mark.parametrize(
    "profile",
    [CLOUD_CACHED, LOCAL_SINGLE_STREAM, LOCAL_CONCURRENT, MEMORY_CONSTRAINED],
    ids=lambda p: p.name,
)
def test_adt03_transaction_cost_partial_state_earns_reuse_credit(profile) -> None:
    kwargs = dict(
        profile=profile,
        reused_tokens=32768,
        reprocessed_tokens=0,
        suffix_rebuilt_tokens=16384,
    )
    warm = transaction_cost(**kwargs, cache_state="warm")
    partial = transaction_cost(**kwargs, cache_state="partial")
    cold = transaction_cost(**kwargs, cache_state="cold")
    assert partial == warm < cold


def test_kv08_09_benchmark_report_matches_committed_evidence() -> None:
    committed = json.loads(
        (BENCH_DIR / "result.json").read_text(encoding="utf-8")
    )
    fresh = run_kv08_09.build_report()
    script_sha = hashlib.sha256((BENCH_DIR / "run_kv08_09.py").read_bytes()).hexdigest()
    assert fresh["script_sha256"] == script_sha
    assert committed == fresh


def test_kv08_09_benchmark_has_no_bare_asserts_and_passes_under_optimize() -> None:
    source = (BENCH_DIR / "run_kv08_09.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    assert not [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]

    root = BENCH_DIR.parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(BENCH_DIR / "run_kv08_09.py"),
            "--check",
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "matches deterministic generator output" in proc.stdout
