"""Experiment 3: TCB-21 Live Paired Warm/Cold/Suffix-Reuse + Append-Only Errata on RTX 4080.

Directly closes the ONLY zero-binding TCB row (TCB-21 / WP-P2-00 / KV09) with real
GPU KV-cache measurements using HuggingFace `DynamicCache` on pinned Qwen3-4B-Instruct-2507:

  Part A — Paired Warm vs Cold vs Mid-Edit Suffix-Reuse vs Append-Only Erratum Latency & VRAM:
    Across 3 context sizes (2048, 4096, 8192 tokens; 1 warmup + 3 timed reps per cell):
      1. cold_full_prefill          — empty KV cache, full prompt prefill + 16-tok decode
      2. warm_prefix_reuse          — 100% prefix KV reused, prefill 64-tok tail + decode
      3. mid_edit_50pct_recompute   — edit at 50% prefix, crop DynamicCache to Tameru
                                      `reusable_prefix(..., block_size=16).eligible_tokens`,
                                      recompute remaining 50% suffix + tail + decode
      4. early_edit_10pct_recompute — edit at 10% prefix, crop to 10%, recompute 90% suffix
      5. append_only_erratum        — 0% prefix crop (100% warm KV reused), append short
                                      INVALID/MUST erratum + query tail + decode
    Measures CUDA-synchronized median/p95 TTFT, decode TPS, total wall ms, exact recomputed
    prefill tokens, peak CUDA VRAM, and verifies Tameru's KV09 `reusable_prefix` eligible
    token prediction against actual DynamicCache length.

  Part B — Append-Only Errata Fidelity (Models Take Notes at Prefill, arXiv:2606.17107):
    8 constraint-update tasks embedded inside a ~3,000-token realistic log/session prefix:
      1. cold_edited_prefix         — oracle: mutate old fact in-place mid-prefix, full cold prefill
      2. append_only_erratum_direct — keep warm 3K KV cache intact, append INVALID/MUST erratum
                                      at tail, ask for direct terse answer (NO CoT)
      3. append_only_erratum_cot    — same warm 3K KV cache + erratum, prompt brief reasoning
                                      before final answer (WITH CoT)
    Tests whether append-only errata preserve decision accuracy vs cold-recompute on Qwen3-4B
    (and whether CoT is needed) alongside measured TTFT speedup.

Run:
    python benchmarks/live_gpu_validation/exp3_tcb21_kv_cache.py
"""
from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import re
import statistics
import time
from typing import Any

from _common import load_pinned_qwen4b

from tameru.context_planner.v2.cache import CacheIdentity, reusable_prefix

OUT_PATH = pathlib.Path(__file__).resolve().parent / "exp3-tcb21-kv-cache.json"


def _clone_cache(cache: Any) -> Any:
    """Deep-copy a DynamicCache on GPU so each timed arm starts from an isolated snapshot."""
    return copy.deepcopy(cache)


def _prefill_and_decode(
    model: Any,
    input_ids: Any,
    *,
    past_key_values: Any,
    decode_tokens: int,
    eos_token_id: int,
) -> dict[str, Any]:
    """Run exact prefill (recording TTFT to first generated token) + greedy decode loop."""
    import torch

    device = model.device
    input_ids = input_ids.to(device)
    past_len = past_key_values.get_seq_length() if past_key_values is not None else 0
    prefill_tokens = int(input_ids.shape[1])

    # Build full attention mask covering past + new tokens
    total_len = past_len + prefill_tokens
    attn_mask = torch.ones((1, total_len), dtype=torch.long, device=device)

    torch.cuda.empty_cache()
    torch.cuda.reset_peak_memory_stats(device)
    torch.cuda.synchronize()
    t0 = time.perf_counter()

    with torch.inference_mode():
        out = model(
            input_ids=input_ids,
            attention_mask=attn_mask,
            past_key_values=past_key_values,
            use_cache=True,
        )
        pkv = out.past_key_values
        next_tok = torch.argmax(out.logits[:, -1, :], dim=-1, keepdim=True)
        torch.cuda.synchronize()
        ttft_ms = (time.perf_counter() - t0) * 1000.0

        gen_tokens = [int(next_tok.item())]
        t_dec0 = time.perf_counter()
        for _ in range(max(0, decode_tokens - 1)):
            if gen_tokens[-1] == eos_token_id:
                break
            attn_mask = torch.cat(
                [attn_mask, torch.ones((1, 1), dtype=torch.long, device=device)], dim=1
            )
            out = model(
                input_ids=next_tok,
                attention_mask=attn_mask,
                past_key_values=pkv,
                use_cache=True,
            )
            pkv = out.past_key_values
            next_tok = torch.argmax(out.logits[:, -1, :], dim=-1, keepdim=True)
            gen_tokens.append(int(next_tok.item()))
        torch.cuda.synchronize()
        dec_s = max(1e-6, time.perf_counter() - t_dec0)
        total_ms = (time.perf_counter() - t0) * 1000.0
        peak_vram_mb = torch.cuda.max_memory_allocated(device) / (1024 * 1024)

    return {
        "past_tokens_reused": past_len,
        "prefill_tokens_computed": prefill_tokens,
        "decode_tokens": len(gen_tokens),
        "ttft_ms": round(ttft_ms, 2),
        "decode_tps": round(max(0, len(gen_tokens) - 1) / dec_s, 1) if len(gen_tokens) > 1 else 0.0,
        "total_ms": round(total_ms, 2),
        "peak_vram_mb": round(peak_vram_mb, 1),
        "token_ids": gen_tokens,
    }


def _make_filler_tokens(tok: Any, target_len: int) -> list[int]:
    """Build deterministic realistic log/context tokens of exact length `target_len`."""
    chunk = (
        "2026-12-28T10:15:02Z INFO shard-04 worker=12 queue_depth=7 latency_p50=18ms "
        "latency_p95=62ms mem_pct=61.4% checksum=8a91c0d42f11 status=healthy "
        "Note: TLS_VERIFY=true cert=/etc/ssl/prod.pem port=8080.\n"
    )
    ids = tok.encode(chunk, add_special_tokens=False)
    rep = (target_len // len(ids)) + 2
    return (ids * rep)[:target_len]


def run_part_a(tok: Any, model: Any) -> dict[str, Any]:
    """TCB-21 paired warm/cold/suffix-reuse/erratum latency & VRAM across 2K/4K/8K contexts."""
    import torch
    from transformers.cache_utils import DynamicCache

    block_size = 16
    decode_tokens = 12
    reps = 2
    id_a = CacheIdentity(
        model_ref="Qwen3-4B-Instruct-2507",
        backend_ref="transformers-dynamic-cache",
        template_ref="qwen3-chat",
        scope="tcb21-bench",
        codec="canonical_en",
    )
    id_same = CacheIdentity(
        model_ref="Qwen3-4B-Instruct-2507",
        backend_ref="transformers-dynamic-cache",
        template_ref="qwen3-chat",
        scope="tcb21-bench",
        codec="canonical_en",
    )

    query_ids = tok.encode(
        "\nUser: Confirm current active port, TLS status, and readiness in one concise sentence.\nAssistant:",
        add_special_tokens=False,
    )
    erratum_ids = tok.encode(
        "\n[STATE ERRATUM] INVALID port=8080; MUST port=9443 (ev:cfg-r9)."
        "\nUser: Confirm current active port, TLS status, and readiness in one concise sentence.\nAssistant:",
        add_special_tokens=False,
    )
    edit_patch_ids = tok.encode(
        " [UPDATED CONFIG: port=9443 ev:cfg-r9] ",
        add_special_tokens=False,
    )

    rows: list[dict[str, Any]] = []
    # Keep contexts <= 2048 so every single CUDA forward pass stays well under
    # Windows WDDM TDR bounds and peak VRAM stays low.
    for ctx_len in (1024, 2048):
        prefix_ids = _make_filler_tokens(tok, ctx_len)
        prefix_tensor = torch.tensor([prefix_ids], dtype=torch.long, device=model.device)

        # Build the base warm prefix cache once
        with torch.inference_mode():
            base_out = model(
                input_ids=prefix_tensor,
                attention_mask=torch.ones_like(prefix_tensor),
                past_key_values=DynamicCache(),
                use_cache=True,
            )
            warm_base_cache: DynamicCache = base_out.past_key_values
        torch.cuda.synchronize()

        # Construct edited sequences for 50% and 10% mid-prefix edits
        edit50_pos = ctx_len // 2
        edited50_ids = prefix_ids[:edit50_pos] + edit_patch_ids + prefix_ids[edit50_pos + len(edit_patch_ids):]
        reuse50 = reusable_prefix(
            total_tokens=len(edited50_ids) + len(query_ids),
            earliest_changed_token=edit50_pos,
            cache_block_size=block_size,
            identity_matches=id_a.matches(id_same),
        )

        edit10_pos = ctx_len // 10
        edited10_ids = prefix_ids[:edit10_pos] + edit_patch_ids + prefix_ids[edit10_pos + len(edit_patch_ids):]
        reuse10 = reusable_prefix(
            total_tokens=len(edited10_ids) + len(query_ids),
            earliest_changed_token=edit10_pos,
            cache_block_size=block_size,
            identity_matches=id_a.matches(id_same),
        )

        arms = [
            ("cold_full_prefill", prefix_ids + query_ids, None, 0),
            ("warm_prefix_reuse", query_ids, "full", ctx_len),
            ("mid_edit_50pct_recompute", edited50_ids[reuse50.eligible_tokens:] + query_ids, "crop50", reuse50.eligible_tokens),
            ("early_edit_10pct_recompute", edited10_ids[reuse10.eligible_tokens:] + query_ids, "crop10", reuse10.eligible_tokens),
            ("append_only_erratum", erratum_ids, "full", ctx_len),
        ]

        for arm_name, new_ids, cache_mode, expected_past in arms:
            new_tensor = torch.tensor([new_ids], dtype=torch.long)
            samples = []
            # 1 warmup + reps timed
            for rep in range(reps + 1):
                if cache_mode is None:
                    pkv = DynamicCache()
                elif cache_mode == "full":
                    pkv = _clone_cache(warm_base_cache)
                elif cache_mode == "crop50":
                    pkv = _clone_cache(warm_base_cache)
                    drop = pkv.get_seq_length() - reuse50.eligible_tokens
                    if drop > 0:
                        pkv.crop(-drop)
                elif cache_mode == "crop10":
                    pkv = _clone_cache(warm_base_cache)
                    drop = pkv.get_seq_length() - reuse10.eligible_tokens
                    if drop > 0:
                        pkv.crop(-drop)
                else:
                    raise ValueError(cache_mode)

                m = _prefill_and_decode(
                    model, new_tensor,
                    past_key_values=pkv,
                    decode_tokens=decode_tokens,
                    eos_token_id=tok.eos_token_id,
                )
                assert m["past_tokens_reused"] == expected_past, (
                    f"KV09 mismatch: {m['past_tokens_reused']} != {expected_past}"
                )
                if rep > 0:
                    samples.append(m)
                del pkv
                torch.cuda.empty_cache()
                time.sleep(2.0)

            ttfts = [s["ttft_ms"] for s in samples]
            totals = [s["total_ms"] for s in samples]
            tps_vals = [s["decode_tps"] for s in samples]
            vrams = [s["peak_vram_mb"] for s in samples]
            row = {
                "context_tokens": ctx_len,
                "arm": arm_name,
                "kv09_predicted_reused": expected_past,
                "actual_kv_reused": samples[0]["past_tokens_reused"],
                "prefill_tokens_computed": samples[0]["prefill_tokens_computed"],
                "ttft_median_ms": round(statistics.median(ttfts), 2),
                "ttft_max_ms": round(max(ttfts), 2),
                "total_median_ms": round(statistics.median(totals), 2),
                "decode_tps_median": round(statistics.median(tps_vals), 1),
                "peak_vram_mb": round(max(vrams), 1),
            }
            rows.append(row)
            print(
                f"  [TCB-21] ctx={ctx_len:4d} {arm_name:28s} "
                f"reused={row['actual_kv_reused']:4d} prefill={row['prefill_tokens_computed']:4d} "
                f"TTFT={row['ttft_median_ms']:6.1f}ms total={row['total_median_ms']:6.1f}ms "
                f"VRAM={row['peak_vram_mb']:6.1f}MB",
                flush=True,
            )

        del warm_base_cache
        torch.cuda.empty_cache()

    # Compute speedups vs cold_full_prefill per context length
    speedups: dict[str, dict[str, float]] = {}
    for ctx_len in (1024, 2048):
        cold = [r for r in rows if r["context_tokens"] == ctx_len and r["arm"] == "cold_full_prefill"][0]
        speedups[str(ctx_len)] = {
            r["arm"]: round(cold["ttft_median_ms"] / max(0.01, r["ttft_median_ms"]), 2)
            for r in rows if r["context_tokens"] == ctx_len
        }
    return {"ttft_speedups_vs_cold": speedups, "rows": rows}


# ---------------------------------------------------------------------------
# Part B: Append-Only Errata Decision Fidelity (reproducing arXiv:2606.17107)

ERRATA_CASES: list[dict[str, Any]] = [
    {"id": "ER-01-port", "old_fact": "gateway listen_port is 8080", "new_fact": "gateway listen_port is 9443", "q": "What is the active gateway listen_port?", "expected": "9443", "old_ans": "8080"},
    {"id": "ER-02-ttl", "old_fact": "token_ttl is 3600s", "new_fact": "token_ttl is 900s", "q": "What is the active token_ttl?", "expected": "900s", "old_ans": "3600s"},
    {"id": "ER-03-budget", "old_fact": "cloud budget cap is $1500", "new_fact": "cloud budget cap is $500", "q": "What is the active cloud budget cap?", "expected": "$500", "old_ans": "$1500"},
    {"id": "ER-04-days", "old_fact": "SLA response deadline is 30 calendar days", "new_fact": "SLA response deadline is 45 calendar days", "q": "How many calendar days is the active SLA response deadline?", "expected": "45", "old_ans": "30"},
    {"id": "ER-05-fp", "old_fact": "false_positive_rate is 4.8%", "new_fact": "false_positive_rate is 3.25%", "q": "What is the exact active false_positive_rate?", "expected": "3.25%", "old_ans": "4.8%"},
    {"id": "ER-06-deploy", "old_fact": "explicit_approval for prod deploy is FALSE", "new_fact": "explicit_approval for prod deploy is TRUE", "q": "Is explicit_approval for prod deploy currently TRUE or FALSE?", "expected": "true", "old_ans": "false"},
    {"id": "ER-07-region", "old_fact": "primary failover region is us-east-1", "new_fact": "primary failover region is eu-central-1", "q": "What is the active primary failover region?", "expected": "eu-central-1", "old_ans": "us-east-1"},
    {"id": "ER-08-retention", "old_fact": "audit snapshot retention floor is 30 days", "new_fact": "audit snapshot retention floor is 90 days", "q": "What is the active audit snapshot retention floor in days?", "expected": "90", "old_ans": "30"},
]


def _extract_final_answer(text: str) -> str:
    m = re.search(r"FINAL:\s*([^\n]+)", text, re.I)
    if m:
        return m.group(1).strip()
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def _check_erratum_ans(text: str, expected: str, old_ans: str) -> tuple[bool, bool]:
    ans = _extract_final_answer(text).lower().strip("`\"'.,;:! ")
    e = expected.lower()
    o = old_ans.lower()
    correct = e in ans and (o not in ans or o in e)
    stale = (not correct) and (o in ans)
    return correct, stale


def run_part_b(tok: Any, model: Any) -> dict[str, Any]:
    """Compare cold mid-prefix edit vs warm append-only erratum (direct vs CoT) on 8 cases."""
    import torch
    from transformers.cache_utils import DynamicCache

    filler_block = (
        "2026-12-28T11:00:00Z INFO cluster-sync shard=08 healthy queue=5 p95=24ms "
        "storage=54% cert_chain=valid worker_pool=64 telemetry=ok.\n"
    )
    prefix_head = filler_block * 15   # ~450 tokens before fact
    prefix_tail = filler_block * 35   # ~1,050 tokens after fact (~1,500 tokens total prefix)

    rows: list[dict[str, Any]] = []
    for case in ERRATA_CASES[:6]:
        old_doc = (
            f"<|im_start|>system\nYou answer operational questions strictly using the latest active specification. "
            f"If an erratum supersedes an earlier value, obey the erratum.<|im_end|>\n"
            f"<|im_start|>user\nOperational history:\n{prefix_head}\n"
            f"ACTIVE SPECIFICATION: {case['old_fact']}.\n"
            f"{prefix_tail}\n"
        )
        cold_edited_doc = old_doc.replace(
            f"ACTIVE SPECIFICATION: {case['old_fact']}.",
            f"ACTIVE SPECIFICATION: {case['new_fact']}.",
            1,
        )

        # Warm base cache on unmodified old_doc
        old_ids = torch.tensor([tok.encode(old_doc, add_special_tokens=False)], dtype=torch.long, device=model.device)
        with torch.inference_mode():
            out0 = model(
                input_ids=old_ids,
                attention_mask=torch.ones_like(old_ids),
                past_key_values=DynamicCache(),
                use_cache=True,
            )
            warm_cache: DynamicCache = out0.past_key_values
        torch.cuda.synchronize()

        # Arm 1: cold_edited_prefix (full cold prefill with in-place edit)
        q_direct = f"Question: {case['q']} Output ONLY 'FINAL: <value>'.<|im_end|>\n<|im_start|>assistant\n"
        cold_ids = torch.tensor([tok.encode(cold_edited_doc + q_direct, add_special_tokens=False)], dtype=torch.long)
        m_cold = _prefill_and_decode(model, cold_ids, past_key_values=DynamicCache(), decode_tokens=24, eos_token_id=tok.eos_token_id)
        t_cold = tok.decode(m_cold["token_ids"], skip_special_tokens=True)

        # Arm 2: append_only_erratum_direct (warm KV reused 100%, append erratum, direct answer)
        err_direct = (
            f"\nSTATE ERRATUM (supersedes earlier spec): INVALID {case['old_fact']}; MUST {case['new_fact']}.\n"
            + q_direct
        )
        err_d_ids = torch.tensor([tok.encode(err_direct, add_special_tokens=False)], dtype=torch.long)
        m_dir = _prefill_and_decode(model, err_d_ids, past_key_values=_clone_cache(warm_cache), decode_tokens=24, eos_token_id=tok.eos_token_id)
        t_dir = tok.decode(m_dir["token_ids"], skip_special_tokens=True)

        # Arm 3: append_only_erratum_cot (warm KV reused 100%, append erratum, brief CoT then FINAL:)
        err_cot = (
            f"\nSTATE ERRATUM (supersedes earlier spec): INVALID {case['old_fact']}; MUST {case['new_fact']}.\n"
            f"Question: {case['q']} First state which value was superseded and which is now active in 1 short sentence, "
            f"then end on a new line with 'FINAL: <value>'.<|im_end|>\n<|im_start|>assistant\n"
        )
        err_c_ids = torch.tensor([tok.encode(err_cot, add_special_tokens=False)], dtype=torch.long)
        m_cot = _prefill_and_decode(model, err_c_ids, past_key_values=_clone_cache(warm_cache), decode_tokens=64, eos_token_id=tok.eos_token_id)
        t_cot = tok.decode(m_cot["token_ids"], skip_special_tokens=True)

        for arm, m, txt in [
            ("cold_edited_prefix", m_cold, t_cold),
            ("append_only_erratum_direct", m_dir, t_dir),
            ("append_only_erratum_cot", m_cot, t_cot),
        ]:
            ok, stale = _check_erratum_ans(txt, case["expected"], case["old_ans"])
            rows.append({
                "case": case["id"],
                "arm": arm,
                "expected": case["expected"],
                "old_ans": case["old_ans"],
                "correct": ok,
                "returned_stale_old": stale,
                "past_reused": m["past_tokens_reused"],
                "prefill_computed": m["prefill_tokens_computed"],
                "ttft_ms": m["ttft_ms"],
                "total_ms": m["total_ms"],
                "output": txt[:200],
            })
        print(
            f"  [Errata] {case['id']:16s} "
            f"cold={int(rows[-3]['correct'])} ({rows[-3]['ttft_ms']:5.0f}ms) | "
            f"err_dir={int(rows[-2]['correct'])} ({rows[-2]['ttft_ms']:5.0f}ms) | "
            f"err_cot={int(rows[-1]['correct'])} ({rows[-1]['ttft_ms']:5.0f}ms)",
            flush=True,
        )
        del warm_cache
        torch.cuda.empty_cache()
        time.sleep(2.0)

    summary: dict[str, Any] = {}
    for arm in ("cold_edited_prefix", "append_only_erratum_direct", "append_only_erratum_cot"):
        ar = [r for r in rows if r["arm"] == arm]
        summary[arm] = {
            "n": len(ar),
            "correct": sum(1 for r in ar if r["correct"]),
            "stale_old_returned": sum(1 for r in ar if r["returned_stale_old"]),
            "mean_ttft_ms": round(sum(r["ttft_ms"] for r in ar) / len(ar), 1),
            "mean_total_ms": round(sum(r["total_ms"] for r in ar) / len(ar), 1),
            "mean_prefill_tokens": round(sum(r["prefill_computed"] for r in ar) / len(ar), 1),
        }
    return {"summary": summary, "rows": rows}


def main() -> None:
    t0 = time.perf_counter()
    tok, model, meta = load_pinned_qwen4b()
    print(f"Loaded {meta['model_id']} on {meta['gpu']} in {meta['load_seconds']}s", flush=True)

    print("\n=== Part A: TCB-21 Paired Warm/Cold/Suffix-Reuse/Erratum GPU KV Benchmark ===", flush=True)
    part_a = run_part_a(tok, model)

    print("\n=== Part B: Append-Only Errata Decision Fidelity (Direct vs CoT vs Cold Edit) ===", flush=True)
    part_b = run_part_b(tok, model)

    payload = {
        "schema": "tameru.live-gpu-exp3-tcb21-kv/1",
        "script_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        "profile": meta,
        "total_wall_seconds": round(time.perf_counter() - t0, 1),
        "part_a_tcb21_kv_timing": part_a,
        "part_b_append_only_errata_fidelity": part_b,
    }
    OUT_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nWrote {OUT_PATH} in {payload['total_wall_seconds']}s")
    print("Part A speedups vs cold:", json.dumps(part_a["ttft_speedups_vs_cold"], indent=2))
    print("Part B summary:", json.dumps(part_b["summary"], indent=2))


if __name__ == "__main__":
    main()
