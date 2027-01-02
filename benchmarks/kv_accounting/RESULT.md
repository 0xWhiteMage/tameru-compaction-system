# KV08–09 Offline Diagnostic Result

**Evidence class:** Synthetic / exact integer & rational arithmetic ONLY (`run_kv08_09.py`, zero GPU, zero network, zero live tokenizer or serving backend).
**Branch base:** `origin/v2` (`0da3c825`), worktree `feat/v2-exp-kv08-09`.

## Status: Measured vs Unmeasured

- **Verified offline (this report + `tests/test_exp_kv08_09.py`):**
  - **KV08** exact geometry calculations (`capability.py`) and ADT03 cost fail-closed checks (`cost.py`).
  - **KV09** exact prefix stability, block rounding, identity gating, overlapping suffix union charge, volatile-wrapper invalidation, and conservative unknown pricing (`projection/render.py`, `projection/diff.py`, `context_planner/v2/cache.py`, `context_planner/v2/select.py`).
- **UNMEASURED (live GPU / serving backend required):**
  - **KV01–KV07**: Live KV quantisation quality, latency, and allocator memory on real backend.
  - **KV08–KV09 live qualification**: Actual allocated/free KV blocks, provider prompt/cached-token counters, TTFT, decode TPS, and wall-time economics.
  - **KV10**: QUEST-like query-aware sparse read vs full attention read.
  - **KV11**: CacheBlend / Leyline non-prefix recomputation and KV edits.
  - **KV12**: Keep resident vs offload/reload vs recompute during tool waits.
  - **KV13**: Observed lifecycle-aware advisory scheduling (CacheWise / tool progress).

## KV08 — Pinned Architecture Geometry (Exact GiB, `1 GiB = 2^30 bytes`)

| Positions | Qwen3-8B (36 full, 8 KV heads, dim 128) BF16 | FP8 ideal | INT4 ideal | Qwen3.5-27B full-attn portion (16 full + 48 linear, 4 KV heads, dim 256) BF16 | FP8 ideal | INT4 ideal |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16384 | 2.25 | 1.125 | 0.5625 | 1 | 0.5 | 0.25 |
| 32768 | 4.5 | 2.25 | 1.125 | 2 | 1 | 0.5 |
| 65536 | 9 *(hypothetical)* | 4.5 *(hypothetical)* | 2.25 *(hypothetical)* | 4 | 2 | 1 |
| 131072 | 18 *(hypothetical)* | 9 *(hypothetical)* | 4.5 *(hypothetical)* | 8 | 4 | 2 |

- Qwen3-8B native `max_positions` is `40960`; 64K and 128K rows are hypothetical extended arithmetic, not capacity claims.
- Qwen3.5-27B figures cover the **growing full-attention portion only**; recurrent/conv state (48 linear layers), MTP, vision, and runtime allocation are excluded.
- At 32K BF16, Qwen3.5-27B's growing full-attention portion (2 GiB) is `5/9` (`55.56%`) smaller than Qwen3-8B (4.5 GiB). Not a claim of lower total memory, lower compute, or higher speed.
- FP8/INT4 figures are ideal payloads excluding quantization scales, zero-points, and allocator/block metadata.
- **Guardrails verified:**
  - DeepSeek-V3 MLA (`attention_class="latent_attention"`) raises `LatentGeometryForbidden` from both `kv_payload_bytes` and direct `full_attention_bytes_per_position` calls (never applies GQA formula).
  - `attention_class="unknown"` raises `LatentGeometryForbidden` from both helpers.
  - Zero-filled partial geometry (`layers_full_attention=0`, `kv_heads=0`, `head_dim=0`, `bits_key=0`, `bits_value=0` on `full_attention` or `sliding_window`; `sliding_window_tokens=0` on `sliding_window`) raises `ValueError` instead of silently returning `0` bytes.
  - Pure recurrent (`hybrid_recurrent` with `layers_full_attention=0`) returns fixed `recurrent_state_bytes` only, and requires `recurrent_state_bytes > 0` so a zero-filled profile cannot return `0` bytes.
  - Hybrid profiles reject negative `layers_full_attention` explicitly.
  - Sliding window caps positions at `sliding_window_tokens`.
  - Asymmetric K/V bit widths (8-bit K / 4-bit V at `head_dim=128`) compute integer-exactly.

## KV09 — Prefix Stability & Earliest-Change Verification

- **Synthetic 65,536-token stream edits (replacement + skip 16,384 -> candidate len 49,152):**

| Edit start | `block_size=16` eligible | `block_size=16` unmatched | `block_size=64` eligible | `block_size=64` unmatched |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 49152 | 0 | 49152 |
| 4096 | 4096 | 45056 | 4096 | 45056 |
| 16384 | 16384 | 32768 | 16384 | 32768 |
| 32768 | 32768 | 16384 | 32768 | 16384 |
| 49135 | 49120 | 32 | 49088 | 64 |

- **Append / tail truncation:**
  - Append 4,096 tokens (`total=69632`): `eligible=65536` (`block_size` 16 and 64).
  - Remove last 16,384 tokens (`total=49152`): `eligible=49152` (`block_size` 16 and 64).
- **Append-only `sparse_state_notes` (`projection.render` + `projection.diff`):**
  - `stable_prefix` messages and SHA-256 digest: byte-identical.
  - `history_window` messages and SHA-256 digest: byte-identical.
  - `sparse_state_notes` digest changed; exact `provider_tokens` diff reports `index == len(prev_stream)` (`0` prefix invalidation).
  - Without `provider_tokens`, `diff()` conservatively reports `index == 0`, `exact=False`.
- **Identity gating:**
  - Mutating any of the 7 `CacheIdentity` fields (`model_ref`, `backend_ref`, `template_ref`, `adapter_ref`, `scope`, `modality`, `codec`) yields `eligible_tokens=0`, `state="cold"`.
  - Mutating any of the 4 declared `PrefixInputs` fields (`system_prompt`, `tool_schemas`, `chat_template_id`, `tokenizer_id`) yields `diff.index=0`, `exact=True`, `eligible_tokens=0`.
- **Overlapping edits (`4096` and `32768` on 65,536-token stream):**
  - Independent suffix sum = `94208`; `joint_suffix_charge` union = `61440`.
  - Overcount avoided = `32768 / 61440 = 8/15` (`53.33%`).
- **Volatile wrapper ahead of prefix:**
  - System-prompt wrapper -> `diff.index=0` (`system-prompt-changed`), `eligible_tokens=0`.
  - Leading-token wrapper -> `diff.index=0` (`provider-token-diff`), `eligible_tokens=0`.
- **ADT03 conservative cost accounting:**
  - `unknown_prefix()` returns `state="unknown"`, `eligible_tokens=0`, `verified=False`.
  - Across all 4 cost profiles (`cloud_cached`, `local_single_stream`, `local_concurrent`, `memory_constrained`), `cold`, `unknown`, and unrecognized states (`"stale"`, `"bogus"`, `""`) price identically as uncached and agree with `HostTransaction.net_cost`.

## Fixes Applied in This Branch

1. `src/tameru/context_planner/v2/cost.py` — `transaction_cost` uses the verified allowlist `cache_state in ("warm", "partial")` for reuse credit; every other state is priced uncached. Its docstring now states that contract explicitly.
2. `src/tameru/context_planner/v2/capability.py` — `full_attention_bytes_per_position` rejects `latent_attention`/`unknown` directly with `LatentGeometryForbidden`; `kv_payload_bytes` rejects bad `positions`, incomplete/zero geometry, zero-filled pure `hybrid_recurrent` (`recurrent_state_bytes <= 0`), and negative hybrid `layers_full_attention` explicitly.

## Reproduction

```bash
PYTHONPATH=src python benchmarks/kv_accounting/run_kv08_09.py --check
PYTHONPATH=src python benchmarks/kv_accounting/run_kv08_09.py --out /tmp/kv_result.json
PYTHONPATH=src python -m pytest -q tests/test_exp_kv08_09.py tests/test_planner_v2_contract.py tests/test_planner_v2_select.py tests/test_planner_v2_worked.py tests/test_projection.py tests/test_v2_audit_hardening.py
```

`run_kv08_09.py` writes the deterministic report to stdout by default and never overwrites tracked `result.json`; `--check` verifies the committed `result.json` matches fresh output (including the script digest). Evidence checks use explicit raises so `python -O` cannot skip them.

## Gaps Flagged (Not Fixed Here)

1. `src/tameru/runtime/session.py:1434` — passes only `self._tokenizer_ref == self._target.tokenizer_id` as `identity_matches` instead of a full `CacheIdentity` comparison (`model_ref`, `backend_ref`, `template_ref`, `adapter_ref`, `scope`, `modality`, `codec`). Outside this branch's edit scope.
2. `src/tameru/context_planner/v2/cache.py:17-29` — `CacheIdentity` has no dedicated `tokenizer_ref` or `position_scheme` field (positions is a length axis; tokenizer must ride `codec`/`template_ref`).
3. `src/tameru/context_planner/v2/cache.py:66-72` — `reusable_prefix` always sets `verified=True` and does not propagate `EarliestChange.exact` from `projection.diff`.
4. `src/tameru/context_planner/v2/capability.py:28-44` — `ArchitectureProfile` lacks separate `key_head_dim`/`value_head_dim`, per-layer local/global window splits, quantization scale/metadata overhead bytes, and a `recurrent_state_unknown` flag (`0` conflates excluded vs measured zero).
5. `src/tameru/projection/diff.py:88-96` — `diff()` checks `prefix_inputs` only, not `target.model`/`target.provider` (intentional per `test_diff_matching_digest_does_not_hide_token_differences`; callers must gate with `CacheIdentity` separately).
