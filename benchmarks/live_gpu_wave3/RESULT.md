# Wave 3 Live RTX 4080 GPU Validation — L1 Multilingual, Supersession Placement & Hybrid 1-Hop Retrieval

**Pinned profile (local_files_only=True, zero network, strictly scoped to this profile):**

- **Model:** `Qwen/Qwen3-4B-Instruct-2507@cdbee75f17c01a7cc42f958dc650907174af0554`
- **Quantization:** 4-bit NF4 (`bitsandbytes`, `bfloat16` compute), greedy (`do_sample=False`), gentle 2.0 s cool-down pacing
- **Hardware:** NVIDIA GeForce RTX 4080 (16 GB), `benchmarks/live_gpu_wave3/run_wave3_gpu.py` → `wave3-live-gpu.json`

---

## Exp 4 — First Live L1 Multilingual Behavioral Screen (6 languages × 6 adversarial probes)

| Language | Accuracy | Checkpoint Tokens (`Qwen3-4B`) | Mean Output Tokens | Failure Observed |
| --- | ---: | ---: | ---: | --- |
| **`en`** | **6/6 (100%)** | **109** | 3.2 | None |
| `zh-Hans` | 5/6 (83%) | 128 (+17.4%) | 3.2 | `P5-unit-qual`: flipped `calendar` → `business` |
| `en-zh-shorthand` | 5/6 (83%) | 107 (−1.8%) | 3.0 | `P3-supersession`: abbreviated `13p/0f` returned `1` |
| `es` | 6/6 (100%) | 133 (+22.0%) | 3.2 | None |
| `ko` | 6/6 (100%) | 135 (+23.9%) | 3.2 | None |
| `ru` | 6/6 (100%) | 158 (+45.0%) | 3.2 | None |

**Takeaway:** Even on a Qwen-family model, controlled concise English (`en`) achieves **6/6 (100%)** at **109 tokens**, dominating `zh-Hans` on both tokens and accuracy (where Chinese negation `"（非工作日）"` flipped `calendar`→`business`) and beating `es`/`ko`/`ru` by **18–31% fewer tokens** at equal 100% accuracy. Shorthand abbreviations (`13p/0f`) caused exact-number loss even at −2 tokens.

---

## Exp 5 — Superseded-Constraint Placement Ablation (8 cases × 3 arms, operator preamble taught once)

| Placement Arm | Exact Match | Semantic Value Correct | Superseded Leaks | Mean Input Tokens |
| --- | ---: | ---: | ---: | ---: |
| `invalid_in_C` (`C:INVALID old` above `C:MUST new`) | **8/8 (100%)** | **8/8 (100%)** | **0** | 117.5 |
| `invalid_in_D` (`C:MUST new`, `D:INVALID old`) | 7/8* | **8/8 (100%)** | **0** | 117.5 |
| `active_only_C` (`C:MUST new` only) | **8/8 (100%)** | **8/8 (100%)** | **0** | **99.1 (−15.7%)** |

\* `invalid_in_D` on `S4-budget` returned `500` instead of `$500` (zero stale `$1500` leaks).

**Takeaway:** Once `INVALID` vs `MUST` semantics are declared in the stable system preamble (avoiding per-occurrence legends), **all three layouts achieve 0/8 superseded-state leaks**, while omitting closed constraints when replaced (`active_only_C`) saves **−15.7% input tokens** at 8/8 accuracy.

---

## Exp 6 — Hybrid Minimal-Seed + Optional 1-Hop Retrieval vs Static-Only vs Handle-Only (6 tasks × 3 arms)

Closes the live retrieval-trigger gap between RB-2 (pure iterative loops underperforming static), X07 (handle-only archival), and *Interaction Costs* (`arXiv:2608.16370`): 3 tasks directly answerable from the minimal-evidence seed + 3 tasks requesting omitted surrounding details explicitly signalled by `[omitted N chars — restore via ref]`.

| Arm | Overall Acc | Direct-Seed Acc | Omitted-Detail Acc | Retrieval Calls | Mean Total Tokens | Tokens / Success |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `static_minimal_only` | 3/6 (50%) | **3/3** | 0/3 | 0 | 135.7 | 271.3 |
| `handle_only_arc` (ARC head/tail + tool) | **2/6 (33%)** | 1/3 | 1/3 | 2 | 228.5 | **685.5 (2.39× costlier)** |
| **`hybrid_minimal_plus_1hop`** | **5/6 (83%)** | **3/3 (0 hops!)** | **2/3** | **2** | 239.0 | **286.8** |

**Decisive live finding:** On `handle_only_arc`, Qwen3-4B frequently **concluded the fact did not exist** (`"The provided context does not mention any CVE identifier... Therefore, no exact CVE identifier was flagged"`) instead of invoking retrieval — live proof that handle-only citations fail silently when key facts are mid-document. Pairing a deterministic minimal-evidence seed with an explicit `[omitted ...]` receipt and optional 1-hop `search_original` raised accuracy to **5/6 (+50 pp over handle-only, +33 pp over static-only)** with **zero unnecessary hops on direct tasks** and **2.39× lower token cost per success** than handle-only.

## Verification

- `PYTHONPATH="$PWD/src" python -m pytest -q tests/test_wave3_gpu_contracts.py` → `2 passed`
- `python scripts/run_mypy_strict.py` → clean
- `uvx ruff@0.17.4 check benchmarks/live_gpu_wave3/ tests/test_wave3_gpu_contracts.py` → clean
- `python scripts/check_host_rules.py` / `scripts/check_dag.py` / `scripts/check_no_secrets.py` → clean
