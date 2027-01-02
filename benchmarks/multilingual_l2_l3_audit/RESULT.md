# Paired Evaluation Statistics & 13-Language L0/L2/L3 Multi-Tokenizer Audit

- **Base:** `origin/v2` (`0da3c825`)
- **Harnesses:** `benchmarks/eval_stats/paired_stats.py`, `benchmarks/multilingual_l2_l3_audit/run_l2_l3_audit.py` → `result.json`

## 1. 13-Language L0 / L1 / L2 / L3 Multi-Tokenizer & Roundtrip Audit

Closes the previously unexecuted **L2 (`ar`, `tr`, `hi`)** and **L3 (`ja`, `fr`, `de`, `id`)** tokenizer tiers alongside L0/L1 (`en`, `zh-Hans`, `en-zh-shorthand`, `es`, `ru`, `ko`) across 4 deterministic codecs (`canonical_en`, `minified_json`, `typed_kv_s06`, `telegraphic_en`):

- **Lossless roundtrip:** **52/52 (100%)** across all 13 scripts (Latin, CJK, Cyrillic, Hangul, Arabic RTL, Devanagari, Turkish, Japanese Kana/Kanji) preserving exact pins verbatim (`TTL=3600s`, `auth.py`, `ev:T2`).
- **Tamper rejection:** **52/52 (100%)** rejected cleanly with `ValueError`.

### Telegraphic Token Ratio vs English (`ratio < 1.00` = shorter than EN)

| Tier | Language | UTF-8 Bytes | `cl100k_base` | `o200k_base` | `Qwen3-4B` | Ratio vs EN (`cl100k` / `o200k` / `Qwen3-4B`) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| L0 | `en` | 361 | 113 | 115 | 120 | **1.000 / 1.000 / 1.000** |
| L1 | `en-zh-shorthand` | 292 | 116 | 113 | 121 | 1.027 / **0.983** / 1.008 |
| L1 | `ko` | 379 | 163 | 129 | 144 | 1.442 / 1.122 / 1.200 |
| L1 | `es` | 400 | 139 | 133 | 146 | 1.230 / 1.157 / 1.217 |
| L1 | `zh-Hans` | 368 | 159 | 137 | 142 | 1.407 / 1.191 / 1.183 |
| L1 | `ru` | 560 | 176 | 149 | 165 | 1.558 / 1.296 / 1.375 |
| L2 | `ar` | 459 | 185 | 142 | 150 | 1.637 / 1.235 / 1.250 |
| L2 | `tr` | 414 | 160 | 144 | 155 | 1.416 / 1.252 / 1.292 |
| L2 | `hi` | 702 | 274 | 149 | 270 | **2.425** / 1.296 / **2.250** |
| L3 | `fr` | 401 | 136 | 133 | 143 | 1.204 / 1.157 / 1.192 |
| L3 | `id` | 381 | 147 | 136 | 154 | 1.301 / 1.183 / 1.283 |
| L3 | `de` | 425 | 147 | 138 | 154 | 1.301 / 1.200 / 1.283 |
| L3 | `ja` | 439 | 183 | 154 | 156 | 1.619 / 1.339 / 1.300 |

**Takeaway:** Across all 13 L0–L3 languages and all 4 tokenizers, **no pure non-English language beats English on token efficiency** once exact technical identifiers are preserved (Hindi pays up to **2.43×** tokens; Arabic **1.64×**; Japanese **1.62×**; Russian **1.56×**). Controlled concise English remains the empirically justified canonical internal language, while preserving source-language user pins verbatim.

## 2. Paired Statistical Power, Commitment Metrics & Interaction Costs (`paired_stats.py`)

Pure-stdlib implementation grounded in `arXiv:2612.50984` (exact 2×2 discordant counts, McNemar _p_-values, paired non-inferiority sample-size calculator), `arXiv:2411.00640` (paired standard errors), `arXiv:2605.17304` (*Context Codec* Critical/Weighted Atom Recall & Commitment Density), and `arXiv:2608.16370` (interaction/reacquisition cost ratios). Unit-tested in `tests/test_paired_eval_stats.py` (39 passed with `test_structured_codecs.py`).
