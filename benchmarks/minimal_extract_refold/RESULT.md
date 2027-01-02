# Non-Oracle Minimal Evidence Extraction & ReFold Inter-Turn Folding Results

- **Base:** `origin/v2` (`0da3c825`)
- **Modules:** `src/tameru/evidence/minimal_extract.py` (`C07`), `src/tameru/formats/refold.py` (`C02`)
- **Harness:** `benchmarks/minimal_extract_refold/run.py` → `benchmarks/minimal_extract_refold/result.json`

## 1. Non-Oracle Source-Bound Minimal Evidence Extraction (Zero Query Hints)

Closes the oracle limitation in X07 Arm B: runs `extract_minimal_evidence(..., query="")` with **zero oracle strings, zero query hints, and zero LLM calls** across 10 realistic tool outputs (all 8 X07 classes + `mypy --strict` error log + Rust `cargo` borrow-checker error):

| Metric | Result |
| --- | --- |
| Required critical facts visible (zero roundtrips) | **37/37 (100%)** |
| Extracted UTF-8 byte spans verified lossless | **27/27 (100%)** |
| Explicit omission receipts (`[omitted N chars / M lines — restore via ref]`) | **10/10 (100%)** |
| Raw → Extracted `o200k_base` tokens | **121,243 → 1,635 (−98.65%)** |
| Raw → Extracted `cl100k_base` tokens | **119,656 → 1,659 (−98.61%)** |
| Total deterministic CPU wall time (all 10 cases) | **134.53 ms** |

## 2. ReFold Reversible Inter-Turn Duplicate-Display Folding (`arXiv:2610.07863`)

Evaluated on a 10-turn coding-agent trajectory with repeated & superseded reads of `src/session.py` (v1→v2→v3) and `src/reducer.py` (v1→v2) alongside 2 pinned user specifications:

| Metric | Result |
| --- | --- |
| Turns folded (identical + superseded versions) | **6 / 10** (2 pinned turns untouched) |
| Raw → Folded `o200k_base` tokens | **17,720 → 4,980 (−71.9%)** |
| Exact SHA-256 verified lossless restores | **10/10 (100%)** |
| Deterministic CPU wall time | **0.11 ms** |
| Second-pass idempotency | **0 additional folds** (strictly idempotent) |
