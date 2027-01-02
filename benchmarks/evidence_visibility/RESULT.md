# X07 Offline Evidence Visibility Benchmark — Results

**Scope & Caveat:** This benchmark measures **offline visibility** (exact string/token presence in the rendered output text), **NOT** live-model retrieval, reasoning, or tool-calling behavior. Arm B uses pre-extracted oracle `minimal_value` strings to bound the `EvidenceRef` + `EvidenceSnippet` representation format rather than automatic extraction accuracy. Arm C visibility is measured on the **head/tail preview only**; citation metadata (`cmd=`, `sha256=`, header) is not shown to the model and is excluded from fact visibility.

## Setup

- Script: `benchmarks/evidence_visibility/run_x07.py`
- Output: `benchmarks/evidence_visibility/result.json`
- Tokenizer mode: `tiktoken 0.14.0` (`cl100k_base` and `o200k_base`); if unavailable the script labels counts `estimate:v2` as tokenizer-dependent, and the committed exact counts are validated only when `tokenizer_mode == "tiktoken"`.
- Committed evidence contains only deterministic totals and case results; per-run wall-clock latency fields are omitted. `result.json["script_sha256"]` binds it to the current script.
- Cases (8 synthetic tool outputs, 31 required facts total):
  1. `X07-01-pytest`: pytest failure buried in 250 passing tests
  2. `X07-02-180kb-build`: ~180KB build log with buried linker OOM error
  3. `X07-03-json-units`: JSON metrics with exact units & rounding trap (`42.387`, `-145`, `exact-3dp-do-not-round`)
  4. `X07-04-constraint`: early prohibition constraint (`DO NOT modify migrations/0042_ledger.sql`, `TLS_VERIFY=true`)
  5. `X07-05-sec-finding`: repeated CI lint warnings + unique CVE (`CVE-2026-44102`)
  6. `X07-06-version-substitution`: T1 vs T2 reports (arXiv:2610.26836 "Same Simulation, Different Evidence")
  7. `X07-07-unit-mismatch`: `ms` vs `s` and `KiB` vs `KB` telemetry trap
  8. `X07-08-revoked-source`: revoked/superseded evidence ref (`ev-revoked-42` -> `ev-valid-99`)

## Totals (8 cases, 31 required facts)

| Arm | `cl100k_base` tokens | `o200k_base` tokens | Zero-roundtrip facts | Fidelity (version/unit/revocation) | Explicit omission coverage |
|---|---:|---:|---:|---:|---:|
| Arm A: incumbent `compress_context` (`ccr=True, citations=False`) | 815 | 814 | 31/31 | 8/8 | 0/8 |
| Arm B: source-bound minimal (`EvidenceRef` + `EvidenceSnippet`) | 898 | 900 | 31/31 | 8/8 | 8/8 |
| Arm C: ARC-style handle-only (SQLite FTS5 + 4 KiB block-hash) | 1,779 | 1,801 | 0/31 | 0/8 | 8/8 |
| Arm D: full raw inline | 112,999 | 114,303 | 31/31 | 8/8 | 8/8 |

## Key Takeaways

- **Compression vs visibility:** Arm A cuts total `o200k_base` tokens by **99.3%** (114,303 -> 814) while preserving **31/31** required facts and **8/8** version/unit/revocation fidelity checks with zero follow-up roundtrips in offline visibility.
- **Explicit omission gap in Arm A (`citations=False`):** Arm A emits no inline omission receipt in any of the 8 cases (`0/8`) when called with `citations=False`. In the full runtime, omission visibility relies on `Projection.omitted` and receipt `reason_codes` (`omitted:<n>`).
- **Source-binding overhead in Arm B:** Carrying full 64-hex SHA-256 digests, `ref_id`, class, authority, byte span, and `omitted=<N> chars` adds ~86 `o200k_base` tokens total across 8 cases (~10.8 tokens/case) over Arm A while delivering `8/8` explicit omission coverage.
- **Handle-only cost in Arm C:** Head/tail previews + metadata pointers consume **2.2x** more tokens than Arm A (`1,801` vs `814` `o200k_base`) while surfacing only **0/31** required facts on the preview without a retrieval roundtrip (`0/8` fidelity). The earlier `1/31` result was a metadata artifact from the echoed `cmd=` citation header; visibility now evaluates the preview only.

## Related X01 / X05 Validation Notes (`origin/v2`)

- **X01 (runtime-authored manifest without extra LLM call):** Already supported via `Projection.omitted` (`src/tameru/projection/render.py:139`), receipt `omitted:<n>` (`src/tameru/runtime/session.py:1462-1463`), `EvidenceRef` (`src/tameru/evidence/references.py:29-72`), `EvidenceSnippet` (`src/tameru/projection/render.py:97-102`), and `ContextSession.export_manifest` (`src/tameru/runtime/session.py:1984-2065`). Standalone `tool`/`observation`/`observation_untrusted` snippets decline with `ValueError` to prevent authority laundering (`src/tameru/projection/render.py:150-175`, pinned by `tests/test_projection.py:367-479`).
- **X05 (source-backed state deltas per SJC arXiv:2610.20927):** Verified in `tests/test_exp_x07_x01_x05.py`. No `src/` edits made because existing contracts are pinned:
  - Enforced: `model_proposal` cannot `complete` a `task` or `hypothesis` without evidence (`complete-requires-evidence`, `src/tameru/intent/reducer.py:269-270`); `observation_untrusted` cannot mutate a higher-authority `constraint` (`authority-insufficient`, `src/tameru/intent/reducer.py:139-141,262-263`).
  - Spec-decision findings (now `xfail(strict=True)` gap characterizations): (1) `add(kind="fact", evidence=())` at `Authority.ASSISTANT` creates an active fact with no evidence refs (`reducer.py:224-251`); (2) `EVIDENCE_GUARD_KINDS` excludes `hypothesis` and `fact` (`reducer.py:67`, explicitly pinned by `tests/test_intent_reducer.py:504`); (3) `observation_untrusted` can `add` and mutate its own `kind="constraint"` record (`reducer.py:224-251`).

## Verification

- `PYTHONPATH=src python benchmarks/evidence_visibility/run_x07.py` -> regenerated deterministic `result.json` (tokenizer mode `tiktoken`, Arm A 31/31 facts / 8/8 fidelity / 0/8 omission, Arm C 0/31 preview-only facts).
- `PYTHONPATH=src python -m pytest -q tests/test_exp_x07_x01_x05.py` -> passed with 3 expected strict xfails for documented X05 gaps.
- `python scripts/check_host_rules.py`, `python scripts/check_dag.py`, and `ruff check` on edited files.
