# X03 & X08 Validation Results

Target: `origin/v2` (`0da3c825`) in worktree `feat/v2-exp-x03-x08`
Harness: `benchmarks/x03_x08_validation/run.py` -> `benchmarks/x03_x08_validation/result.json`
Tests: `tests/test_exp_x03_x08.py`
Counting: deterministic local regex units (`regex-alnum-and-symbol-v1`), not model tokenizer counts; no network or optional encoder dependency.

## Summary

- **X03 (scope-aware deduplication & grouping, TCB-04/13/15/18)**
  - Identical CI output (50 lines, 3,249 chars, 650 local units):
    - `fold_lossless`: 86 chars (`-97.35%`), 19 local units (`-97.08%`), idempotent.
    - `preprocess_logs` (default & `structural=True`): 70 chars, 17 local units (`-97.38%`).
  - Distinct-fact retention across 14 near-duplicate pairs (digit/alpha repo paths, status codes `409`/`500`, durations `30ms`/`30s`, percents `4.8%`/`4.3%`, negation flips, version bumps `v1.2.3`/`v1.2.4`, multilingual EN/ZH/JA/AR/RU/KO):
    - `fold_lossless`: **14/14** retained, **0** false merges.
    - `preprocess_logs(..., structural=True)`: **14/14** retained, **0** false merges.
    - `preprocess_logs` (default): **6/14** retained, **8** false merges (expected contract gap — default template masking collapses volatile digits/durations/digit-bearing paths).
    - `mask_template`: **11/14** merged (volatile-field masking by design).
    - `error_fingerprints`: **10** pairs merged onto 1 fingerprint; Arabic error keyword (`خطأ`) undetected (`arabic_error_detected: false`).
  - Cross-section assignment supersession: **7/7** passed (`0` failures) after fixing Finding 2 below.
  - Adversarial input (deterministic fields in `result.json`):
    - 10,000 repeated lines: **609,915 chars saved**, idempotent.
    - 2,000-char pathological slash/digit line: output length 5.
    - Optional wall-clock/memory diagnostics and runner/Python metadata are written only with `--timings PATH`; they are not committed evidence.

- **X08 (retry transparency & fault injection, arXiv:2611.23307, TCB-05/07/10/12/23/25)**
  - **8/8** scenarios passed after fixing Finding 1 below.
  - Counters:
    - `duplicate_effects`: **0**
    - `unauthorized_effects`: **0**
    - `false_completions`: **0**
    - `blocked_uncertain_ops`: **5**

## Bugs Fixed (Minimal, Regression-Tested)

1. **`src/tameru/runtime/handoff.py:141-151,232-263`** (X08)
   - `_valid_effect_dicts` did not reject duplicate `effect_id`s in imported bundles (unlike `export_handoff_bundle`), producing conflicting duplicate `resolved_effects` entries (`(('eff-dup', 'completed'), ('eff-dup', 'aborted'))`). Fixed by rejecting duplicate `effect_id`s -> `handoff_integrity_failed`.
   - `import_handoff_bundle` silently applied last-write-wins for duplicate `EffectReceipt`s sharing an `effect_id`, allowing contradicting receipts (`aborted` + `completed`) to resolve as `completed`. Fixed by tracking conflicting duplicate receipts and blocking them (`needs_clarification=True`).
   - `import_handoff_bundle` ignored host `EffectReceipt`s contradicting a bundle's claimed terminal status (`completed` vs host `aborted`), allowing false completion. Fixed by blocking contradicting terminal claims (`needs_clarification=True`). Identical duplicate receipts remain idempotent.

2. **`src/tameru/core/supersession.py:2370-2419`** (X03)
   - The prose marker supersession path (`marker_ids`) ran before section scoping without checking whether both blocks are pure config assignments in disjoint non-empty sections. A pure assignment whose value contained a marker substring (e.g. `[cache] host_addr = override.internal`) evicted `[database] host_addr = db.internal` (`kept={2}` instead of `{0, 2}`). Fixed by moving the `marker_ids` pass after the scope walk and skipping eviction when both blocks are pure assignments in disjoint non-empty config sections.
   - The marker scope guard now accepts comment-only and trailing-comment lines via `_pure_assignments(..., allow_comments=True)` (used only by `_pure_section_scopes`; the deletion-safety caller still keeps commented blocks). Comment-bearing regression cases cover both config blocks.

3. **`benchmarks/x03_x08_validation/run.py`** (harness evidence)
   - Removed the optional, unpinned `tiktoken` network path and replaced model-token claims with deterministic local regex unit counts. Dropped wall-clock/memory fields from committed `result.json`; optional `--timings PATH` emits them with runner metadata, and `--check` verifies the committed JSON matches a fresh deterministic run.

## Contract-Level Gaps Documented (Unchanged to Avoid Breaking Pinned Behavior)

- `src/tameru/analysis/mask.py:26-34,45-81`: `mask_template` masks all digit-bearing 3+-segment paths, durations (`30ms`/`30s`), version numbers (`v1.2.3`/`v1.2.4`), percentages (`4.8%`/`4.3%`), status codes (`409`/`500`), and Unicode decimal digits (`٣٠ms`/`٥٠ms`). Callers needing exact numeric/unit/path distinctions must use `fold_lossless` or `preprocess_logs(..., structural=True)`.
- `src/tameru/analysis/fingerprints.py:118-121`: `_DIAGNOSTIC_LOCALE_RE` omits Arabic (`خطأ`), so `error_fingerprints("خطأ فشل الاتصال 409")` returns `{}`.
- `src/tameru/core/supersession.py:34-52`: `_SUPERSESSION_MARKERS` is English-only and `_TOKEN_RE` is ASCII-only; non-English negation flips are safely retained rather than falsely superseded.
- `src/tameru/core/supersession.py` marker scope guard: scope identity is the raw parent spelling, so mixed-format blocks that happen to share a parent name are treated as one scope (documented limitation).

## Verification

- `PYTHONPATH=src python benchmarks/x03_x08_validation/run.py` -> wrote deterministic `result.json`, X08 `8/8`, X03 supersession `0` failures.
- `PYTHONPATH=src python benchmarks/x03_x08_validation/run.py --check` -> committed `result.json` matches fresh deterministic output.
- `PYTHONPATH=src python -m pytest -q tests/test_exp_x03_x08.py tests/test_handoff_continuation.py tests/test_supersession_reassignment.py tests/test_supersession_fail_open.py tests/test_supersession_index_equivalence.py tests/test_fold_lossless.py tests/test_log_templates.py` -> `637 passed`.
- `python scripts/check_host_rules.py` -> passed.
- `python scripts/check_dag.py` -> passed.
- `ruff check` on edited/new files.
