# Task-boundary vs capacity-trigger compaction — dev-split replay

Measured on the **dev split only** (one scenario per family, 12 scenarios, 128K
window) with [`replay_fitter.py`](replay_fitter.py). The holdout was never read.
Question: does the AutoCompact-style hypothesis — *compact completed tool outputs
at task boundaries instead of waiting for capacity pressure* — win under exact
KV-cache prefix economics?

## Why this needs a measurement, not an argument

Boundary compaction sounds strictly better: act while the cache is warm, compress
outputs whose task has finished, keep the prompt append-only inside a phase. But
it only helps if (a) one compression pass per output shrinks enough to hold the
window, and (b) the one-time rewrite at each boundary costs less cache than the
capacity trigger's mid-stream rewrites. Both are empirical.

## Methodology (reproduce)

```
python -m benchmarks.session_corpus.replay_fitter --squeez <squeez checkout>
```

* Registered numbers: [`task-boundary-result.json`](task-boundary-result.json).
* Tokenisation is exact cl100k_base when tiktoken is installed (`verified: true`
  in the result), estimate:v2 otherwise; cache blocks are 64 tokens, pricing is
  the replay-only table in `src/tameru/context_planner/v1/prices.json`.
* **tb arms are index-anchored**: a step's compressed form is computed once at the
  boundary and never recompressed, so inside a phase the prompt is pure append.
  This is the *only* cache-honest form of boundary compaction — recompressing the
  whole prefix every turn would invalidate the cache every turn by construction.
* A **break** is a turn whose reusable prefix is more than one block shorter than
  the previous turn's length: previously cached blocks were invalidated.
* Fact scoring is leak-free: gold facts only score the final per-step shown text,
  never feed any policy. `archive` counts facts absent from the final context but
  verbatim in the archived original, i.e. recoverable through scoped retrieval.

## Results (128K window, dev split, exact cl100k)

| arm | final tokens | over 128K | input tokens | prefix breaks | facts held | sonnet-5.5-5m | deepseek-v4-pro |
|---|---:|---:|---:|---:|---:|---:|---:|
| stock (no compaction) | 2,987,701 | 12/12 | 10,249,321 | 0 | 100.0% | $8.200 | $2.133 |
| capacity fit (0.30→0.12) | 767,826 | **0/12** | 4,165,573 | 34 | 35.4% (+153 archived) | **$8.029** | **$2.115** |
| tb phase boundary | 1,711,564 | 9/12 | 6,657,658 | 49 | 75.5% (+58 archived) | $10.054 | $2.642 |
| tb turn boundary | 1,700,510 | 8/12 | 6,567,212 | 51 | 75.1% (+59 archived) | $10.090 | $2.652 |
| admit 0.25 + capacity | 573,246 | **0/12** | 2,915,043 | 20 | 34.2% (+156 archived) | **$4.499** | **$1.183** |
| admit 0.25 + tb phase | 1,240,974 | 5/12 | 4,349,875 | 29 | 66.2% (+80 archived) | $4.691 | $1.227 |

## Findings

1. **Boundary-only compaction cannot hold the window.** Compressing each output
   exactly once leaves 9/12 (phase) or 8/12 (turn) scenarios over 128K, because
   single-pass extract ratios are too weak. Only the capacity loop's escalation
   ladder — extract → brief → pointer, reaching 0.5–8% of raw bytes — actually
   fits. A trigger that may act once per output is structurally weaker than a
   trigger that may act repeatedly under pressure.
2. **The cache-break avoidance predicted for boundary compaction does not
   materialise, even in its most cache-honest form.** The one-time rewrite at
   each boundary costs 49–51 breaks against capacity's 34: every boundary freezes
   all prior steps at once, so each rewrite invalidates a long prefix. Capacity
   compaction rewrites fewer, older blocks and its `payback` gate refuses
   rewrites whose savings do not cover the cache they destroy. tb arms are also
   *more expensive in dollars than stock* at the Anthropic profile ($10.05 vs
   $8.20): rewriting a long warm prefix costs more than never compacting at all.
3. **Admission-time reduction dominates the entire trigger question.** Cutting
   each output once at ingest (`admit_ratio 0.25`) before any trigger logic runs
   drops cost from $8.03 to $4.50 with *fewer* breaks (20 vs 34) and is the only
   arm pair where boundary compaction comes close to breaking even. When outputs
   arrive pre-shrunk, the trigger debate matters an order of magnitude less.
4. **Fact visibility trades against fit, not against the trigger choice.**
   tb arms keep more facts verbatim in context (75% vs 35%) precisely because
   they fail to compact — they pay for it in overflow and dollars. Every dropped
   fact in the capacity arms remains verbatim in the archive (`archived` column),
   which is what scoped retrieval (`context.search`/restore) exists to serve;
   the right comparison is retrieval-inclusive and belongs to the live-model
   qualification rounds (RB-1/RB-2), not this replay.

## Limitations

* FitSession's internal counting here is v2's stock estimate:v2; exact cl100k is
  used only for prefix accounting. Numbers shift slightly with the estimate:v2
  accuracy overhaul (the capacity arm fits a little tighter); the conclusions are
  structural, not numeric.
* 12 scenarios, one per family, English-dominant build/test/tool output. The
  `--all-scenarios` flag runs the full dev split for a wider sample.
* Costs are replay-only figures from prices.json; the file's own caveat applies
  (no live billed probe yet).
* The phase heuristic reads only `tool`+`args` of each step — no gold data. Real
  hosts have cleaner boundary signals (user turns, task completion events), which
  can only reduce boundary frequency, not increase compression power per output.
