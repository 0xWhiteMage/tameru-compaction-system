# Task-boundary vs capacity-trigger compaction — dev-split replay (schema v2)

Measured on the **full dev split** (every scenario of every family, 128K
window) with [`replay_fitter.py`](replay_fitter.py). The holdout was never read.
Question: does the AutoCompact-style hypothesis — *compact completed tool outputs
at task boundaries instead of waiting for capacity pressure* — win on measured
prefix-cache reuse economics?

## What this replay measures — and what it does not

**Measured**: exact cl100k_base token counts (tiktoken) of every per-turn
prompt body; prefix reuse over the joined tool-output payload, comparing
consecutive turns in 64-token blocks. Per arm the report carries raw
`cache_write_tokens` / `cache_read_tokens` — those are the evidence.

**Not included**: system instructions, tool schemas, user messages, output
reserve, provider minimum cacheable lengths, cache breakpoint behaviour, and
TTL/expiry. This is a *partial-cost replay over the context payload*, not an
exact simulation of any provider's KV-cache billing. The dollar figures are
kept as `indicative_cost_usd` — a lower-bound magnitude indicator at list
prices, since the original analysis' dollar magnitudes were decision-relevant
— but the token counts are primary and the exclusions above apply to every
conclusion drawn from them.

## Why this needs a measurement, not an argument

Boundary compaction sounds strictly better: act while the cache is warm, compress
outputs whose task has finished, keep the prompt append-only inside a phase. But
it only helps if (a) one compression pass per output shrinks enough to hold the
window, and (b) the one-time rewrite at each boundary costs less cache than the
capacity trigger's mid-stream rewrites. Both are empirical.

## Methodology (reproduce)

```
pip install tiktoken   # required for exact counts; NOT in the dev extra
python -m benchmarks.session_corpus.replay_fitter --squeez <squeez checkout>
```

The full dev split is the default; `--first-per-family` is a quick-iteration
mode only and its output is not the registered artifact. Multi-arm runs shard
the scenario list across up to 15 worker processes (strided assignment,
canonical-order merge) — scenario replays are independent, FitSession and the
token ledger reset per scenario, and per-scenario costs sum in the same order
the serial loop would use, so sharding changes execution layout, never
results. Byte-identity between the sharded and serial paths is verified on
the stock/capacity probe pair; `--arms` with a single arm runs the serial
path exactly.

* Registered numbers: [`task-boundary-result.json`](task-boundary-result.json),
  whose `reproduction` block pins the base revision, Python/platform, tiktoken
  version, the sha256 of the pricing table, and the exact scenario ids.
  **Independent verification**: check out the `base_revision` recorded in the
  artifact (the harness commit that produced it — necessarily an ancestor of
  the commit registering it), rerun the same command with the pinned squeez
  inputs, and compare the measurement fields: arm rows, token counts,
  scenario ids, the prices-file sha256, and `base_revision` itself. Those
  fields are deterministic and host-independent. `reproduction.command`,
  `platform`, `python`, and the tiktoken version are recorded *provenance*,
  not comparison fields — a correct rerun on a different machine or Python
  reports its own environment there while the measurements still match
  exactly. The host-dependent `task-boundary-diagnostics.json` written
  alongside is explicitly not part of the comparison either.
* Tokenisation is exact cl100k_base when tiktoken is installed (`verified: true`
  in the result), estimate:v2 otherwise; cache blocks are 64 tokens, pricing is
  the replay-only table in `src/tameru/context_planner/v1/prices.json`.
* Wall-clock seconds and Python-heap peaks are recorded under `diagnostics` —
  host-dependent, never part of the evidence. The token ledger is streaming:
  it holds only the previous turn's text and ids, so memory stays bounded at
  two prompts regardless of corpus size.
* **tb arms are index-anchored**: a step's compressed form is computed once at the
  boundary and never recompressed, so inside a phase the prompt is pure append.
  This is the *only* cache-honest form of boundary compaction — recompressing the
  whole prefix every turn would invalidate the cache every turn by construction.
* A **break** is a turn whose reusable prefix is more than one block shorter than
  the previous turn's length: previously cached blocks were invalidated.
* Fact scoring is leak-free: gold facts only score the final per-step shown text,
  never feed any policy. `archive` counts facts absent from the final context but
  verbatim in the archived original, i.e. recoverable through scoped retrieval.

## Results (128K window, full dev split — 132 scenarios, exact cl100k)

Token counts are the primary evidence (measured, exact). Dollar figures are
`indicative_cost_usd` — the exclusions in the first section apply.

| arm | final tokens | over 128K | input tokens | cache write | cache read | prefix breaks | facts held | sonnet-5.5-5m | deepseek-v4-pro |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| stock (no compaction) | 32,445,210 | 132/132 | 111,415,279 | 32,464,495 | 78,950,784 | 0 | 100.0% | $89.056 | $23.163 |
| capacity fit (0.30→0.12) | 8,773,018 | **0/132** | 47,558,066 | 35,179,506 | 12,378,560 | 348 | 35.0% (+1618 archived) | $89.187 | $23.491 |
| tb phase boundary | 20,140,188 | 92/132 | 76,733,796 | 42,558,692 | 34,175,104 | 544 | 76.7% (+581 archived) | $109.814 | $28.841 |
| tb turn boundary | 19,992,130 | 91/132 | 76,292,787 | 42,796,659 | 33,496,128 | 560 | 76.4% (+588 archived) | $110.341 | $28.983 |
| admit 0.25 + capacity | 6,550,344 | **0/132** | 32,511,093 | 20,225,397 | 12,285,696 | 238 | 35.2% (+1613 archived) | **$51.792** | **$13.619** |
| admit 0.25 + tb phase | 14,244,918 | 42/132 | 50,811,909 | 19,915,781 | 30,896,128 | 346 | 67.3% (+814 archived) | $52.879 | $13.824 |

Per-scenario spread of facts-held (min/max/mean) — the variance the aggregate
hides: capacity 10.5/71.4/35.1, admit+capacity 5.0/85.7/35.2, tb phase
35.0/100/76.3. Full rows with per-scenario digests are in the artifact.

## Findings

1. **Boundary-only compaction cannot hold the window — confirmed at scale.**
   Compressing each output exactly once leaves 92/132 (phase) or 91/132 (turn)
   scenarios over 128K, because single-pass extract ratios are too weak. Only
   the capacity loop's escalation ladder — extract → brief → pointer, reaching
   0.5–8% of raw bytes — actually fits (0/132 over). A trigger that may act
   once per output is structurally weaker than a trigger that may act
   repeatedly under pressure.
2. **The cache-break avoidance predicted for boundary compaction does not
   materialise — the gap widens at scale.** The one-time rewrite at each
   boundary costs 544–560 breaks against capacity's 348: every boundary freezes
   all prior steps at once, so each rewrite invalidates a long prefix. Capacity
   compaction rewrites fewer, older blocks and its `payback` gate refuses
   rewrites whose savings do not cover the cache they destroy. tb arms cost
   *measurably more than stock* at both profiles ($109.8 vs $89.1): rewriting a
   long warm prefix costs more than never compacting at all.
3. **Boundary granularity barely matters.** tb_phase and tb_turn land within
   7 facts-held of each other (1908 vs 1901) at nearly identical cost
   (Δ$0.53 on $110) and similar breaks (544 vs 560) — the phase heuristic's
   extra intelligence buys nothing the turn clock doesn't already provide.
   Where a boundary trigger is used at all, the cheaper signal suffices.
4. **Capacity compaction is cost-neutral, not cost-saving — a reversal the
   small sample hid.** At 12 scenarios the capacity arm looked slightly
   cheaper than stock; at 132 the relationship flips ($89.187 vs $89.056).
   The mechanism is visible in the write/read columns: compaction's rewrites
   push cache-write volume *above* stock's (35.2M vs 32.5M tokens), and the
   write premium eats the read savings at these price ratios. What the
   capacity trigger actually buys is the *window fit* (0/132 over), not
   dollars. Window fitting is a hard requirement for correctness at finite
   context, so the trigger still earns its place — but the honest framing is
   that fitting the window costs roughly what it saves.
5. **Admission-time reduction dominates the entire trigger question —
   strengthened.** Cutting each output once at ingest (`admit_ratio 0.25`)
   before any trigger logic runs drops indicative cost from $89.2 to $51.8
   (−42%) with *fewer* breaks (238 vs 348) and is the only configuration
   family where compaction is unambiguously cheaper than stock. When outputs
   arrive pre-shrunk, the trigger debate matters an order of magnitude less;
   even the boundary variant nearly breaks even ($52.9 with tb phase).
6. **Fact visibility trades against fit, not against the trigger choice.**
   tb arms keep more facts verbatim in context (77% vs 35%) precisely because
   they fail to compact — they pay for it in overflow and dollars. Every
   dropped fact in the capacity arms remains verbatim in the archive
   (`archived` column), which is what scoped retrieval exists to serve. What
   this replay measures ends there: it counts verbatim recoverability, not
   retrieval quality. Whether a live model actually finds and uses archived
   facts is a separate question with its own harness and model
   configuration — it is outside this replay, and no finding above relies
   on it.

## Limitations

* FitSession's internal counting here is v2's stock estimate:v2; exact cl100k
  is used only for prefix accounting. This regeneration already incorporates
  the estimate:v2 accuracy overhaul from #267 — the capacity arm's numbers
  shifted versus the pre-#267 sample (its cost rose ~3% on the same probe
  scenarios), which is exactly why the artifact needed regenerating on the
  refreshed base. Conclusions are structural, not numeric.
* 132 scenarios, English-dominant build/test/tool output, dev split only.
  Per-scenario spread is wide (see above): family-level behaviour varies
  enough that no smaller sample should be cited for these comparisons.
* Costs are indicative replay figures from prices.json; the file's own caveat
  applies (no live billed probe yet), and the partial-cost exclusions listed
  at the top of this document apply throughout — most importantly, real
  providers bill system instructions and tool schemas on every turn, which
  raises all arms' costs but does not change their ordering.
* The phase heuristic reads only `tool`+`args` of each step — no gold data.
  Real hosts have cleaner boundary signals (user turns, task completion
  events), which can only reduce boundary frequency, not increase compression
  power per output.
* Wall-clock and memory diagnostics exist in a separate file for a reason;
  the registered artifact alone is the reproducible evidence.
