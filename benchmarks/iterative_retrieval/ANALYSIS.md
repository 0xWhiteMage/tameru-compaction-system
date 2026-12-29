# RB-2 analysis — live iterative retrieval vs static one-shot

n=70 LongBench tasks (30 hotpotqa, 40 2wikimqa — the design targeted 80;
question-key deduplication removed 10), Qwen3-4B-Instruct-2507 4-bit driving
real `ContextSession` tool handlers. Pre-registered design in
[`DESIGN.md`](DESIGN.md); per-task rows in `result.jsonl`, aggregate in
`result.json`. This document is written **after** the measurement, against
the hypotheses registered **before** it.

## Verdicts on the pre-registered hypotheses

| hypothesis | verdict | evidence |
|---|---|---|
| **H1** loop viability: well-formed retrieval in ≥80% of tasks | **failed** (73%) — but hygiene is perfect | 51/70 tasks used tools at all; 0 malformed calls, 0 rejected calls, 0 hallucinated refs in 151 calls |
| **H2** iterative gold-evidence retrieval > static | **falsified** | iterative 37/70 (53%) vs static 52/70 (74%), paired on the same items |
| **H3** iterative F1 ≥ static F1 | **falsified** | iterative 0.375 vs static 0.469 (full-context upper bound 0.479) |
| **H4** cost shape: ≥60% cache coverage, ≤2× billable | **confirmed** | 64.8% of iterative input tokens cache-reused; uncached 2412 vs static 1620 tokens/task = 1.49× |

## Headline numbers

| arm | F1 | EM | gold in evidence | input tok/task | cached | wall s/task |
|---|---:|---:|---:|---:|---:|---:|
| closed (no evidence) | 0.288 | 16/70 | — | 64 | — | 0.4 |
| **full** (upper bound) | **0.479** | 27/70 | 65/70 | 6,065 | — | 1.7 |
| **static** one-shot recall | **0.469** | 25/70 | **52/70** | **1,684** | — | **0.6** |
| iterative tools-only | 0.375 | 19/70 | 37/70 | 6,853 | 4,441 | 13.3 |
| combined static+tools | 0.427 | 23/70 | 52/70 | 2,764 | 1,071 | 2.6 |

## What actually happened — four structural findings

**1. Retrieval quality is not the bottleneck.** Conditioned on the model
choosing to retrieve at all, iterative gold-evidence retrieval is 73%
(37/51) — statistically indistinguishable from static's 74%. The v2 recall
primitives return the right content when driven. The failure is downstream:
multi-round tool loops destabilize the 4B model's final answering. Iterative
F1 *among tool-users* is 0.353 versus 0.435 among non-users, and 10
destruction cases (static F1 beats iterative by >0.3 with active tool use)
outnumber the 4 genuine retrieval rescues.

**2. The model's skip decisions are correct, but retrieval doesn't convert.**
Closed-book F1 is 0.496 on the 19 tasks the model chose not to retrieve for
versus 0.211 on the tasks it did retrieve for — the model retrieves exactly
when retrieval is needed. But on those need-it tasks the loop converts only
part-way: F1 0.353 against the static arm's 0.469 overall. Retrieval-aware
behavior exists at 4B scale; retrieval-*exploiting* behavior does not.

**3. The datasets diverge — multi-hop composition is where iteration helps.**
On hotpotqa, iterative is strictly harmful among tool-users (0 wins, 6
losses paired against static; mean F1 0.405 vs static's 0.673). On 2wikimqa
the picture flips: iterative 0.353 vs static 0.315, with all 4 genuine
rescue cases in this dataset (e.g. 2wikimqa-cc32: static 0.0 → iterative
1.0 via 5 chained calls). hotpotqa questions answer from one passage pair —
the raw question is already the right query, and extra rounds only add
noise. 2wikimqa's compositional questions reward query reformulation,
which is the one thing static one-shot structurally cannot do.

**4. Combined-arm passivity: tools alongside static content go unused.**
With static hits already in context, the model retrieved in only 2/70 tasks
(mean 0.13 calls) — including tasks where the static content was provably
insufficient (static F1 0.0). Combined F1 0.427 sits *below* static-only
0.469 despite identical gold evidence (52 both): the iterative prompt frame
and extra scaffolding degrade answer discipline without buying adaptation.
At 4B scale, "give the model static retrieval plus tools in case" is not a
free lunch — it is a small tax.

## Implications for the engine

- **The question-as-query BM25 baseline is strong** and hard for a small
  model-driven loop to beat. Static one-shot retrieval (74% gold, F1 within
  0.01 of full context at 28% of the tokens) should be the default posture
  this engine is qualified against; iterative retrieval is not a
  replacement at small-model scale.
- **The loop machinery itself is sound**: zero malformed calls, zero
  rejections, zero hallucinated refs across 151 calls through the real
  production handlers — the v2 tool surface is driveable by a 4B model
  without correction scaffolding. Nothing in these results indicts the
  tools; the gap is the driver's reasoning budget.
- **Cost shape is favorable when loops do run**: 64.8% prefix-cache reuse
  means the multi-round growth is mostly cache hits, not billable tokens.
  If a future model converts retrieval well, the economics already work.
- **The output-token overhead is the hidden cost** (post-measurement
  observation, outside the pre-registered input-focused H4): iterative
  tool-users burn a mean 239 completion tokens per task on inter-round
  reasoning versus ~4 for static — output tokens typically price at 4–5×
  input. Loop depth itself stays modest (3 calls median, max 6, the 8-call
  production budget never hit), so this is reasoning verbosity, not
  runaway looping — but any honest cost model of iterative retrieval must
  price it.
- **Where iteration earns its keep is compositional multi-hop questions.**
  A routing design — static first, iterate only when the question type or
  an insufficiency signal warrants it — matches where the measured wins
  live. The combined arm shows 4B models cannot do this routing themselves.

## Limitations

- Single model (Qwen3-4B-Instruct-2507, 4-bit), single sampling seed per
  arm. Sampling noise is visible in the data: 5 of the 9 "rescue" cases had
  zero tool calls — pure answer variance — so paired win/loss counts carry
  roughly ±5 tasks of noise either way. The headline gaps (F1 0.375 vs
  0.469; 10 destructions vs 4 genuine rescues) are far larger than that.
- LongBench answers partly leak into 4B parametric memory (closed-book F1
  0.288 floor; 0.496 on model-skipped tasks), which compresses all arms
  upward and understates retrieval value — it does not change the ordering.
- n=70, English-only, extract-compressed passages. The dedupe deviation
  (70 vs the designed 80) is a corpus property discovered at build time,
  recorded here rather than renegotiated.
- Wall-clock times are single-host diagnostics, not evidence.

## Reproduction

```
cd benchmarks/iterative_retrieval
python serve_qwen.py &   # CUDA torch, ~5s load, port 8399
python driver.py run     # writes result.jsonl per task, result.json aggregate
```

Deterministic given the pinned model revision
(`cdbee75f17c01a7cc42f958dc650907174af0554`), dataset revision
(`5e628be450b7e67fb7ae6e201bd6d8f7056f7672`), seed and server: the pipeline
output was byte-identical across repeated smoke runs and process restarts
before this measurement. Tool calls execute against the real v2
`ContextToolHandler` in-process; no content is persisted beyond digests and
bounded previews.
