# RB-2: live-model iterative retrieval — pre-registered measurement design

Written before any measurement run. Results land in `result.json` +
`ANALYSIS.md` in this directory; deviations from this document are recorded
there, not silently edited here.

## Question

The v2 tool surface (`context.recall` / `context.search` / `context.restore`,
WP-P2-09, landed in PR #262) lets a model pull evidence back from archived
originals across multiple rounds instead of relying on one-shot static
retrieval. Untested live until now: does a real model actually drive the loop,
and does iterative retrieval beat the static one-shot baseline enough to
matter?

## Hypotheses

- **H1 (loop viability)**: in the iterative arms the model issues well-formed
  tool calls that retrieve content in ≥80% of tasks (no malformed-argument
  storm, no immediate-answer refusal to retrieve).
- **H2 (retrieval quality)**: iterative gold-evidence retrieval rate exceeds
  static one-shot's. Static baseline reference: 71% (216/305) on the sealed
  longbench-recall experiment; this run re-measures static on the same items
  for a paired comparison.
- **H3 (answer quality)**: iterative answer F1 ≥ static F1, ideally
  approaching the full-context upper bound. No superiority claim is
  pre-registered beyond static parity — the loop may trade quality for cost.
- **H4 (cost shape)**: iterative total input tokens exceed static one-shot
  (multi-round conversation growth), but KV-cache prefix reuse covers ≥60%
  of iterative input tokens, so billable-equivalent tokens stay within 2× of
  static. Reported honestly either way.

## Corpus

LongBench `hotpotqa` + `2wikimqa` (dev split only — the sealed `_e` held-out
files are never touched), dataset revision
`5e628be450b7e67fb7ae6e201bd6d8f7056f7672`, same source as the sealed
longbench-recall experiment. First 40 rows per dataset in file order with
`length <= 6000` words (the same cap the original experiment used for GPU
memory), skipping rows whose question text duplicates an earlier row.
n=80 tasks total, deterministic selection.

The first 12 rows per dataset were the original experiment's tuning rows;
they are dev data and remain eligible here.

## Session construction

Per task, identical across retrieval arms: passages are split from the
flattened LongBench `context` string on `(?=^Passage \d+:\n)` boundaries and
ingested one at a time into a real `ContextSession` (MemoryStore, extract
policy, eval tenant) via `step(lossy_compress=True, original_input=part)` —
exactly the sealed experiment's archival construction. Every passage becomes
an archived original retrievable through the engine's real read paths.

## Arms

All arms answer the same question with the same answer instruction
("Give only the shortest exact answer…") reused verbatim from the sealed
experiment. Model, quantization, sampling and server are identical across
arms.

| arm | context given | tools |
|---|---|---|
| `closed` | none (floor) | none |
| `full` | every passage concatenated (upper bound) | none |
| `static` | one-shot `session.recall(question)` hits, library defaults, verbatim sealed-experiment construction | none |
| `iterative` | passage count + labels only — no content | `context.recall` / `context.search` / `context.restore` |
| `combined` | static hits upfront **plus** labels | same tools |

The iterative arms are pure-retrieval measurements: the model starts from
"N passages are archived, use the tools to find what you need" and nothing
else. `combined` mirrors the production posture (compressed content upfront
plus tools on demand).

## Tool loop

- OpenAI-style function schemas for the three retrieval tools; the server's
  native Qwen3 `<tool_call>` parsing produces structured calls.
- Each call is executed through the real `ContextToolHandler` —
  scope/revision/quota/coalescing enforced, nothing stubbed. `ToolBudget`
  defaults: `max_calls_per_revision=8` (retrieval never bumps the revision,
  so effectively 8 calls per task), restore cap 16 KiB per call.
- Tool responses are serialized to JSON tool messages verbatim (hits text,
  truncated flags, unmatched_terms — the real `ToolResponse.data`).
- After the 8th tool call, or if the model stops calling tools, it answers.
  Hard stop at 12 rounds total; a final "answer now with what you have"
  instruction forces completion.
- `context.propose` / `context.pin` / `context.update_intent` are excluded:
  mutation-adjacent, not retrieval. Recorded as a scope limit.

## Model and serving

Qwen3-4B-Instruct-2507, revision `cdbee75f17c01a7cc42f958dc650907174af0554`,
4-bit NF4 double-quantized, bf16 compute, RTX 4080, torch 2.8.0+cu128,
transformers 5.27.1. Serving: the v2-shadow OpenAI-compatible shim
(`server.py`) — temperature 0.7 / top-p 0.8 top-k 20 sampling with
`torch.manual_seed(7)` reset per generation, KV-cache prefix reuse across
rounds (cached-token counts reported per call). Sampling is deterministic
given identical token streams on identical hardware; exact reproduction
requires the same GPU/torch build.

## Metrics per task per arm

- answer EM / contains / normalized-token F1 vs gold answers — the sealed
  experiment's graders verbatim
- `gold_in_text`: gold answer string present in the prompt text
  (static/full) or in any tool response or the final prompt (iterative)
- retrieval arms additionally: tool calls issued, malformed/rejected calls,
  bytes restored, rounds used, input/output/cached tokens summed across
  rounds, wall time

Primary comparisons (paired by task): iterative vs static, combined vs
static, iterative vs full.

## Failure taxonomy (counted, not hidden)

- `no_tool_use`: iterative arm answers without any call
- `malformed`: model emits unparseable or schema-invalid calls
- `budget_exhausted`: 8-call cap hit before answering
- `rejected_calls`: handler rejections (unauthorised/stale/malformed_args)
- `hallucinated_ref`: search/restore against refs that do not exist
- server errors / context overflow (CAP 40960 tokens)

## Out of scope

- No held-out `_e` data, ever.
- No claim about larger/API models — Qwen3-4B is the measurement subject;
  generalization is explicitly future work.
- No mutation tools, no multi-session state, no policy variation.

## Amendment 1 — before the measurement run (post-smoke, pre-run)

The smoke test (2 tasks) showed the iterative arms answering with verbose
reasoning where the static arms answer tersely — an answer-style artifact of
the differing prompt frame, not a retrieval difference (example: correct
entity present but diluted across a paragraph, F1 0.03 vs 1.0 on identical
evidence). The measurement isolates retrieval, not answer style, so the
iterative system prompt's format instruction is strengthened to match the
static arms' enforcement strength: exact-answer-only, no sentences, no
explanation, repeated immediately before the question. Smoke also confirmed
H1 viability in miniature (3 well-formed calls per iterative task, correct
answers) and a production-relevant behavior: the combined arm issues zero
tool calls when upfront content suffices — kept as a measurement, not a bug.

## Amendment 2 — at corpus build time (pre-run)

The corpus construction yields 70 tasks, not the 80 the Corpus section
targeted: fewer rows than expected pass `length <= 6000` and question-key
deduplication removes duplicates across the two datasets. The measurement
ran on all 70 rather than padding the corpus with rows outside the
pre-registered selection rule — changing the rule post hoc would have been
the worse deviation. n=70 is fixed for every arm, so all comparisons are
paired on identical items.
