# Semantic codec validation — solidified format design and measured evidence

**Scope discipline:** every live-model number in this directory is scoped strictly to the
pinned `Qwen/Qwen3-4B-Instruct-2507@cdbee75f17c01a7cc42f958dc650907174af0554`, its own
tokenizer and chat template, 4-bit NF4 quantization (bf16 compute), greedy decoding
(`do_sample=False`, `max_new_tokens=24`). It is **not** evidence for any other model,
quantization, runtime, or sampling mode — the `CodecRegistry` exact-profile contract exists
precisely because of that. Token counts are exact tokenizer outputs, never byte/char proxies.

## The solidified representation design (validated positions)

1. **Atomic-line modal format.** One item per line, section tags `C`/`D`/`T`/`E`,
   operators (`MUST`/`NOT`/`IF`/`AFTER`/`DONE`/`HYP`/`INVALID`/`REF`) as content prefixes
   composed by the intent bridge. Atomic lines are the mechanism that preserves
   supersession, negation and confusable distinctions (evidence below).
2. **Inline `(ev:…)` citations** inside the line text. Bare or sigil-adjoined ids measurably
   break exact reference extraction (`ev:cfg-r9` → `r9`/`prom-cpu`); inline parenthesised
   refs and flat labelled ref lines do not.
3. **Byte-exact verbatim spans** in counted trailing blocks. Exact pins, filenames, hashes,
   units, quotations, error signatures, permission constraints, raw logs, code and tool
   protocol bytes are never normalised, translated or re-tokenised.
4. **Born-strict canonical decoding.** One canonical encoding per string (bare when safe,
   exact `\uXXXX`-escaped JSON form otherwise), ASCII digits with no leading zeros, no
   trailing whitespace/newline, ordering/duplicate/unknown-section rejection. Line breaks
   beyond `\n` (U+2028/U+2029/NEL), C0/C1 controls, bidi controls and format characters are
   always escaped — `splitlines()` can never disagree with `split("\n")`.
5. **Input-only compression.** Tool schemas, tool calls and tool results stay in the
   host-native protocol; the codec applies only to the state projection the model reads.
   (Notation Matters, arXiv:2605.29676: delimiter-light formats collapse parallel tool
   calls and cascade parse failures in agentic loops.)
6. **No per-occurrence legends** on small checkpoints: measured legend tax is +37–45 tokens
   per rendering (~25–40% of checkpoint size), see `token-audit.json` `modal_ascii` vs
   `modal_ascii_nolegend`. Format teaching belongs in the stable preamble when reused.
7. **Controlled concise English is the canonical representation language.** Pure
   zh-Hans/es/ru/ko checkpoints cost *more* tokens once technical identifiers are preserved
   (`exp-l0-results.json`); mixed en-zh shorthand is a separate opt-in codec family,
   qualified per target model — never a default.
8. **Fail-open default.** `CodecRegistry` stays empty: nothing renders through
   `modal_telegraphic_en` until a maintainer registers the exact
   `(codec, version, model, tokenizer, template, triple)` profile after positive measured
   evidence; every other request falls back to `canonical_en` with a closed reason.

## Rejected candidates (measured or literature-backed)

| Candidate | Evidence |
|---|---|
| `modal_unicode` default | 17/20 (85%) on Qwen3-4B (`qwen3-4b-probe.json`): conditional inversion + both ref-binding probes lost — symbols don't carry meaning for the model |
| `telegraphic_en` semicolon-joined lines | 17/20 (85%) on bridge-style payloads (`codec-validate.json`): supersession answered 12 vs correct 13, ref-binding `r9` vs `ev:cfg-r9`, confusable inversion — cramming multiple items into one line loses exactly the distinctions operators exist to preserve |
| TOON/TRON-style delimiter-light protocols | literature: parallel tool-call collapse, newline fragility, prompt-tax on short payloads; sentinel wrappers measurably *increase* small-model leak rates (Blackwell re-examination) |
| Grammar-dropped prose | literature (CAVEWOMAN): input-side grammar compression raises cost and lowers accuracy |
| Pure non-English defaults | tokenizer audit: no savings, often negative once identifiers preserved |
| Aggressive fixed-ratio compression | literature (Linguistic Rules, Lost in Compression): accuracy collapse, worst on non-English |
| Per-occurrence operator legends | +37–45 tokens per rendering measured |

## Measurement 1 — multi-tokenizer exact audit (`token-audit.json`)

4 tokenizers (`cl100k_base`, `o200k_base`, `o200k_harmony`, `Qwen3-4B`) × 13 formats ×
13 checkpoints (6 aligned multilingual + 7 adversarial intent). Headline (Suite B mean,
cl100k): `modal_ascii_nolegend` 106.9 ≈ `telegraphic_en_nolegend` 106.0 (tied cheapest
structured), `canonical_en` 156.0, `concise_prose` 66.9 (content-only reference, carries
no ids/refs/spans). Operator fertility: ASCII ops 1–2 tokens each; `⇒` costs 3 on cl100k
(prefer `→`/`->`); zh operators 1 token on o200k/Qwen but up to 3 on cl100k.

## Measurement 2 — format-family screen (`qwen3-4b-probe.json`)

20 adversarial probes × 10 renderings, pinned model. `canonical_en`, `minified_json`,
`typed_kv_s06`, `modal_enzh_nolegend`, `concise_prose` all 20/20; `telegraphic_en_nolegend`,
`modal_ascii`, `modal_ascii_nolegend`, `modal_enzh` 19/20 (all failures are ref-binding or
conditional); `modal_unicode` 17/20. Every failure mode is structural-readability, never
content loss. Output tokens flat (3.0–3.6) across all formats — no output bloat.

## Measurement 3 — shipped-codec validation (`codec-validate.json`)

The decisive experiment: identical bridge-style payloads (inline citations), rendered by
the three shipped codecs, same probes, pinned model.

| codec | accuracy | mean prompt tokens | checkpoint tokens total | vs canonical |
|---|---:|---:|---:|---:|
| `canonical_en` | **20/20 (1.000)** | 228.4 | 1185 | — |
| `telegraphic_en` | 17/20 (0.850) | 178.8 | 835 | −29.5% tokens, −15pp accuracy |
| `modal_telegraphic_en` | **20/20 (1.000)** | 184.2 | 872 | **−26.4% tokens, ±0 accuracy** |

`modal_telegraphic_en` per-category: conditional 2/2, confusable 1/1, exact_unit 3/3,
hyp_vs_done 2/2, multilingual 3/3, negation 2/2, ordering 2/2, ref_binding 2/2,
supersession 3/3. Every `modal_telegraphic_en` probe rendering additionally passed the
strict-decode roundtrip gate inside the harness itself.

## Measurement 4 — encoder-proposal + repeated-compaction drift (`encoder-drift.json`)

The model-as-encoder experiment: pinned Qwen3-4B compresses 3 raw session transcripts,
then re-compresses its own output plus small deterministic delta turns for 20 cycles,
in two arms — freeform prose vs modal-m1-format proposals. Ground truth per scenario:
byte-exact pins, prohibition polarity, evidence refs.

**Truth survival at cycle 20** (fraction of cycle-0 ground truth, mean over scenarios):

| arm | exact pins | prohibitions | evidence refs | output size |
|---|---:|---:|---:|---|
| prose | 0.62 | 0.75 | 0.80 | 78t → 220t (hits generation cap by c10) |
| modal | 0.75 | **1.00** | **1.00** | 163t → 173t (stable fixed point) |

Findings, scoped to the pinned profile:

1. **The loss is mostly front-loaded**: both arms degrade at the first compression and
   then plateau — re-compressing already-compressed text is a near-fixed-point operation.
   Catastrophic cumulative drift is not the dominant failure at 20 cycles; the level
   established at cycle 1 is. Prose additionally grows unboundedly into the generation
   cap (truncation becomes the next loss mechanism), while modal output converges to a
   byte-stable checkpoint (sla-units cycle 1 == cycle 20 exactly).
2. **Operator-prefixed atomic lines preserve prohibition polarity perfectly** (1.00 at
   every cycle) where prose drops one in four prohibitions at first compression — the
   sla-units prose arm loses "do NOT send externally" at cycle 1 and never recovers it.
   Evidence refs likewise: modal 6/6 at c20, prose 4/6.
3. **Strict-parse acceptance of model-authored modal: 39/60 (65%)**, scenario-dependent
   (deploy-conditional 19/20, sla-units 20/20, port-supersession 0/20). Dominant rejection:
   `malformed bare modal value` (20/21) — the space-after-tag habit; one ordering error.
   Every malformed proposal is a safe ValueError rejection, never a silent misparse —
   but a 4B model cannot reliably author canonical wire format freehand. Encoder-side
   generation needs grammar-constrained decoding or (the validated architecture) a
   deterministic reducer/bridge producing the format, with model proposals treated as
   untrusted input under strict-parse validation.
4. **Freehand generation fabricates**: invented evidence ids (`ev:U1`, `ev:rollback`),
   pseudo-references (`E:legal-sign-off-pending`), header revision drift, occasional
   operator misuse (`INVALID` for a merely-pending state), pin paraphrase
   (`port=9443` → "port 9443" — the one persistent modal pin loss). This is exactly
   why the bridge binds record text by `payload_digest` and degrades unverifiable text
   to opaque markers rather than letting the model regenerate content, and why exact
   pins ride in counted verbatim spans instead of model-regenerated lines.

## Reproduction

```
python benchmarks/semantic_codecs/codec_bench.py tokens       # exact tokenizer audit
python benchmarks/semantic_codecs/codec_bench.py eval-qwen    # format-family screen (GPU)
python benchmarks/semantic_codecs/codec_bench.py eval-codec   # shipped-codec validation (GPU)
python benchmarks/semantic_codecs/encoder_drift_bench.py      # encoder-proposal + 20-cycle drift (GPU, ~27 min)
```

`eval-qwen`/`eval-codec` require the pinned snapshot in the local HF cache and a CUDA GPU
(~5 GB free in 4-bit). Outputs write next to this file.

## Explicitly still UNMEASURED

- Drift beyond 20 cycles, with larger transcripts, or with task-continuation turns
  that require the model to ACT on the checkpoint rather than only re-compress it.
- Encoder-proposal validation under grammar-constrained decoding (does constraint
  raise acceptance without degrading fidelity?), and extra-call accounting.
- Cross-family recipients (no non-Qwen chat model available locally), multilingual
  Tier-1 live screens.
- Any model, quantization or runtime other than the pinned profile above.
