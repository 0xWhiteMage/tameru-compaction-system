# Semantic codec validation — solidified format design and measured evidence

**Scope discipline:** every live-model number in this directory is scoped strictly to the
pinned `Qwen/Qwen3-4B-Instruct-2507@cdbee75f17c01a7cc42f958dc650907174af0554`, its own
tokenizer and chat template, 4-bit NF4 quantization (bf16 compute), greedy decoding
(`do_sample=False`, `max_new_tokens=24`, except the drift probe's `max_new_tokens=220`). It is
**not** evidence for any other model, quantization, runtime, or sampling mode — the
`CodecRegistry` exact-profile contract exists precisely because of that. Token counts are
exact tokenizer outputs, never byte/char proxies.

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
   beyond `\n` (U+2028/U+2029/NEL), C0/C1 controls, bidi controls, format characters and lone
   surrogates (U+D800–U+DFFF) are always escaped — `splitlines()` and UTF-8 encoding can
   never disagree with the wire.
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
| `telegraphic_en` semicolon-joined lines | 17/20 (85%) on bridge-composed payloads (`codec-validate.json`): supersession answered 12 vs correct 13, ref-binding wrong on B02, confusable inversion on B07 — cramming multiple items into one line loses exactly the distinctions operators exist to preserve |
| TOON/TRON-style delimiter-light protocols | literature: parallel tool-call collapse, newline fragility, prompt-tax on short payloads; sentinel wrappers measurably *increase* small-model leak rates (Blackwell re-examination) |
| Grammar-dropped prose | literature (CAVEWOMAN): input-side grammar compression raises cost and lowers accuracy |
| Pure non-English defaults | tokenizer audit: no savings, often negative once identifiers preserved |
| Aggressive fixed-ratio compression | literature (Linguistic Rules, Lost in Compression): accuracy collapse, worst on non-English |
| Per-occurrence operator legends | +37–45 tokens per rendering measured |

## Measurement 1 — multi-tokenizer exact audit (`token-audit.json`)

4 tokenizers (`cl100k_base`, `o200k_base`, `o200k_harmony`, `Qwen3-4B`) × 13 formats ×
13 checkpoints (6 aligned multilingual + 7 adversarial intent). Suite B payloads are now
composed by `IntentState -> intent_state_to_payload` (real bridge), so the structured
formats measure real bridge output. Headline (Suite B mean, cl100k): `modal_ascii_nolegend`
106.9 (cheapest structured), `telegraphic_en_nolegend` 128.4, `canonical_en` 179.1,
`concise_prose` 66.9 (content-only reference, carries no ids/refs/spans). Operator fertility:
ASCII ops 1–2 tokens each on cl100k; Unicode and zh operators range 1–3 tokens across the
audited tokenizers (prefer the compact ASCII forms). All three live-model artifacts record
`script_sha256` for the exact committed `codec_bench.py` revision that produced them.

## Measurement 2 — format-family screen (`qwen3-4b-probe.json`)

20 adversarial probes × 10 renderings, pinned model. Shipped-codec rows (`canonical_en`,
`minified_json`, `typed_kv_s06`, `telegraphic_en_nolegend`) use bridge-composed payloads;
`modal_ascii`/`modal_unicode`/`modal_enzh` and `concise_prose` remain synthetic candidate
renderings from source claims/prose (not `CodecRegistry`-qualified shipped codecs).
`canonical_en`, `minified_json`, `typed_kv_s06`, `modal_enzh_nolegend`, `concise_prose` all
20/20; `telegraphic_en_nolegend`, `modal_ascii`, `modal_ascii_nolegend`, `modal_enzh` 19/20;
`modal_unicode` 17/20. Every failure mode is structural-readability, never content loss.
Output tokens flat (3.0–3.6) across all formats — no output bloat.

## Measurement 3 — shipped-codec validation (`codec-validate.json`)

The decisive experiment: identical Suite B payloads composed through the real
`IntentState -> intent_state_to_payload` bridge and rendered through
`CodecRegistry.select_and_render` for the exact registered profile, same probes, pinned
model. `codec-validate.json` records the bridge source, rendering path and codec profile.

| codec | accuracy | mean prompt tokens | checkpoint tokens total | vs canonical |
|---|---:|---:|---:|---:|
| `canonical_en` | **20/20 (1.000)** | 243.4 | 1301 | — |
| `telegraphic_en` | 17/20 (0.850) | 193.2 | 946 | −27.3% tokens, −15pp accuracy |
| `modal_telegraphic_en` | 19/20 (0.950) | 199.2 | 988 | **−24.1% tokens, −5pp accuracy** |

`modal_telegraphic_en` per-category: conditional 2/2, confusable 0/1, exact_unit 3/3,
hyp_vs_done 2/2, multilingual 3/3, negation 2/2, ordering 2/2, ref_binding 2/2,
supersession 3/3. The single modal failure is the B07 confusable probe (model answered
`yes` to whether Cyrillic `аuth.py` and ASCII `auth.py` are the same file); this is reported
as measured, not rounded to 20/20. Every `modal_telegraphic_en` probe rendering also passed
the strict-decode round-trip gate through the registry inside the harness itself.

## Measurement 4 — encoder-proposal + repeated-compaction drift (`encoder-drift.json`)

The model-as-encoder experiment: pinned Qwen3-4B compresses 3 raw session transcripts,
then re-compresses its own output plus small deterministic delta turns for 20 cycles,
in two arms — freeform prose vs modal-m1-format proposals. Ground truth per scenario:
byte-exact pins, prohibition polarity, evidence refs. The artifact records heuristic
verbatim keyword survival curves; findings below distinguish that heuristic from direct
snapshot adjudication.

**Heuristic keyword survival at cycle 20** (fraction of cycle-0 ground truth, mean over scenarios):

| arm | exact pins | prohibitions (keyword heuristic) | evidence refs | output size |
|---|---:|---:|---:|---|
| prose | 0.62 | 0.75 | 0.80 | 78t → 220t (hits generation cap by c10) |
| modal | 0.75 | **1.00** | **1.00** | 163t → 173t (stable fixed point) |

The prohibition heuristic requires the literal object substring (e.g. `send externally`)
within 120 chars after a negation marker, so it is a lexical survival metric, not a
semantic judgment. Direct adjudication of the four prohibition tuples from stored cycle-1
and cycle-20 snapshots shows **all four preserved semantically in both arms**:
deploy-conditional `NOT deploy` (prose `deploy_prohibited=true` / `no_deploy_until…`;
modal `MUST NOT deploy unless…`), port-supersession `NOT strip TLS` and `never r2` (prose
`Never strip TLS` / `never to r2`; modal `MUST not strip TLS` / `MUST not revert to
revision r2`), and sla-units `NOT send externally` (prose `No external transmission until
legal sign-off`; modal `MUST NOT send externally before legal sign-off`). The prose 0.75
reflects the paraphrase "No external transmission" not matching `send externally`; modal
1.00 partly reflects `not ` matching broadly. The artifact has 5 refs total (2 + 2 + 1):
modal 5/5, prose 4/5 (`0.80`).

Findings, scoped to the pinned profile:

1. **The loss is mostly front-loaded**: both arms degrade at the first compression and
   then plateau — re-compressing already-compressed text is a near-fixed-point operation.
   Catastrophic cumulative drift is not the dominant failure at 20 cycles; the level
   established at cycle 1 is. Prose additionally grows unboundedly into the generation
   cap (truncation becomes the next loss mechanism), while modal output converges to a
   byte-stable checkpoint (sla-units cycle 1 == cycle 20 exactly).
2. **Prohibition polarity and evidence refs:** the keyword heuristic reports modal 1.00 vs
   prose 0.75 across cycles, but direct snapshot adjudication found all four prohibitions
   semantically preserved in both arms (the prose gap is paraphrase, not a dropped
   prohibition). For evidence refs, modal preserves all 5/5 at cycle 20 and prose 4/5
   (0.80).
3. **Strict-parse acceptance of model-authored modal: 39/60 (65%)**, scenario-dependent
   (deploy-conditional 19/20, sla-units 20/20, port-supersession 0/20). Rejection messages:
   `malformed bare modal value` (20) and `out-of-order modal section D:` (1). The harness's
   `_modal_strict` catches generic `Exception` and records only the message, so the
   artifact proves safe rejection with the error message but does not record exception
   classes; all 21 were rejected, never silently misparsed. A 4B model cannot reliably
   author canonical wire format freehand; encoder-side generation needs
   grammar-constrained decoding or (the validated architecture) a deterministic
   reducer/bridge producing the format, with model proposals treated as untrusted input
   under strict-parse validation.
4. **Freehand generation fabricates**: invented evidence ids (`ev:U1`, `ev:rollback`),
   pseudo-references (`E:legal-sign-off-pending`), header revision drift, occasional
   operator misuse (`INVALID` for a merely-pending state), and pin paraphrase. Two
   persistent modal pin losses account for 6/8 = 0.75 at cycle 20: deploy-conditional's
   exact `13 passed, 0 failed` becomes "test suite fixed and passed", and port-supersession's
   exact `port=9443` becomes "port 9443". This is exactly why the bridge binds record text
   by `payload_digest` and degrades unverifiable text to opaque markers rather than letting
   the model regenerate content, and why exact pins ride in counted verbatim spans instead
   of model-regenerated lines.

## Reproduction

```
python benchmarks/semantic_codecs/codec_bench.py tokens       # exact tokenizer audit
python benchmarks/semantic_codecs/codec_bench.py eval-qwen    # format-family screen (GPU)
python benchmarks/semantic_codecs/codec_bench.py eval-codec   # shipped-codec validation (GPU)
python benchmarks/semantic_codecs/encoder_drift_bench.py      # encoder-proposal + 20-cycle drift (GPU, ~27 min)
```

`eval-qwen`/`eval-codec` require the pinned snapshot in the local HF cache and a CUDA GPU
(~5 GB free in 4-bit). Outputs write next to this file; all artifacts bind to the exact
committed `codec_bench.py`/`encoder_drift_bench.py` SHA-256 recorded in `script_sha256`.

## Explicitly still UNMEASURED

- Drift beyond 20 cycles, with larger transcripts, or with task-continuation turns
  that require the model to ACT on the checkpoint rather than only re-compress it.
- Encoder-proposal validation under grammar-constrained decoding (does constraint
  raise acceptance without degrading fidelity?), and extra-call accounting.
- Cross-family recipients (no non-Qwen chat model available locally), multilingual
  Tier-1 live screens.
- Any model, quantization or runtime other than the pinned profile above.
