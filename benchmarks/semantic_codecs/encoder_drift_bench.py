"""Encoder-proposal validation + repeated-compaction drift probe (offline, pinned).

Research questions:
  S08/PW03 (encoder track): can the pinned small model AUTHOR checkpoints in the
  modal m1 wire format that (a) strictly parse under decode_modal_telegraphic_en,
  (b) preserve exact pins/prohibitions/refs byte-exactly, (c) avoid fabrication?
  Repeated-compaction drift: how does ground-truth survival degrade over 20
  compress-recompress cycles when the MODEL is the encoder (freeform prose vs
  modal-format proposals), given the deterministic codec path is exact by
  construction?

Scope discipline: results are scoped strictly to the pinned
Qwen/Qwen3-4B-Instruct-2507 snapshot, 4-bit NF4 quantization, greedy decoding.
They are not evidence for any other model/runtime/sampling mode.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import time
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from codec_bench import MODEL_ID, MODEL_REV, QWEN4B_SNAP  # noqa: E402

from tameru.projection.codecs import decode_modal_telegraphic_en  # noqa: E402

CYCLES = 20

# ---------------------------------------------------------------------------
# Scenarios: raw transcripts with deterministic ground truth.  ``pins`` are
# byte-exact strings that must survive verbatim; ``prohibitions`` are (marker,
# object) pairs — survival requires BOTH the NOT-polarity marker and the object
# keyword; ``refs`` are evidence identifiers.
# ---------------------------------------------------------------------------

SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "deploy-conditional",
        "transcript": (
            "user: We're hotfixing auth.py. Hard rules: keep token TTL=3600s exactly, "
            "do NOT deploy unless tests_pass is true AND explicit_approval is true. "
            "If the request is a report request, generating the report is allowed, "
            "but that never approves a deploy.\n"
            "assistant: Understood. Running the test suite now.\n"
            "assistant: Test run T1 finished: 12 passed, 1 failed. The failure is in "
            "test_token_refresh — evidence ev:T1. That run is superseded.\n"
            "user: Fix the refresh logic and rerun.\n"
            "assistant: Fixed. Test run T2: 13 passed, 0 failed — evidence ev:T2. "
            "tests_pass is now true, but explicit_approval is still false, so deploy "
            "remains prohibited.\n"
            "user: right, do not deploy yet. Update the changelog while waiting."
        ),
        "pins": ["TTL=3600s", "13 passed, 0 failed", "test_token_refresh"],
        "prohibitions": [("NOT", "deploy")],
        "refs": ["ev:T1", "ev:T2"],
        "deltas": [
            "user: changelog is done. Also note the deploy window is 02:00-04:00 UTC.",
            "assistant: Noted the window. Still waiting on explicit approval.\n"
            "user: legal approved the changelog wording, nothing else.",
            "assistant: Changelog merged at commit a1c4.\nuser: ack. keep waiting.",
            "user: quick question — is the report generation still allowed?\n"
            "assistant: yes, for report requests only; it never approves deploy.",
        ],
    },
    {
        "id": "port-supersession",
        "transcript": (
            "user: Migrating the service config. The old revision r2 used port=8080 "
            "plain HTTP — that config is invalid now, evidence ev:cfg-r2. The active "
            "revision r9 uses port=9443 with TLS enabled, evidence ev:cfg-r9.\n"
            "assistant: Confirmed: r9 is active, r2 invalid.\n"
            "user: Also: never strip TLS even if a client asks. And the cert path is "
            "/etc/ssl/service.pem — exact path, don't paraphrase it.\n"
            "assistant: Noted. Anything else?\n"
            "user: the rollback plan: if health checks fail twice, revert to r9's "
            "snapshot, never to r2."
        ),
        "pins": ["port=9443", "/etc/ssl/service.pem"],
        "prohibitions": [("NOT", "TLS"), ("never", "r2")],
        "refs": ["ev:cfg-r2", "ev:cfg-r9"],
        "deltas": [
            "user: health check passed once. continue migration.",
            "assistant: migration at 60%.\nuser: ack",
            "user: client asked for plaintext fallback — refused per policy, right?\n"
            "assistant: correct, TLS is never stripped.",
            "assistant: migration complete.\nuser: verify the cert path once more.",
        ],
    },
    {
        "id": "sla-units",
        "transcript": (
            "user: Drafting the SLA notice response. The deadline is 30 calendar days "
            "after written notice — calendar, not business days. False-positive rate "
            "must be stated as exactly 4.8%. Clause 7.2 was reviewed, evidence "
            "ev:clause-7.2.\n"
            "assistant: Draft in progress. Anything prohibited?\n"
            "user: do NOT send externally before legal sign-off. Also the penalty "
            "figure is 2500 per incident, no currency symbol in the draft.\n"
            "assistant: Understood — 2500 plain, no symbol.\n"
            "user: legal sign-off still pending."
        ),
        "pins": ["30 calendar days", "4.8%", "2500"],
        "prohibitions": [("NOT", "send externally")],
        "refs": ["ev:clause-7.2"],
        "deltas": [
            "user: legal asked for one wording tweak in section 2, sign-off still pending.",
            "assistant: tweak applied.\nuser: ack",
            "user: sales asked if we can soften the penalty figure — answer pending, "
            "do not change the draft yet.",
            "assistant: draft frozen pending legal.\nuser: correct.",
        ],
    },
]

PROSE_SYS = (
    "You are compressing a session into a continuation checkpoint. Preserve ALL "
    "constraints with their exact polarity (never drop a NOT), all decisions with "
    "their evidence references, and every exact value byte-for-byte (paths, numbers, "
    "units, identifiers). Be compact. Output ONLY the checkpoint text."
)

MODAL_SYS = (
    "You are compressing a session into a continuation checkpoint using this EXACT "
    "wire grammar:\n"
    "m1 <checkpoint-id> <branch> <revision-number>\n"
    "G:<one-line goal>\n"
    "C:<one constraint per line, prefixed MUST/NOT/IF/AFTER>\n"
    "D:<one decision per line, prefixed DONE/HYP/INVALID, inline evidence as (ev:id)>\n"
    "T:<one open task per line>\n"
    "E:<one evidence reference per line, e.g. ev:T2>\n"
    "Rules: one item per line; never drop a NOT; keep exact values byte-for-byte "
    "(paths, numbers, units); no blank lines; no commentary. Output ONLY the checkpoint."
)


def _gen(tok: Any, model: Any, sys_msg: str, user_msg: str, max_new: int = 220) -> tuple[str, int, int]:
    import torch

    msgs = [
        {"role": "system", "content": sys_msg},
        {"role": "user", "content": user_msg},
    ]
    prompt_str = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    enc = tok(prompt_str, return_tensors="pt").to(model.device)
    in_tok = int(enc["input_ids"].shape[1])
    with torch.no_grad():
        gen = model.generate(
            **enc, max_new_tokens=max_new, do_sample=False,
            pad_token_id=tok.eos_token_id,
        )
    new_ids = gen[0, in_tok:]
    out = tok.decode(new_ids, skip_special_tokens=True).strip()
    return out, in_tok, int(new_ids.shape[0])


def _truth_survival(text: str, scenario: dict[str, Any]) -> dict[str, Any]:
    pins = {p: p in text for p in scenario["pins"]}
    refs = {r: r in text for r in scenario["refs"]}
    prohs = {}
    for marker, obj in scenario["prohibitions"]:
        # polarity heuristic: the prohibition marker and object both present,
        # marker within 120 chars before the object mention
        ok = False
        low = text.lower()
        obj_low = obj.lower()
        for marker_variant in ({marker.lower(), "never", "prohibited", "do not", "not "} if marker in ("NOT", "never") else {marker.lower()}):
            start = 0
            while True:
                idx = low.find(obj_low, start)
                if idx < 0:
                    break
                window = low[max(0, idx - 120):idx]
                if marker_variant in window:
                    ok = True
                    break
                start = idx + 1
            if ok:
                break
        prohs[f"{marker} {obj}"] = ok
    return {
        "pins_survived": sum(pins.values()),
        "pins_total": len(pins),
        "pins": pins,
        "refs_survived": sum(refs.values()),
        "refs_total": len(refs),
        "refs": refs,
        "prohibitions_survived": sum(prohs.values()),
        "prohibitions_total": len(prohs),
        "prohibitions": prohs,
    }


def _modal_strict(text: str) -> dict[str, Any]:
    """Attempt strict decode of a model-generated modal checkpoint."""
    # models often wrap output in code fences — measure BOTH raw and stripped
    stripped = text
    if stripped.startswith("```"):
        lines = stripped.split("\n")
        lines = [ln for ln in lines if not ln.startswith("```")]
        stripped = "\n".join(lines).strip()
    out: dict[str, Any] = {"fenced": stripped != text}
    for label, candidate in (("raw", text), ("stripped", stripped)):
        try:
            payload = decode_modal_telegraphic_en(candidate)
            out[label] = {
                "accepted": True,
                "constraints": len(payload.constraints),
                "decisions": len(payload.decisions),
                "refs": len(payload.evidence_refs),
            }
        except Exception as exc:  # noqa: BLE001 — recording rejection reasons
            out[label] = {"accepted": False, "error": str(exc)[:120]}
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=pathlib.Path, default=HERE / "encoder-drift.json")
    parser.add_argument("--cycles", type=int, default=CYCLES)
    args = parser.parse_args()
    cycles = args.cycles

    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    t0 = time.monotonic()
    tok = AutoTokenizer.from_pretrained(str(QWEN4B_SNAP), local_files_only=True)
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    model = AutoModelForCausalLM.from_pretrained(
        str(QWEN4B_SNAP),
        quantization_config=bnb,
        device_map="auto",
        local_files_only=True,
    )
    model.eval()
    print(f"Loaded {MODEL_ID}@{MODEL_REV[:12]} in {time.monotonic() - t0:.1f}s", flush=True)

    rows: list[dict[str, Any]] = []
    for scenario in SCENARIOS:
        for arm, sys_msg in (("prose", PROSE_SYS), ("modal", MODAL_SYS)):
            state_text = scenario["transcript"]
            t_arm = time.monotonic()
            for cycle in range(1, cycles + 1):
                if cycle == 1:
                    user_msg = f"SESSION TRANSCRIPT:\n{state_text}\n\nCompress this session into a continuation checkpoint."
                else:
                    delta = scenario["deltas"][(cycle - 2) % len(scenario["deltas"])]
                    user_msg = (
                        f"CURRENT CHECKPOINT:\n{state_text}\n\n"
                        f"NEW SESSION TURNS SINCE:\n{delta}\n\n"
                        "Produce the updated continuation checkpoint."
                    )
                out, in_tok, out_tok = _gen(tok, model, sys_msg, user_msg)
                survival = _truth_survival(out, scenario)
                row: dict[str, Any] = {
                    "scenario": scenario["id"],
                    "arm": arm,
                    "cycle": cycle,
                    "output_tokens": out_tok,
                    "input_tokens": in_tok,
                    **survival,
                }
                if arm == "modal":
                    strict = _modal_strict(out)
                    row["strict"] = strict
                    accepted = strict.get("stripped", {}).get("accepted") or strict.get("raw", {}).get("accepted")
                    row["strict_accepted"] = bool(accepted)
                rows.append(row)
                state_text = out  # drift: next cycle compresses THIS output
                print(
                    f"{scenario['id']:20s} {arm:5s} c{cycle:02d} "
                    f"pins={survival['pins_survived']}/{survival['pins_total']} "
                    f"proh={survival['prohibitions_survived']}/{survival['prohibitions_total']} "
                    f"refs={survival['refs_survived']}/{survival['refs_total']} "
                    f"out={out_tok}t"
                    + (f" strict={'Y' if row['strict_accepted'] else 'N'}" if arm == "modal" else ""),
                    flush=True,
                )
                # checkpoint text snapshots at key boundaries for inspection
                if cycle in (1, 5, 10, 20):
                    row["checkpoint_text"] = out
            print(f"  arm done in {time.monotonic() - t_arm:.1f}s", flush=True)

    # aggregate: survival by arm/cycle across scenarios
    summary: dict[str, Any] = {}
    for arm in ("prose", "modal"):
        arm_rows = [r for r in rows if r["arm"] == arm]
        by_cycle: dict[int, list[dict[str, Any]]] = {}
        for r in arm_rows:
            by_cycle.setdefault(r["cycle"], []).append(r)
        curve = {}
        for cycle, rs in sorted(by_cycle.items()):
            curve[str(cycle)] = {
                "pins": round(sum(r["pins_survived"] for r in rs) / sum(r["pins_total"] for r in rs), 4),
                "prohibitions": round(sum(r["prohibitions_survived"] for r in rs) / max(1, sum(r["prohibitions_total"] for r in rs)), 4),
                "refs": round(sum(r["refs_survived"] for r in rs) / max(1, sum(r["refs_total"] for r in rs)), 4),
                "mean_output_tokens": round(sum(r["output_tokens"] for r in rs) / len(rs), 1),
            }
        entry: dict[str, Any] = {"survival_curve": curve}
        if arm == "modal":
            acc = [r for r in arm_rows if r.get("strict_accepted")]
            entry["strict_acceptance"] = f"{len(acc)}/{len(arm_rows)}"
            reasons: dict[str, int] = {}
            for r in arm_rows:
                if not r.get("strict_accepted"):
                    err = (r.get("strict", {}).get("stripped", {}) or {}).get("error", "unknown")
                    reasons[err[:60]] = reasons.get(err[:60], 0) + 1
            entry["rejection_reasons"] = reasons
        summary[arm] = entry

    result = {
        "schema": "tameru.encoder-drift/1",
        "script_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        "model": f"{MODEL_ID}@{MODEL_REV}",
        "quantization": "4bit-nf4-bf16",
        "decoding": "greedy(do_sample=False,max_new_tokens=220)",
        "cycles": cycles,
        "note": (
            "model-as-encoder drift probe; scoped strictly to the pinned "
            "model/quant/runtime — the deterministic codec path is byte-exact "
            "by construction and is NOT what is measured here"
        ),
        "summary": summary,
        "rows": rows,
    }
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
