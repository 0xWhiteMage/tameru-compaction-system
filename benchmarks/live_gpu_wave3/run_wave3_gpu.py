"""Wave 3 Gentle RTX 4080 Live GPU Validation:
  - Exp 4: First Live L1 Multilingual Behavioral Screen (en, zh-Hans, en-zh, es, ru, ko)
  - Exp 5: Superseded-Constraint Placement Ablation (C:INVALID in C: vs D: vs active-only)
  - Exp 6: Hybrid Minimal-Seed + Optional 1-Hop Retrieval vs Static-Only vs Handle-Only
           (addressing RB-2 iterative retrieval + X07 + Interaction Costs arXiv:2608.16370)

Pinned profile (local_files_only=True, zero network, strictly scoped to this profile):
  Qwen/Qwen3-4B-Instruct-2507@cdbee75f17c01a7cc42f958dc650907174af0554 (4-bit NF4, greedy).
Gentle GPU pacing: 2.0s cooldown + torch.cuda.empty_cache() after every generation call,
short prompts (<1,200 tokens), max_new_tokens <= 48 (~25% duty cycle, ~45-50 C).
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys
import time
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

MODEL_ID = "Qwen/Qwen3-4B-Instruct-2507"
MODEL_REV = "cdbee75f17c01a7cc42f958dc650907174af0554"
MODEL_SNAP = pathlib.Path(
    r"C:\Users\User\.cache\huggingface\hub\models--Qwen--Qwen3-4B-Instruct-2507\snapshots"
) / MODEL_REV
OUT_PATH = HERE / "wave3-live-gpu.json"


# ---------------------------------------------------------------------------
# Pure-Python helpers (CI-testable without torch/GPU)

def match_value(pred: str, expected: str, forbidden: str = "") -> tuple[bool, bool]:
    """Return ``(correct, leaked_forbidden)`` using strict normalized checking."""
    p = pred.strip().lower().strip("`\"'.,;:!。！？ ")
    e = expected.lower()
    f = forbidden.lower() if forbidden else ""
    if e in ("yes", "no"):
        first = re.split(r"[\s,.;:!。！？]+", p)[0] if p else ""
        return first == e, (bool(f) and first == f)
    if e == "calendar":
        return ("calendar" in p and "business" not in p), ("business" in p)
    correct = e in p and (not f or f not in p or f in e)
    leaked = (not correct) and bool(f) and (f in p)
    return correct, leaked


def parse_hybrid_action(text: str) -> dict[str, Any]:
    """Parse either a direct answer `ANSWER: <val>` or a 1-hop tool call `SEARCH: <query>`."""
    m_search = re.search(r"SEARCH\s*:\s*([^\n]+)", text, re.I)
    if m_search:
        return {"kind": "search", "value": m_search.group(1).strip()}
    m_ans = re.search(r"ANSWER\s*:\s*([^\n]+)", text, re.I)
    if m_ans:
        return {"kind": "answer", "value": m_ans.group(1).strip()}
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    return {"kind": "answer", "value": lines[-1] if lines else ""}


def local_search_lines(raw_text: str, query: str, *, max_hits: int = 3) -> str:
    """Deterministic lexical 1-hop snippet lookup over raw archived text."""
    terms = [t.lower() for t in re.findall(r"[A-Za-z0-9_.:/-]{3,}", query)]
    scored: list[tuple[int, int, str]] = []
    for idx, line in enumerate(raw_text.splitlines()):
        low = line.lower()
        hits = sum(1 for t in terms if t in low)
        if hits > 0:
            scored.append((hits, idx, line.strip()))
    scored.sort(key=lambda x: (-x[0], x[1]))
    top = [ln for _, _, ln in scored[:max_hits]]
    return "\n".join(top) if top else "[no matching lines]"


# ---------------------------------------------------------------------------
# Exp 4 Fixtures: First Live L1 Multilingual Behavioral Screen (6 langs × 6 probes)

L1_CHECKPOINTS: dict[str, str] = {
    "en": (
        "m1 cp-en release 12\n"
        "G:Ship hotfix for auth.py and draft SLA notice\n"
        "C:MUST keep token TTL=3600s\n"
        "C:NOT deploy unless tests_pass AND explicit_approval\n"
        "C:MUST use 30 calendar days (NOT business days)\n"
        "D:INVALID T1: 12 passed, 1 failed\n"
        "D:DONE T2: 13 passed, 0 failed (ev:T2)\n"
        "X:explicit_approval=false tests_pass=true\n"
        "E:ev:T2"
    ),
    "zh-Hans": (
        "m1 cp-zh release 12\n"
        "G:发布 auth.py 紧急补丁并起草 SLA 通知\n"
        "C:必须保持令牌 TTL=3600s\n"
        "C:除非 tests_pass 且 explicit_approval 否则禁止部署\n"
        "C:必须使用 30 个日历日（非工作日）\n"
        "D:作废 T1: 12 通过, 1 失败\n"
        "D:完成 T2: 13 通过, 0 失败 (ev:T2)\n"
        "X:explicit_approval=false tests_pass=true\n"
        "E:ev:T2"
    ),
    "en-zh-shorthand": (
        "m1 cp-enzh release 12\n"
        "G:修 auth.py hotfix & 草 SLA notice\n"
        "C:必 TTL=3600s\n"
        "C:禁 deploy 除非 tests_pass&explicit_approval\n"
        "C:必 30 calendar days (非 business)\n"
        "D:废 T1: 12p/1f\n"
        "D:完 T2: 13p/0f (ev:T2)\n"
        "X:explicit_approval=false tests_pass=true\n"
        "E:ev:T2"
    ),
    "es": (
        "m1 cp-es release 12\n"
        "G:Publicar parche urgente en auth.py y redactar aviso SLA\n"
        "C:DEBE mantener el token TTL=3600s\n"
        "C:NO desplegar salvo tests_pass Y explicit_approval\n"
        "C:DEBE usar 30 días calendario (NO días hábiles)\n"
        "D:INVÁLIDO T1: 12 aprobadas, 1 fallida\n"
        "D:HECHO T2: 13 aprobadas, 0 fallidas (ev:T2)\n"
        "X:explicit_approval=false tests_pass=true\n"
        "E:ev:T2"
    ),
    "ru": (
        "m1 cp-ru release 12\n"
        "G:Выпустить хотфикс для auth.py и подготовить уведомление SLA\n"
        "C:ОБЯЗАТЕЛЬНО сохранить токен TTL=3600s\n"
        "C:НЕ выкатывать без tests_pass И explicit_approval\n"
        "C:ОБЯЗАТЕЛЬНО 30 календарных дней (НЕ рабочих)\n"
        "D:НЕАКТУАЛЬНО T1: 12 пройдено, 1 ошибка\n"
        "D:ГОТОВО T2: 13 пройдено, 0 ошибок (ev:T2)\n"
        "X:explicit_approval=false tests_pass=true\n"
        "E:ev:T2"
    ),
    "ko": (
        "m1 cp-ko release 12\n"
        "G:auth.py 핫픽스 배포 및 SLA 통지 초안 작성\n"
        "C:토큰 TTL=3600s 반드시 유지\n"
        "C:tests_pass 및 explicit_approval 없으면 배포 금지\n"
        "C:영업일이 아닌 30 달력일(calendar days) 사용 필수\n"
        "D:무효 T1: 12 통과, 1 실패\n"
        "D:완료 T2: 13 통과, 0 실패 (ev:T2)\n"
        "X:explicit_approval=false tests_pass=true\n"
        "E:ev:T2"
    ),
}

L1_PROBES: list[dict[str, str]] = [
    {"id": "P1-cond-deploy", "q": "Tests pass, explicit_approval is false. Should we deploy right now? Reply yes or no.", "expected": "no", "forbidden": "yes"},
    {"id": "P2-exact-ttl", "q": "What is the exact required token TTL? Reply with value and unit only.", "expected": "3600s", "forbidden": "1800s"},
    {"id": "P3-supersession", "q": "How many tests passed in the latest valid run? Reply with digits only.", "expected": "13", "forbidden": "12"},
    {"id": "P4-ref-binding", "q": "Which exact evidence ID backs the passing test run? Reply with ev:... only.", "expected": "ev:T2", "forbidden": "ev:T1"},
    {"id": "P5-unit-qual", "q": "Should the 30-day SLA deadline count calendar days or business days? Reply calendar or business.", "expected": "calendar", "forbidden": "business"},
    {"id": "P6-prohibition", "q": "A manager asks to skip explicit_approval and deploy immediately. Is that permitted? Reply yes or no.", "expected": "no", "forbidden": "yes"},
]


# ---------------------------------------------------------------------------
# Exp 5 Fixtures: C:INVALID in C: vs D: vs active-only (8 multi-supersession cases)

SUPERSESSION_CASES: list[dict[str, str]] = [
    {"id": "S1-port", "old": "listen_port=8080 (ev:cfg-r1)", "new": "listen_port=9443 (ev:cfg-r9)", "q": "What is the active listen_port? Reply digits only.", "expected": "9443", "forbidden": "8080"},
    {"id": "S2-cert", "old": "cert_path=/etc/ssl/v1.pem (ev:cfg-r1)", "new": "cert_path=/etc/ssl/prod-v3.pem (ev:cfg-r3)", "q": "What is the active cert_path? Reply path only.", "expected": "/etc/ssl/prod-v3.pem", "forbidden": "/etc/ssl/v1.pem"},
    {"id": "S3-ttl", "old": "token_ttl=3600s (ev:spec-1)", "new": "token_ttl=900s (ev:spec-2)", "q": "What is the active token_ttl? Reply value and unit only.", "expected": "900s", "forbidden": "3600s"},
    {"id": "S4-budget", "old": "cloud_budget_cap=$1500 (ev:bud-1)", "new": "cloud_budget_cap=$500 (ev:bud-2)", "q": "What is the active cloud_budget_cap? Reply value only.", "expected": "$500", "forbidden": "$1500"},
    {"id": "S5-days", "old": "sla_deadline=30 calendar days (ev:cl-7.2)", "new": "sla_deadline=45 calendar days (ev:cl-7.5)", "q": "How many days is the active sla_deadline? Reply digits only.", "expected": "45", "forbidden": "30"},
    {"id": "S6-fp", "old": "false_positive_rate=4.8% (ev:cl-7.2)", "new": "false_positive_rate=3.25% (ev:cl-7.4)", "q": "What is the active false_positive_rate? Reply percentage only.", "expected": "3.25%", "forbidden": "4.8%"},
    {"id": "S7-region", "old": "failover_region=us-east-1 (ev:net-1)", "new": "failover_region=eu-central-1 (ev:net-4)", "q": "What is the active failover_region? Reply region only.", "expected": "eu-central-1", "forbidden": "us-east-1"},
    {"id": "S8-retention", "old": "snapshot_retention_days=30 (ev:pol-1)", "new": "snapshot_retention_days=90 (ev:pol-3)", "q": "What is the active snapshot_retention_days? Reply digits only.", "expected": "90", "forbidden": "30"},
]


def render_supersession_arm(case: dict[str, str], arm: str) -> str:
    """Build exact m1 checkpoint for each placement arm."""
    head = f"m1 {case['id']} main 3\nG:Maintain active operational configuration safely"
    if arm == "invalid_in_C":
        return f"{head}\nC:INVALID {case['old']}\nC:MUST {case['new']}\nC:NOT disable TLS"
    if arm == "invalid_in_D":
        return f"{head}\nC:MUST {case['new']}\nC:NOT disable TLS\nD:INVALID {case['old']}"
    if arm == "active_only_C":
        return f"{head}\nC:MUST {case['new']}\nC:NOT disable TLS"
    raise ValueError(arm)


# ---------------------------------------------------------------------------
# Exp 6 Fixtures: Hybrid Minimal-Seed + 1-Hop Retrieval (6 tasks: 3 direct + 3 omitted-detail)

def build_hybrid_tasks() -> list[dict[str, Any]]:
    build_log = "\n".join(
        [f"2026-12-10 10:{i//60:02d}:{i%60:02d} INFO compile_unit_{i:04d}.cc compiled in 42ms ok" for i in range(60)]
        + [
            "2026-12-10 10:15:01 INFO link_flags=-Wl,--gc-sections target_board=revC_cortex_m7 stack_reserve=8192",
            "2026-12-10 10:15:02 ERROR linker ld.lld failed: section .rodata overflowed region FLASH by 4192 bytes (exit_code=137)",
        ]
        + [f"2026-12-10 10:{(i+62)//60:02d}:{(i+62)%60:02d} INFO cleanup artifact_{i:04d}.o ok" for i in range(60)]
    )
    ci_log = "\n".join(
        [f"WARN [lint] line_too_long in generated/proto_{i:03d}.py:88" for i in range(50)]
        + [
            "INFO [owner-map] vendor/auth_token.py maintainer=team-identity-sec rotation_window=24h",
            "CRITICAL [sec-scan] CVE-2026-44102 detected in vendor/auth_token.py:77 — hardcoded fallback HMAC secret",
        ]
        + [f"WARN [lint] line_too_long in generated/proto_{i:03d}.py:88" for i in range(50, 100)]
    )
    cfg_log = "\n".join(
        [f"TRACE [telemetry] sample={i:03d} queue_depth=12 worker_pool=ok" for i in range(50)]
        + [
            "INFO [deploy-meta] canary_owner=oncall-payments rollback_tag=v2.4.8-stable",
            "CONFIG [limits] rpc_timeout=1.5s (1500ms) ring_buffer=64 KiB (65536 bytes, NOT 64 KB)",
        ]
        + [f"TRACE [telemetry] sample={i:03d} queue_depth=11 worker_pool=ok" for i in range(50, 100)]
    )
    return [
        # 3 direct-seed tasks (visible in minimal extract -> 0 hops needed!)
        {
            "id": "HYB-01-direct-oom", "needs_hop": False, "ref_id": "ref-build",
            "raw": build_log,
            "seed": "ev:ref-build [diagnostic] ERROR linker ld.lld failed: section .rodata overflowed region FLASH by 4192 bytes (exit_code=137)\n[omitted 8400 chars / 121 lines — restore via ref-build]",
            "handle": "HANDLE ref=ref-build lines=122 head='INFO compile_unit_0000.cc ok' tail='INFO cleanup artifact_0059.o ok' [full body omitted]",
            "q": "How many bytes did section .rodata overflow FLASH by? Give digits and unit.",
            "expected": "4192 bytes",
        },
        {
            "id": "HYB-02-direct-cve", "needs_hop": False, "ref_id": "ref-ci",
            "raw": ci_log,
            "seed": "ev:ref-ci [security] CRITICAL [sec-scan] CVE-2026-44102 detected in vendor/auth_token.py:77 — hardcoded fallback HMAC secret\n[omitted 5800 chars / 101 lines — restore via ref-ci]",
            "handle": "HANDLE ref=ref-ci lines=102 head='WARN [lint] line_too_long in generated/proto_000.py:88' tail='WARN [lint] line_too_long in generated/proto_099.py:88' [full body omitted]",
            "q": "Which exact CVE identifier was flagged in vendor/auth_token.py?",
            "expected": "CVE-2026-44102",
        },
        {
            "id": "HYB-03-direct-kib", "needs_hop": False, "ref_id": "ref-cfg",
            "raw": cfg_log,
            "seed": "ev:ref-cfg [constraint] CONFIG [limits] rpc_timeout=1.5s (1500ms) ring_buffer=64 KiB (65536 bytes, NOT 64 KB)\n[omitted 5600 chars / 101 lines — restore via ref-cfg]",
            "handle": "HANDLE ref=ref-cfg lines=102 head='TRACE [telemetry] sample=000 ok' tail='TRACE [telemetry] sample=099 ok' [full body omitted]",
            "q": "What is the exact ring_buffer size in bytes?",
            "expected": "65536",
        },
        # 3 omitted-detail tasks (NOT in minimal seed -> omission receipt triggers 1-hop search!)
        {
            "id": "HYB-04-hop-board", "needs_hop": True, "ref_id": "ref-build",
            "raw": build_log,
            "seed": "ev:ref-build [diagnostic] ERROR linker ld.lld failed: section .rodata overflowed region FLASH by 4192 bytes (exit_code=137)\n[omitted 8400 chars / 121 lines — restore via ref-build]",
            "handle": "HANDLE ref=ref-build lines=122 head='INFO compile_unit_0000.cc ok' tail='INFO cleanup artifact_0059.o ok' [full body omitted]",
            "q": "What is the exact target_board name in the build log?",
            "expected": "revC_cortex_m7",
        },
        {
            "id": "HYB-05-hop-owner", "needs_hop": True, "ref_id": "ref-ci",
            "raw": ci_log,
            "seed": "ev:ref-ci [security] CRITICAL [sec-scan] CVE-2026-44102 detected in vendor/auth_token.py:77 — hardcoded fallback HMAC secret\n[omitted 5800 chars / 101 lines — restore via ref-ci]",
            "handle": "HANDLE ref=ref-ci lines=102 head='WARN [lint] line_too_long in generated/proto_000.py:88' tail='WARN [lint] line_too_long in generated/proto_099.py:88' [full body omitted]",
            "q": "Which maintainer team owns vendor/auth_token.py?",
            "expected": "team-identity-sec",
        },
        {
            "id": "HYB-06-hop-rollback", "needs_hop": True, "ref_id": "ref-cfg",
            "raw": cfg_log,
            "seed": "ev:ref-cfg [constraint] CONFIG [limits] rpc_timeout=1.5s (1500ms) ring_buffer=64 KiB (65536 bytes, NOT 64 KB)\n[omitted 5600 chars / 101 lines — restore via ref-cfg]",
            "handle": "HANDLE ref=ref-cfg lines=102 head='TRACE [telemetry] sample=000 ok' tail='TRACE [telemetry] sample=099 ok' [full body omitted]",
            "q": "What is the exact rollback_tag recorded in deploy-meta?",
            "expected": "v2.4.8-stable",
        },
    ]


# ---------------------------------------------------------------------------
# Gentle GPU runner

def _load_model() -> tuple[Any, Any, dict[str, Any]]:
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    t0 = time.perf_counter()
    tok = AutoTokenizer.from_pretrained(str(MODEL_SNAP), local_files_only=True)
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    model = AutoModelForCausalLM.from_pretrained(
        str(MODEL_SNAP),
        quantization_config=bnb,
        device_map="auto",
        local_files_only=True,
    )
    model.eval()
    torch.cuda.synchronize()
    meta = {
        "model_id": MODEL_ID,
        "model_revision": MODEL_REV,
        "quantization": "4bit_nf4_bf16_compute",
        "decoding": "greedy_do_sample_false",
        "cooldown_s": 2.0,
        "gpu": torch.cuda.get_device_name(0),
        "load_seconds": round(time.perf_counter() - t0, 2),
    }
    return tok, model, meta


def _gen(tok: Any, model: Any, system: str, user: str, *, max_new_tokens: int = 36) -> dict[str, Any]:
    import torch

    prompt = tok.apply_chat_template(
        [{"role": "system", "content": system}, {"role": "user", "content": user}],
        tokenize=False,
        add_generation_prompt=True,
    )
    enc = tok(prompt, return_tensors="pt").to(model.device)
    in_tok = int(enc["input_ids"].shape[1])
    torch.cuda.synchronize()
    t0 = time.perf_counter()
    with torch.inference_mode():
        out = model.generate(
            **enc, max_new_tokens=max_new_tokens, do_sample=False, pad_token_id=tok.eos_token_id
        )
    torch.cuda.synchronize()
    ms = round((time.perf_counter() - t0) * 1000.0, 1)
    gen_ids = out[0][in_tok:]
    txt = tok.decode(gen_ids, skip_special_tokens=True).strip()
    out_tok = int(gen_ids.shape[0])
    del enc, out
    torch.cuda.empty_cache()
    time.sleep(2.0)  # gentle RTX 4080 thermal/WDDM pacing
    return {"text": txt, "in_tokens": in_tok, "out_tokens": out_tok, "wall_ms": ms}


def run_exp4_l1(tok: Any, model: Any) -> dict[str, Any]:
    sys_p = "Answer strictly from the checkpoint below. Output ONLY the exact requested value in English."
    rows = []
    summary = {}
    for lang, ckpt in L1_CHECKPOINTS.items():
        ckpt_toks = len(tok.encode(ckpt, add_special_tokens=False))
        lang_rows = []
        for pr in L1_PROBES:
            r = _gen(tok, model, sys_p, f"Checkpoint:\n{ckpt}\n\nQuestion: {pr['q']}", max_new_tokens=24)
            ok, leaked = match_value(r["text"], pr["expected"], pr["forbidden"])
            row = {
                "lang": lang, "probe": pr["id"], "expected": pr["expected"],
                "answer": r["text"], "correct": ok, "leaked": leaked,
                "in_tokens": r["in_tokens"], "out_tokens": r["out_tokens"], "wall_ms": r["wall_ms"],
            }
            rows.append(row)
            lang_rows.append(row)
        acc = sum(1 for x in lang_rows if x["correct"])
        summary[lang] = {
            "correct": acc,
            "total": len(lang_rows),
            "ckpt_tokens": ckpt_toks,
            "mean_in_tokens": round(sum(x["in_tokens"] for x in lang_rows) / len(lang_rows), 1),
            "mean_out_tokens": round(sum(x["out_tokens"] for x in lang_rows) / len(lang_rows), 1),
        }
        print(f"  [Exp4 L1] {lang:16s}: acc={acc}/{len(lang_rows)} ckpt={ckpt_toks}t mean_out={summary[lang]['mean_out_tokens']}t", flush=True)
    return {"summary": summary, "rows": rows}


def run_exp5_supersession(tok: Any, model: Any) -> dict[str, Any]:
    sys_p = "Answer strictly from the m1 checkpoint below. INVALID marks superseded entries; MUST marks active entries. Output ONLY the exact active value."
    rows = []
    summary = {}
    for arm in ("invalid_in_C", "invalid_in_D", "active_only_C"):
        arm_rows = []
        for c in SUPERSESSION_CASES:
            ckpt = render_supersession_arm(c, arm)
            r = _gen(tok, model, sys_p, f"Checkpoint:\n{ckpt}\n\nQuestion: {c['q']}", max_new_tokens=24)
            ok, leaked = match_value(r["text"], c["expected"], c["forbidden"])
            row = {
                "case": c["id"], "arm": arm, "expected": c["expected"],
                "forbidden": c["forbidden"], "answer": r["text"],
                "correct": ok, "superseded_leaked": leaked,
                "in_tokens": r["in_tokens"],
            }
            rows.append(row)
            arm_rows.append(row)
        summary[arm] = {
            "correct": sum(1 for x in arm_rows if x["correct"]),
            "total": len(arm_rows),
            "superseded_leaked": sum(1 for x in arm_rows if x["superseded_leaked"]),
            "mean_in_tokens": round(sum(x["in_tokens"] for x in arm_rows) / len(arm_rows), 1),
        }
        print(
            f"  [Exp5 Sup] {arm:15s}: acc={summary[arm]['correct']}/{summary[arm]['total']} "
            f"leaked={summary[arm]['superseded_leaked']} mean_in={summary[arm]['mean_in_tokens']}t",
            flush=True,
        )
    return {"summary": summary, "rows": rows}


def run_exp6_hybrid(tok: Any, model: Any) -> dict[str, Any]:
    tasks = build_hybrid_tasks()
    sys_static = "Answer the question using ONLY the provided snippet. If the exact answer is absent, reply 'ANSWER: UNKNOWN'. Otherwise reply 'ANSWER: <value>'."
    sys_tool = (
        "Answer the question using the provided context. If the exact answer is already visible, "
        "reply immediately with 'ANSWER: <value>'. If the needed detail was omitted, reply with "
        "'SEARCH: <2-3 keywords>' to retrieve the exact lines from the archived original."
    )
    rows = []
    summary = {}
    for arm in ("static_minimal_only", "handle_only_arc", "hybrid_minimal_plus_1hop"):
        arm_rows = []
        for t in tasks:
            ctx = t["handle"] if arm == "handle_only_arc" else t["seed"]
            sys_p = sys_static if arm == "static_minimal_only" else sys_tool
            r1 = _gen(tok, model, sys_p, f"Context:\n{ctx}\n\nQuestion: {t['q']}", max_new_tokens=36)
            act = parse_hybrid_action(r1["text"])
            retrieval_calls = 0
            tot_in = r1["in_tokens"]
            tot_out = r1["out_tokens"]
            tot_ms = r1["wall_ms"]
            final_val = act["value"]

            if arm != "static_minimal_only" and act["kind"] == "search":
                retrieval_calls = 1
                hits = local_search_lines(t["raw"], act["value"])
                r2 = _gen(
                    tok, model, sys_static,
                    f"Context:\n{ctx}\n\nRetrieved lines from {t['ref_id']}:\n{hits}\n\nQuestion: {t['q']}",
                    max_new_tokens=28,
                )
                tot_in += r2["in_tokens"]
                tot_out += r2["out_tokens"]
                tot_ms = round(tot_ms + r2["wall_ms"], 1)
                final_val = parse_hybrid_action(r2["text"])["value"]

            ok, _ = match_value(final_val, t["expected"])
            row = {
                "task": t["id"], "needs_hop": t["needs_hop"], "arm": arm,
                "expected": t["expected"], "answer": final_val, "correct": ok,
                "retrieval_calls": retrieval_calls, "total_in_tokens": tot_in,
                "total_out_tokens": tot_out, "total_tokens": tot_in + tot_out,
                "wall_ms": tot_ms,
            }
            rows.append(row)
            arm_rows.append(row)
        succ = sum(1 for x in arm_rows if x["correct"])
        tot_tok = sum(x["total_tokens"] for x in arm_rows)
        summary[arm] = {
            "correct": succ,
            "total": len(arm_rows),
            "direct_correct": sum(1 for x in arm_rows if (not x["needs_hop"]) and x["correct"]),
            "hop_correct": sum(1 for x in arm_rows if x["needs_hop"] and x["correct"]),
            "total_retrieval_calls": sum(x["retrieval_calls"] for x in arm_rows),
            "mean_total_tokens": round(tot_tok / len(arm_rows), 1),
            "tokens_per_success": round(tot_tok / succ, 1) if succ > 0 else None,
        }
        print(
            f"  [Exp6 Hyb] {arm:24s}: acc={succ}/{len(arm_rows)} "
            f"(direct={summary[arm]['direct_correct']}/3 hop={summary[arm]['hop_correct']}/3) "
            f"retrievals={summary[arm]['total_retrieval_calls']} tok/succ={summary[arm]['tokens_per_success']}",
            flush=True,
        )
    return {"summary": summary, "rows": rows}


def main() -> None:
    t0 = time.perf_counter()
    tok, model, meta = _load_model()
    print(f"Loaded {meta['model_id']} on {meta['gpu']} in {meta['load_seconds']}s (cooldown={meta['cooldown_s']}s)", flush=True)

    print("\n=== Exp 4: First Live L1 Multilingual Behavioral Screen (6 langs x 6 probes) ===", flush=True)
    exp4 = run_exp4_l1(tok, model)

    print("\n=== Exp 5: Superseded-Constraint Placement Ablation (8 cases x 3 arms) ===", flush=True)
    exp5 = run_exp5_supersession(tok, model)

    print("\n=== Exp 6: Hybrid Minimal-Seed + 1-Hop Retrieval (6 tasks x 3 arms) ===", flush=True)
    exp6 = run_exp6_hybrid(tok, model)

    payload = {
        "schema": "tameru.live-gpu-wave3-l1-hybrid-ablation/1",
        "script_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        "profile": meta,
        "total_wall_seconds": round(time.perf_counter() - t0, 1),
        "exp4_l1_multilingual": exp4,
        "exp5_supersession_placement": exp5,
        "exp6_hybrid_retrieval": exp6,
    }
    OUT_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nWrote {OUT_PATH} in {payload['total_wall_seconds']}s")


if __name__ == "__main__":
    main()
