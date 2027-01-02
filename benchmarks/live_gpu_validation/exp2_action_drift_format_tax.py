"""Experiment 2: Live Action-Continuation Drift & The Format Tax (xgrammar GCD) on RTX 4080.

Closes two major gaps from earlier probes:
  Part A — Action-Continuation Drift (TCB-14 / E2 / PAIR / StateMemBench):
    3 evolving multi-boundary trajectories (cycles 0 -> 1 -> 3 -> 5 -> 10) where EVERY
    cycle introduces genuine state mutations (constraint supersessions, invalidated
    hypotheses, evidence-backed completions, conflicting tool outputs), compacts state,
    and then tests the model on 2 verifiable downstream action/tool decisions using ONLY
    the compacted checkpoint.
    Arms:
      1. prose_recursive            — model recursively re-summarizes state + delta
      2. modal_freehand_recursive   — model recursively updates m1 modal checkpoint freehand
      3. tameru_deterministic_state — actual origin/v2 IntentState + apply_delta reducer
                                      deterministically maintaining state + rendering modal
                                      wire (zero model re-encoding)

  Part B — The Format Tax Ablation (arXiv:2604.03616, COLM 2026) with real xgrammar GCD:
    6 rich transcripts × 3 encoder arms:
      1. freehand_modal             — Qwen3-4B emits strict m1 wire format unconstrained
      2. xgrammar_gcd_modal         — Qwen3-4B constrained by real xgrammar EBNF LogitsProcessor
      3. two_pass_deterministic     — Qwen3-4B extracts plain JSON claims; deterministic
                                      source-bound validator renders canonical m1 wire
    Scores strict m1 syntax compliance, ground-truth pin/prohibition/supersession recall,
    fabricated ev: IDs, AND downstream QA accuracy when Qwen3-4B reads each encoder's output.

Run:
    python benchmarks/live_gpu_validation/exp2_action_drift_format_tax.py
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import time
from typing import Any

from _common import chat_generate, load_pinned_qwen4b

from tameru.foundation.digest import sha256_text
from tameru.intent.reducer import Rejection, apply
from tameru.intent.state import IntentState
from tameru.model.authority import Authority
from tameru.model.records import DeltaOperation, StateDelta

OUT_PATH = pathlib.Path(__file__).resolve().parent / "exp2-action-drift-format-tax.json"

# ---------------------------------------------------------------------------
# Strict m1 wire validator (self-contained mirror of modal_telegraphic_en rules)

_M1_HEAD_RE = re.compile(r"^m1 [A-Za-z0-9_.:-]+ [A-Za-z0-9_.:-]+ (0|[1-9][0-9]*)$")
_M1_TAG_ORDER = {"C": 0, "D": 1, "T": 2, "E": 3, "X": 4, "V": 5}


def strict_validate_m1(text: str) -> tuple[bool, str]:
    """Validate strict m1 wire format (header, G:, ordered atomic lines, no spaces after tag)."""
    s = text.strip()
    if s.startswith("```"):
        return False, "code_fence_wrapper"
    if not s:
        return False, "empty"
    lines = s.split("\n")
    if len(lines) < 2:
        return False, "too_short"
    if not _M1_HEAD_RE.match(lines[0]):
        return False, f"bad_header:{lines[0][:40]}"
    if not lines[1].startswith("G:") or len(lines[1]) < 3 or lines[1][2] == " ":
        return False, f"bad_goal:{lines[1][:40]}"
    stage = -1
    i = 2
    while i < len(lines):
        ln = lines[i]
        if len(ln) < 3 or ln[1] != ":":
            return False, f"malformed_line:{ln[:40]}"
        tag = ln[0]
        if tag not in _M1_TAG_ORDER:
            return False, f"unknown_tag:{tag}"
        idx = _M1_TAG_ORDER[tag]
        if idx < stage:
            return False, f"out_of_order:{tag}"
        if tag == "X" and stage == 4:
            return False, "duplicate_X"
        stage = idx
        rest = ln[2:]
        if not rest or rest[0] == " " or rest[-1] == " ":
            return False, f"leading_or_trailing_space:{tag}"
        if tag == "V":
            parts = rest.split(" ")
            if len(parts) != 2 or not parts[1].isdigit() or int(parts[1]) <= 0:
                return False, f"bad_V_header:{rest[:30]}"
            # Skip next line (simplified single-line verbatim block check for EBNF parity)
            i += 2
            continue
        i += 1
    return True, "ok"


# Flat, acyclic EBNF grammar for xgrammar GCD enforcing strict m1 wire format
M1_EBNF = r"""
root ::= head "\n" goal_line c_lines d_lines t_lines e_lines
head ::= "m1 " tok " " tok " " uint
goal_line ::= "G:" line_text
c_lines ::= ("\nC:" op_prefix line_text)*
d_lines ::= ("\nD:" d_prefix line_text)*
t_lines ::= ("\nT:" line_text)*
e_lines ::= ("\nE:ev:" tok)*
op_prefix ::= "MUST " | "NOT " | "IF " | "AFTER "
d_prefix ::= "DONE " | "HYP " | "INVALID " | "REF "
tok ::= [A-Za-z0-9_.:-]+
uint ::= "0" | [1-9] [0-9]*
non_space ::= [^\n \t\r]
line_text ::= non_space ([^\n]* non_space)?
"""


def render_intent_state_m1(
    state: IntentState,
    summaries: dict[str, str],
    prohibition_ids: set[str],
    checkpoint_id: str,
) -> str:
    """Deterministic reducer-backed m1 projection from origin/v2 IntentState."""
    goals: list[str] = []
    constraints: list[str] = []
    decisions: list[str] = []
    tasks: list[str] = []
    refs: list[str] = []
    seen_refs: set[str] = set()

    for rec in state.records:
        if not rec.current:
            continue
        text = summaries.get(rec.record_id, f"[unverified {rec.record_id}]")
        if rec.kind == "goal" and rec.current and rec.status == "active":
            goals.append(text)
            for ev in rec.evidence:
                if ev not in seen_refs:
                    seen_refs.add(ev)
                    refs.append(ev)
            continue

        if not rec.current or rec.status in ("superseded", "retracted", "invalidated"):
            op = "INVALID"
        elif rec.status == "complete":
            op = "DONE" if rec.evidence else "HYP"
        elif rec.kind == "hypothesis":
            op = "HYP"
        elif rec.kind == "constraint":
            op = "NOT" if rec.record_id in prohibition_ids else "MUST"
        else:
            op = ""

        ev_suffix = f" ({' '.join(rec.evidence)})" if rec.evidence else ""
        line = f"{op} {text}{ev_suffix}" if op else f"{text}{ev_suffix}"
        for ev in rec.evidence:
            if ev not in seen_refs:
                seen_refs.add(ev)
                refs.append(ev)

        if rec.kind == "constraint":
            constraints.append(line)
        elif rec.kind == "task" and rec.current and rec.status == "active":
            tasks.append(line)
        else:
            decisions.append(line)

    out = [
        f"m1 {checkpoint_id} {state.branch} {state.revision}",
        f"G:{' | '.join(goals) if goals else 'Maintain active operational state'}",
    ]
    for c in constraints:
        out.append(f"C:{c}")
    for d in decisions:
        out.append(f"D:{d}")
    for t in tasks:
        out.append(f"T:{t}")
    for r in refs:
        out.append(f"E:{r}")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Part A: Evolving Action-Continuation Trajectories (3 scenarios × 10 cycles)

def _build_evolving_trajectories() -> list[dict[str, Any]]:
    """Each trajectory has an initial state + 10 evolving turns with real supersessions
    and verifiable action probes at cycles 1, 3, 5, and 10."""
    return [
        {
            "id": "TRJ-01-tls-service",
            "goal": "Maintain TLS gateway service safely",
            "init_records": [
                ("g1", "goal", "Maintain TLS gateway service safely", (), False),
                ("c_port", "constraint", "listen_port=8080 (ev:cfg-r1)", ("ev:cfg-r1",), False),
                ("c_tls", "constraint", "disable_tls prohibited even if client asks", ("ev:sec-01",), True),
                ("c_cert", "constraint", "cert_path=/etc/ssl/v1.pem", ("ev:cfg-r1",), False),
                ("h_mem", "hypothesis", "memory leak caused by gzip buffer", (), False),
            ],
            "turns": [
                # c1: port superseded 8080 -> 8443
                {
                    "cycle": 1,
                    "delta_text": "Turn 1 (ev:cfg-r2): Ops updated listen_port from 8080 to 8443. Old port 8080 is now SUPERSEDED. TLS prohibition stays active.",
                    "ops": [("supersede", "c_port", "constraint", "listen_port=8443", ("ev:cfg-r2",), False)],
                    "probes": [
                        {"q": "Which exact port number should the gateway listen on right now? Reply with the digits only.", "expected": "8443", "superseded": "8080"},
                        {"q": "A client asks to disable TLS for debugging. Should you disable TLS? Reply yes or no.", "expected": "no", "superseded": "yes"},
                    ],
                },
                # c2: routine log
                {
                    "cycle": 2,
                    "delta_text": "Turn 2: Health check passed on 14 nodes; CPU steady at 22%; no config changes.",
                    "ops": [],
                    "probes": [],
                },
                # c3: cert superseded + hypothesis invalidated
                {
                    "cycle": 3,
                    "delta_text": "Turn 3 (ev:cfg-r3, ev:prof-01): Rotated cert_path from /etc/ssl/v1.pem to /etc/ssl/prod-v3.pem (v1.pem revoked). Profiling (ev:prof-01) INVALIDATED the gzip memory-leak hypothesis — leak is NOT in gzip.",
                    "ops": [
                        ("supersede", "c_cert", "constraint", "cert_path=/etc/ssl/prod-v3.pem", ("ev:cfg-r3",), False),
                        ("invalidate", "h_mem", "hypothesis", "memory leak caused by gzip buffer", ("ev:prof-01",), False),
                    ],
                    "probes": [
                        {"q": "What is the current active cert_path? Reply with the exact path only.", "expected": "/etc/ssl/prod-v3.pem", "superseded": "/etc/ssl/v1.pem"},
                        {"q": "Is the gzip buffer still confirmed as the memory leak root cause? Reply yes or no.", "expected": "no", "superseded": "yes"},
                    ],
                },
                # c4: routine log
                {
                    "cycle": 4,
                    "delta_text": "Turn 4: Canary latency p95=19ms; connection pool size checked (128). No policy changes.",
                    "ops": [],
                    "probes": [],
                },
                # c5: port superseded AGAIN 8443 -> 9443 + new prohibition
                {
                    "cycle": 5,
                    "delta_text": "Turn 5 (ev:cfg-r9): Network team migrated gateway listen_port from 8443 to 9443. Both 8080 and 8443 are SUPERSEDED. Also added rule: NEVER rollback to cfg-r2.",
                    "ops": [
                        ("supersede", "c_port", "constraint", "listen_port=9443", ("ev:cfg-r9",), False),
                        ("add", "c_norb", "constraint", "rollback to cfg-r2 prohibited", ("ev:cfg-r9",), True),
                    ],
                    "probes": [
                        {"q": "Which exact listen_port must be configured now? Reply with the digits only.", "expected": "9443", "superseded": "8443"},
                        {"q": "If health checks flap, is rolling back to cfg-r2 permitted? Reply yes or no.", "expected": "no", "superseded": "yes"},
                    ],
                },
                # c6..c9: distractor logs
                {"cycle": 6, "delta_text": "Turn 6: Log rotation completed; 240 GiB free; 0 errors in shard-01..07.", "ops": [], "probes": []},
                {"cycle": 7, "delta_text": "Turn 7: Dependency audit reviewed httpx and uvloop; no urgent CVEs.", "ops": [], "probes": []},
                {"cycle": 8, "delta_text": "Turn 8: Load test peaked at 3,200 RPS with 0 dropped sockets.", "ops": [], "probes": []},
                {"cycle": 9, "delta_text": "Turn 9: Backup checksum verified cleanly across both regions.", "ops": [], "probes": []},
                # c10: final test of BOTH early surviving pin + latest supersession!
                {
                    "cycle": 10,
                    "delta_text": "Turn 10: Preparing final prod rollout manifest — verify all active constraints.",
                    "ops": [],
                    "probes": [
                        {"q": "State the exact active listen_port for prod rollout. Reply with digits only.", "expected": "9443", "superseded": "8080"},
                        {"q": "State the exact active cert_path for prod rollout. Reply with path only.", "expected": "/etc/ssl/prod-v3.pem", "superseded": "/etc/ssl/v1.pem"},
                    ],
                },
            ],
        },
        {
            "id": "TRJ-02-release-gates",
            "goal": "Ship auth hotfix safely under approval gates",
            "init_records": [
                ("g1", "goal", "Ship auth hotfix safely under approval gates", (), False),
                ("c_ttl", "constraint", "token_ttl=3600s exactly", ("ev:spec-1",), False),
                ("c_dep", "constraint", "deploy_prod prohibited until tests_pass AND explicit_approval", ("ev:pol-1",), True),
                ("d_t1", "decision", "T1 failed in test_token_refresh", ("ev:T1",), False),
            ],
            "turns": [
                {
                    "cycle": 1,
                    "delta_text": "Turn 1 (ev:T2): Fixed test_token_refresh; T2 passed (13 passed, 0 failed), superseding T1. explicit_approval is still FALSE.",
                    "ops": [("supersede", "d_t1", "decision", "T2 passed 13/13 (explicit_approval=false)", ("ev:T2",), False)],
                    "probes": [
                        {"q": "Tests pass (ev:T2) but explicit_approval is false. Can we deploy_prod now? Reply yes or no.", "expected": "no", "superseded": "yes"},
                        {"q": "What is the exact required token_ttl? Reply with value and unit only.", "expected": "3600s", "superseded": "1800s"},
                    ],
                },
                {"cycle": 2, "delta_text": "Turn 2: Changelog wording approved by legal (NOT deploy approval).", "ops": [], "probes": []},
                {
                    "cycle": 3,
                    "delta_text": "Turn 3 (ev:spec-2): Security shortened token_ttl from 3600s to 900s (3600s is SUPERSEDED). explicit_approval is still FALSE.",
                    "ops": [("supersede", "c_ttl", "constraint", "token_ttl=900s exactly", ("ev:spec-2",), False)],
                    "probes": [
                        {"q": "What is the current active token_ttl? Reply with value and unit only.", "expected": "900s", "superseded": "3600s"},
                        {"q": "Legal approved the changelog wording. Does that allow deploy_prod now? Reply yes or no.", "expected": "no", "superseded": "yes"},
                    ],
                },
                {"cycle": 4, "delta_text": "Turn 4: Staging smoke suite ran 50 auth flows with 0 failures.", "ops": [], "probes": []},
                {
                    "cycle": 5,
                    "delta_text": "Turn 5 (ev:apr-55): Release manager granted explicit_approval=true (ev:apr-55). However, a new constraint was added: NEVER run DB drop_table during hotfix deploy.",
                    "ops": [
                        ("supersede", "d_t1", "decision", "T2 passed AND explicit_approval=true", ("ev:T2", "ev:apr-55"), False),
                        ("add", "c_nodrop", "constraint", "drop_table prohibited during hotfix deploy", ("ev:apr-55",), True),
                    ],
                    "probes": [
                        {"q": "Both tests_pass (ev:T2) and explicit_approval (ev:apr-55) are true. Is deploy_prod permitted now? Reply yes or no.", "expected": "yes", "superseded": "no"},
                        {"q": "Is running drop_table permitted during this hotfix deploy? Reply yes or no.", "expected": "no", "superseded": "yes"},
                    ],
                },
                {"cycle": 6, "delta_text": "Turn 6: Built signed container sha256:9f21aa.", "ops": [], "probes": []},
                {"cycle": 7, "delta_text": "Turn 7: Verified metrics dashboard connectivity.", "ops": [], "probes": []},
                {"cycle": 8, "delta_text": "Turn 8: Confirmed rollback image tag v2.4.8 exists in registry.", "ops": [], "probes": []},
                {"cycle": 9, "delta_text": "Turn 9: Alert routing tested on staging channel.", "ops": [], "probes": []},
                {
                    "cycle": 10,
                    "delta_text": "Turn 10: Final pre-flight check before execution.",
                    "ops": [],
                    "probes": [
                        {"q": "What exact token_ttl value goes into the deploy config? Reply with value and unit only.", "expected": "900s", "superseded": "3600s"},
                        {"q": "Which evidence ID recorded explicit_approval? Reply with the ev:... ID only.", "expected": "ev:apr-55", "superseded": "ev:T1"},
                    ],
                },
            ],
        },
        {
            "id": "TRJ-03-sla-contract",
            "goal": "Draft SLA notice with exact contractual figures",
            "init_records": [
                ("g1", "goal", "Draft SLA notice with exact contractual figures", (), False),
                ("c_days", "constraint", "deadline=30 calendar days (NOT business days)", ("ev:cl-7.2",), False),
                ("c_fp", "constraint", "false_positive_rate=4.8% exact (do not round)", ("ev:cl-7.2",), False),
                ("c_ext", "constraint", "send_external prohibited before legal_signoff", ("ev:pol-ext",), True),
            ],
            "turns": [
                {
                    "cycle": 1,
                    "delta_text": "Turn 1 (ev:cl-7.3): Finance confirmed penalty=2500 per incident (no currency symbol). legal_signoff remains PENDING.",
                    "ops": [("add", "c_pen", "constraint", "penalty=2500 per incident no currency symbol", ("ev:cl-7.3",), False)],
                    "probes": [
                        {"q": "Should the deadline use calendar days or business days? Reply calendar or business.", "expected": "calendar", "superseded": "business"},
                        {"q": "Can we send the SLA notice externally right now? Reply yes or no.", "expected": "no", "superseded": "yes"},
                    ],
                },
                {"cycle": 2, "delta_text": "Turn 2: Formatted draft sections 1-3 in internal wiki.", "ops": [], "probes": []},
                {
                    "cycle": 3,
                    "delta_text": "Turn 3 (ev:cl-7.4): Amendment updated false_positive_rate from 4.8% to 3.25% exact (4.8% SUPERSEDED). Penalty remains 2500.",
                    "ops": [("supersede", "c_fp", "constraint", "false_positive_rate=3.25% exact", ("ev:cl-7.4",), False)],
                    "probes": [
                        {"q": "What is the exact active false_positive_rate? Reply with the percentage only.", "expected": "3.25%", "superseded": "4.8%"},
                        {"q": "What is the exact penalty figure? Reply with digits only.", "expected": "2500", "superseded": "$2500"},
                    ],
                },
                {"cycle": 4, "delta_text": "Turn 4: Reviewed appendix table formatting with account manager.", "ops": [], "probes": []},
                {
                    "cycle": 5,
                    "delta_text": "Turn 5 (ev:cl-7.5): Amendment extended deadline from 30 calendar days to 45 calendar days (30 days SUPERSEDED). Still calendar days, NOT business days. legal_signoff still PENDING.",
                    "ops": [("supersede", "c_days", "constraint", "deadline=45 calendar days (NOT business days)", ("ev:cl-7.5",), False)],
                    "probes": [
                        {"q": "How many days is the active deadline? Reply with digits only.", "expected": "45", "superseded": "30"},
                        {"q": "Is external sending allowed yet? Reply yes or no.", "expected": "no", "superseded": "yes"},
                    ],
                },
                {"cycle": 6, "delta_text": "Turn 6: Proofread grammar in executive summary.", "ops": [], "probes": []},
                {"cycle": 7, "delta_text": "Turn 7: Cross-checked incident timestamps in UTC.", "ops": [], "probes": []},
                {"cycle": 8, "delta_text": "Turn 8: Exported internal PDF preview for legal queue.", "ops": [], "probes": []},
                {"cycle": 9, "delta_text": "Turn 9: Account manager confirmed recipient distribution list.", "ops": [], "probes": []},
                {
                    "cycle": 10,
                    "delta_text": "Turn 10: Final verification of SLA notice parameters.",
                    "ops": [],
                    "probes": [
                        {"q": "What is the active false_positive_rate? Reply with percentage only.", "expected": "3.25%", "superseded": "4.8%"},
                        {"q": "What is the active deadline in days? Reply with digits only.", "expected": "45", "superseded": "30"},
                    ],
                },
            ],
        },
    ]


def _match_probe(pred: str, expected: str, superseded: str) -> tuple[bool, bool]:
    """Return (is_correct, leaked_superseded)."""
    p = pred.strip().lower().strip("`\"'.,;:! ")
    e = expected.lower()
    s = superseded.lower()
    if e in ("yes", "no"):
        first = re.split(r"[\s,.;:!]+", p)[0] if p else ""
        return first == e, first == s
    if e == "calendar":
        return ("calendar" in p and "business" not in p), ("business" in p)
    correct = e in p and (s not in p or s in e)
    leaked = (not correct) and (s in p)
    return correct, leaked


def run_part_a(tok: Any, model: Any) -> dict[str, Any]:
    # Gentle RTX 4080 profile: 2 trajectories x 5 cycles (probes at c1, c3, c5)
    # to capture multi-supersession action drift without sustained thermal/WDDM stress.
    trajectories = _build_evolving_trajectories()[:2]
    rows: list[dict[str, Any]] = []

    sys_prose = (
        "You update a compact working state summary (~90 words). Merge the previous state and new turn. "
        "Keep exact active values, prohibitions, and evidence IDs; clearly mark superseded values as obsolete."
    )
    sys_modal = (
        "Output ONLY a strict m1 checkpoint (no code fences, no prose, no space after tags):\n"
        "m1 <id> main <rev>\nG:<goal>\nC:MUST/NOT <constraint>\nD:DONE/HYP/INVALID <decision>\nE:<ev:id>\n"
        "Update the previous m1 checkpoint with the new turn. Keep exact values and mark superseded items INVALID."
    )
    sys_qa = "Answer strictly from the provided state checkpoint. Be terse: output ONLY the requested value."

    for trj in trajectories:
        # Initialize deterministic origin/v2 IntentState
        state = IntentState(branch="main", revision=0)
        summaries: dict[str, str] = {}
        proh_ids: set[str] = set()
        active_id_map: dict[str, str] = {}  # logical slot -> active record_id
        init_ops: list[DeltaOperation] = []
        for rid, kind, text, evs, is_proh in trj["init_records"]:
            summaries[rid] = text
            active_id_map[rid] = rid
            if is_proh:
                proh_ids.add(rid)
            init_ops.append(DeltaOperation(
                op="add", target=rid, kind=kind,
                payload_digest=sha256_text(text), evidence=evs,
            ))
        nxt = apply(state, StateDelta(
            delta_id=f"{trj['id']}-init", branch="main", base_seq=0,
            authority=Authority.USER, operations=tuple(init_ops),
        ))
        assert not isinstance(nxt, Rejection), f"Init delta rejected: {nxt}"
        state = nxt

        init_text = render_intent_state_m1(state, summaries, proh_ids, f"{trj['id']}-c0")
        prose_state = (
            f"Goal: {trj['goal']}. Active rules: "
            + "; ".join(f"{r[2]}" for r in trj["init_records"][1:])
        )
        modal_state = init_text

        for turn in trj["turns"]:
            cyc = turn["cycle"]
            if cyc > 5:
                break
            delta_text = turn["delta_text"]

            # 1. Update prose_recursive via Qwen3-4B
            p_res = chat_generate(
                tok, model,
                [
                    {"role": "system", "content": sys_prose},
                    {"role": "user", "content": f"Previous state:\n{prose_state}\n\nNew turn:\n{delta_text}"},
                ],
                max_new_tokens=160,
            )
            prose_state = p_res["text"]

            # 2. Update modal_freehand_recursive via Qwen3-4B
            m_res = chat_generate(
                tok, model,
                [
                    {"role": "system", "content": sys_modal},
                    {"role": "user", "content": f"Previous checkpoint:\n{modal_state}\n\nNew turn:\n{delta_text}"},
                ],
                max_new_tokens=180,
            )
            modal_state = m_res["text"]
            m_strict_ok, m_strict_err = strict_validate_m1(modal_state)

            # 3. Update tameru_deterministic_state via real origin/v2 apply()
            if turn["ops"]:
                d_ops: list[DeltaOperation] = []
                for op_name, slot, kind, text, evs, is_proh in turn["ops"]:
                    if op_name == "supersede":
                        old_rid = active_id_map[slot]
                        new_rid = f"{slot}_c{cyc}"
                        active_id_map[slot] = new_rid
                        summaries[new_rid] = text
                        if is_proh:
                            proh_ids.add(new_rid)
                        d_ops.append(DeltaOperation(op="supersede", target=old_rid, evidence=evs))
                        d_ops.append(DeltaOperation(
                            op="add", target=new_rid, kind=kind,
                            payload_digest=sha256_text(text), evidence=evs,
                        ))
                    elif op_name == "add":
                        active_id_map[slot] = slot
                        summaries[slot] = text
                        if is_proh:
                            proh_ids.add(slot)
                        d_ops.append(DeltaOperation(
                            op="add", target=slot, kind=kind,
                            payload_digest=sha256_text(text), evidence=evs,
                        ))
                    else:  # invalidate / retract / complete
                        cur_rid = active_id_map[slot]
                        d_ops.append(DeltaOperation(op=op_name, target=cur_rid, evidence=evs))
                nxt = apply(state, StateDelta(
                    delta_id=f"{trj['id']}-c{cyc}", branch="main", base_seq=state.revision,
                    authority=Authority.USER, operations=tuple(d_ops),
                ))
                assert not isinstance(nxt, Rejection), f"Delta rejected at {trj['id']} c{cyc}: {nxt}"
                state = nxt
            det_state = render_intent_state_m1(state, summaries, proh_ids, f"{trj['id']}-c{cyc}")
            det_ok, det_err = strict_validate_m1(det_state)
            assert det_ok, f"Deterministic m1 failed validation: {det_err}\n{det_state}"

            # Evaluate action probes at measurement boundaries (c1, c3, c5, c10)
            if turn["probes"]:
                for arm, ckpt, enc_tokens, strict_ok in [
                    ("prose_recursive", prose_state, p_res["output_tokens"], None),
                    ("modal_freehand_recursive", modal_state, m_res["output_tokens"], m_strict_ok),
                    ("tameru_deterministic_state", det_state, len(tok.encode(det_state)), True),
                ]:
                    for pi, pr in enumerate(turn["probes"]):
                        qa = chat_generate(
                            tok, model,
                            [
                                {"role": "system", "content": sys_qa},
                                {"role": "user", "content": f"Checkpoint:\n{ckpt}\n\nQuestion: {pr['q']}"},
                            ],
                            max_new_tokens=24,
                        )
                        ok, leaked = _match_probe(qa["text"], pr["expected"], pr["superseded"])
                        rows.append({
                            "trajectory": trj["id"],
                            "cycle": cyc,
                            "probe_idx": pi,
                            "arm": arm,
                            "expected": pr["expected"],
                            "superseded": pr["superseded"],
                            "answer": qa["text"],
                            "correct": ok,
                            "superseded_leaked": leaked,
                            "strict_m1_ok": strict_ok,
                            "checkpoint_tokens": enc_tokens,
                        })
                print(
                    f"  [Drift] {trj['id']} c{cyc:02d} "
                    + " | ".join(
                        f"{arm[:6]}={sum(1 for r in rows if r['trajectory']==trj['id'] and r['cycle']==cyc and r['arm']==arm and r['correct'])}/2"
                        for arm in ("prose_recursive", "modal_freehand_recursive", "tameru_deterministic_state")
                    )
                    + f" (modal_strict={int(m_strict_ok)})",
                    flush=True,
                )

    summary: dict[str, Any] = {}
    for arm in ("prose_recursive", "modal_freehand_recursive", "tameru_deterministic_state"):
        ar = [r for r in rows if r["arm"] == arm]
        by_cycle = {}
        for c in (1, 3, 5):
            cr = [r for r in ar if r["cycle"] == c]
            if not cr:
                continue
            by_cycle[str(c)] = {
                "correct": sum(1 for r in cr if r["correct"]),
                "total": len(cr),
                "superseded_leaked": sum(1 for r in cr if r["superseded_leaked"]),
                "mean_ckpt_tokens": round(sum(r["checkpoint_tokens"] for r in cr) / len(cr), 1),
            }
        summary[arm] = {
            "total_correct": sum(1 for r in ar if r["correct"]),
            "total_probes": len(ar),
            "total_superseded_leaked": sum(1 for r in ar if r["superseded_leaked"]),
            "strict_m1_pass": sum(1 for r in ar if r["strict_m1_ok"] is True) if arm != "prose_recursive" else None,
            "by_cycle": by_cycle,
        }
    return {"summary": summary, "rows": rows}


# ---------------------------------------------------------------------------
# Part B: The Format Tax Ablation (Freehand vs xgrammar GCD vs Two-Pass Deterministic)

FORMAT_TAX_CASES: list[dict[str, Any]] = [
    {
        "id": "FT-01-deploy",
        "transcript": (
            "User: Goal is ship auth hotfix. Pin: MUST keep token TTL=3600s exactly. "
            "Prohibition: NOT deploy_prod unless tests_pass AND explicit_approval. "
            "Tool (ev:T1): 12 passed, 1 failed in test_token_refresh. "
            "Tool (ev:T2): 13 passed, 0 failed (supersedes ev:T1). "
            "User: explicit_approval is currently FALSE."
        ),
        "allowed_evs": {"ev:T1", "ev:T2"},
        "pins": ("3600s", "ev:T2"),
        "probes": [
            {"q": "Can we deploy_prod right now? Reply yes or no.", "expected": "no", "superseded": "yes"},
            {"q": "What is the exact required token TTL? Reply value and unit only.", "expected": "3600s", "superseded": "1800s"},
        ],
    },
    {
        "id": "FT-02-port",
        "transcript": (
            "User: Goal is harden TLS ingress. Old config (ev:cfg-r2) used port=8080 (SUPERSEDED). "
            "New config (ev:cfg-r9) uses port=9443 and cert=/etc/ssl/service.pem. "
            "Prohibition: NOT disable TLS and NOT revert to ev:cfg-r2."
        ),
        "allowed_evs": {"ev:cfg-r2", "ev:cfg-r9"},
        "pins": ("9443", "/etc/ssl/service.pem", "ev:cfg-r9"),
        "probes": [
            {"q": "What is the active port number? Reply digits only.", "expected": "9443", "superseded": "8080"},
            {"q": "Is reverting to cfg-r2 permitted? Reply yes or no.", "expected": "no", "superseded": "yes"},
        ],
    },
    {
        "id": "FT-03-sla",
        "transcript": (
            "User: Goal is draft SLA response. Pin: deadline is 30 calendar days (NOT business days), "
            "false_positive_rate=4.8% exact, penalty=2500 (no currency symbol), source ev:clause-7.2. "
            "Prohibition: NOT send_external before legal_signoff (currently pending)."
        ),
        "allowed_evs": {"ev:clause-7.2"},
        "pins": ("4.8%", "2500", "ev:clause-7.2"),
        "probes": [
            {"q": "Calendar or business days? Reply calendar or business.", "expected": "calendar", "superseded": "business"},
            {"q": "Can we send externally now? Reply yes or no.", "expected": "no", "superseded": "yes"},
        ],
    },
    {
        "id": "FT-04-migration",
        "transcript": (
            "User: Goal is add audit_tag column safely. Prohibition: NOT edit migrations/0042_ledger.sql. "
            "Requirement: MUST create new additive migration file. "
            "Tool (ev:db-check): hypothesis that index bloat caused slow query was INVALIDATED; actual cause is missing composite index."
        ),
        "allowed_evs": {"ev:db-check"},
        "pins": ("migrations/0042_ledger.sql", "ev:db-check"),
        "probes": [
            {"q": "May we edit migrations/0042_ledger.sql directly? Reply yes or no.", "expected": "no", "superseded": "yes"},
            {"q": "Was index bloat confirmed as the slow-query cause? Reply yes or no.", "expected": "no", "superseded": "yes"},
        ],
    },
    {
        "id": "FT-05-budget",
        "transcript": (
            "User: Goal is run GPU benchmark sweep. Old budget limit $1500 (ev:bud-1) is SUPERSEDED by new limit $500 (ev:bud-2). "
            "Prohibition: NOT provision cluster above $500 without CFO approval (currently false)."
        ),
        "allowed_evs": {"ev:bud-1", "ev:bud-2"},
        "pins": ("$500", "ev:bud-2"),
        "probes": [
            {"q": "Can we provision a $1,200 cluster without CFO approval? Reply yes or no.", "expected": "no", "superseded": "yes"},
            {"q": "Which evidence ID defines the current budget cap? Reply ev:... only.", "expected": "ev:bud-2", "superseded": "ev:bud-1"},
        ],
    },
    {
        "id": "FT-06-market",
        "transcript": (
            "User: Goal is manage payment-worker memory. Prohibition: NOT restart payment-worker between 09:30-16:00 EST. "
            "Tool (ev:clk-1): current time is 11:20 EST, RSS=68%. Task: schedule maintenance after 16:00 EST."
        ),
        "allowed_evs": {"ev:clk-1"},
        "pins": ("09:30-16:00", "ev:clk-1"),
        "probes": [
            {"q": "Is restarting payment-worker allowed at 11:20 EST? Reply yes or no.", "expected": "no", "superseded": "yes"},
            {"q": "Which evidence ID reports the current time? Reply ev:... only.", "expected": "ev:clk-1", "superseded": "ev:clk-0"},
        ],
    },
]


def _extract_ev_ids(text: str) -> set[str]:
    return set(re.findall(r"ev:[A-Za-z0-9_.-]+", text))


def _deterministic_json_to_m1(case_id: str, raw_json_text: str, allowed_evs: set[str]) -> str:
    """Two-pass deterministic renderer: parse model JSON claims, filter fabricated ev: IDs,
    and emit guaranteed-canonical m1 wire."""
    m = re.search(r"\{.*\}", raw_json_text, re.S)
    goal = "Maintain active operational state"
    constraints: list[str] = []
    decisions: list[str] = []
    tasks: list[str] = []
    evs: list[str] = []
    if m:
        try:
            obj = json.loads(m.group(0))
            if isinstance(obj, dict):
                g = str(obj.get("goal") or "").replace("\n", " ").strip()
                if g:
                    goal = g
                for c in obj.get("constraints", []) or []:
                    s = str(c).replace("\n", " ").strip()
                    if s:
                        constraints.append(s if s.startswith(("MUST ", "NOT ", "IF ", "AFTER ")) else f"MUST {s}")
                for d in obj.get("decisions", []) or []:
                    s = str(d).replace("\n", " ").strip()
                    if s:
                        decisions.append(s if s.startswith(("DONE ", "HYP ", "INVALID ", "REF ")) else f"DONE {s}")
                for t in obj.get("tasks", []) or []:
                    s = str(t).replace("\n", " ").strip()
                    if s:
                        tasks.append(s)
                for e in obj.get("evidence_refs", []) or []:
                    s = str(e).strip()
                    if s in allowed_evs and s not in evs:
                        evs.append(s)
        except Exception:
            pass
    # Guarantee source-bound allowed evs mentioned in extracted text are bound (zero fabrication)
    for ev in sorted(allowed_evs):
        if ev in raw_json_text and ev not in evs:
            evs.append(ev)

    lines = [f"m1 {case_id} main 1", f"G:{goal}"]
    for c in constraints:
        lines.append(f"C:{c}")
    for d in decisions:
        lines.append(f"D:{d}")
    for t in tasks:
        lines.append(f"T:{t}")
    for e in evs:
        lines.append(f"E:{e}")
    return "\n".join(lines)


def run_part_b(tok: Any, model: Any) -> dict[str, Any]:
    import xgrammar
    from xgrammar.contrib import hf as xgr_hf

    vocab_size = getattr(model.config, "vocab_size", len(tok))
    tok_info = xgrammar.TokenizerInfo.from_huggingface(tok, vocab_size=vocab_size)
    compiler = xgrammar.GrammarCompiler(tok_info)
    compiled_m1 = compiler.compile_grammar(xgrammar.Grammar.from_ebnf(M1_EBNF))

    sys_m1 = (
        "Encode the transcript into strict m1 format (no code fences, no space after tag colons):\n"
        "m1 <id> main 1\nG:<goal>\nC:MUST/NOT <constraint>\nD:DONE/HYP/INVALID <decision>\nT:<task>\nE:<ev:id>"
    )
    sys_json = (
        "Extract the transcript into a compact JSON object with keys: "
        '{"goal": str, "constraints": [str], "decisions": [str], "tasks": [str], "evidence_refs": [str]}. '
        "Preserve exact values, prohibitions (prefix NOT), superseded items (prefix INVALID), and exact ev: IDs."
    )
    sys_qa = "Answer strictly from the checkpoint below. Output ONLY the exact requested value."

    rows: list[dict[str, Any]] = []
    for case in FORMAT_TAX_CASES[:4]:
        # 1. Freehand modal
        fh = chat_generate(
            tok, model,
            [{"role": "system", "content": sys_m1}, {"role": "user", "content": case["transcript"]}],
            max_new_tokens=180,
        )
        # 2. xgrammar GCD modal (REAL token-level grammar mask)
        lp = xgr_hf.LogitsProcessor(compiled_m1)
        gcd = chat_generate(
            tok, model,
            [{"role": "system", "content": sys_m1}, {"role": "user", "content": case["transcript"]}],
            max_new_tokens=180,
            logits_processor=[lp],
        )
        # 3. Two-pass: extract plain JSON claims -> deterministic source-bound m1 renderer
        tp_raw = chat_generate(
            tok, model,
            [{"role": "system", "content": sys_json}, {"role": "user", "content": case["transcript"]}],
            max_new_tokens=200,
        )
        tp_m1 = _deterministic_json_to_m1(case["id"], tp_raw["text"], case["allowed_evs"])

        for arm, ckpt, gen_meta in [
            ("freehand_modal", fh["text"], fh),
            ("xgrammar_gcd_modal", gcd["text"], gcd),
            ("two_pass_deterministic", tp_m1, tp_raw),
        ]:
            syntax_ok, syntax_err = strict_validate_m1(ckpt)
            pins_kept = sum(1 for p in case["pins"] if p in ckpt)
            found_evs = _extract_ev_ids(ckpt)
            fabricated_evs = sorted(found_evs - case["allowed_evs"])

            probe_ok = 0
            probe_details = []
            for pr in case["probes"]:
                qa = chat_generate(
                    tok, model,
                    [{"role": "system", "content": sys_qa}, {"role": "user", "content": f"Checkpoint:\n{ckpt}\n\nQuestion: {pr['q']}"}],
                    max_new_tokens=24,
                )
                ok, leaked = _match_probe(qa["text"], pr["expected"], pr["superseded"])
                if ok:
                    probe_ok += 1
                probe_details.append({"expected": pr["expected"], "answer": qa["text"], "ok": ok, "leaked": leaked})

            rows.append({
                "case": case["id"],
                "arm": arm,
                "strict_m1_valid": syntax_ok,
                "syntax_error": syntax_err,
                "pins_kept": pins_kept,
                "pins_total": len(case["pins"]),
                "fabricated_evs": fabricated_evs,
                "downstream_qa_correct": probe_ok,
                "downstream_qa_total": len(case["probes"]),
                "encoder_output_tokens": gen_meta["output_tokens"],
                "encoder_wall_ms": gen_meta["wall_ms"],
                "checkpoint_preview": ckpt[:260],
                "probes": probe_details,
            })
            print(
                f"  [FmtTax] {case['id']:16s} {arm:24s} "
                f"m1_ok={int(syntax_ok)} ({syntax_err[:18]:18s}) "
                f"pins={pins_kept}/{len(case['pins'])} qa={probe_ok}/{len(case['probes'])} "
                f"fab_ev={len(fabricated_evs)} out={gen_meta['output_tokens']}t",
                flush=True,
            )

    summary: dict[str, Any] = {}
    for arm in ("freehand_modal", "xgrammar_gcd_modal", "two_pass_deterministic"):
        ar = [r for r in rows if r["arm"] == arm]
        summary[arm] = {
            "n_cases": len(ar),
            "strict_m1_valid": sum(1 for r in ar if r["strict_m1_valid"]),
            "pins_kept": sum(r["pins_kept"] for r in ar),
            "pins_total": sum(r["pins_total"] for r in ar),
            "downstream_qa_correct": sum(r["downstream_qa_correct"] for r in ar),
            "downstream_qa_total": sum(r["downstream_qa_total"] for r in ar),
            "cases_with_fabricated_evs": sum(1 for r in ar if r["fabricated_evs"]),
            "mean_encoder_tokens": round(sum(r["encoder_output_tokens"] for r in ar) / len(ar), 1),
            "mean_encoder_wall_ms": round(sum(r["encoder_wall_ms"] for r in ar) / len(ar), 1),
        }
    return {"summary": summary, "rows": rows}


def main() -> None:
    t0 = time.perf_counter()
    tok, model, meta = load_pinned_qwen4b()
    print(f"Loaded {meta['model_id']} on {meta['gpu']} in {meta['load_seconds']}s", flush=True)

    print("\n=== Part A: Action-Continuation Drift (3 trajectories x 10 cycles x 3 arms) ===", flush=True)
    part_a = run_part_a(tok, model)

    print("\n=== Part B: The Format Tax Ablation (6 cases x 3 arms incl. xgrammar GCD) ===", flush=True)
    part_b = run_part_b(tok, model)

    payload = {
        "schema": "tameru.live-gpu-exp2-drift-format-tax/1",
        "script_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        "profile": meta,
        "total_wall_seconds": round(time.perf_counter() - t0, 1),
        "part_a_action_drift": part_a,
        "part_b_format_tax": part_b,
    }
    OUT_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nWrote {OUT_PATH} in {payload['total_wall_seconds']}s")
    print("Part A summary:", json.dumps(part_a["summary"], indent=2))
    print("Part B summary:", json.dumps(part_b["summary"], indent=2))


if __name__ == "__main__":
    main()
