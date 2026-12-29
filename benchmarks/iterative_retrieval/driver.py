"""RB-2 live iterative-retrieval measurement driver.

Pre-registered design: DESIGN.md in this directory. Dev split only —
the sealed LongBench `_e` held-out files are never read.

    python driver.py smoke      # 2 tasks x 5 arms, prints a transcript summary
    python driver.py run        # full pre-registered run -> result.jsonl + result.json

Requires serve_qwen.py running on 127.0.0.1:8399 (CUDA venv). Raw passages
are never written to the result files: tool transcripts are hashed, and only
bounded snippets needed for the failure taxonomy survive.
"""
from __future__ import annotations

import hashlib
import json
import re
import string
import sys
import time
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import tameru.api as api  # noqa: E402

ZIP = (Path.home() / ".cache/huggingface/hub/datasets--zai-org--LongBench"
       / "snapshots/5e628be450b7e67fb7ae6e201bd6d8f7056f7672/data.zip")
DATASETS = ("hotpotqa", "2wikimqa")
N_PER_DATASET = 40
MAX_WORDS = 6000
SERVER = "http://127.0.0.1:8399/v1/chat/completions"
MAX_TOOL_CALLS = 8        # ToolBudget.max_calls_per_revision default
MAX_ROUNDS = 12
OUT = Path(__file__).resolve().parent

SHORT = ("Give only the shortest exact answer: a name, place, date, number, yes or no. "
         "Do not write a sentence or an explanation.")
RULE = "Answer the question based on the given passages. " + SHORT

# ---------------------------------------------------------------- corpus


def load(name):
    with zipfile.ZipFile(ZIP) as z:
        return [json.loads(line) for line in z.open(f"data/{name}.jsonl")]


def key(q):
    return " ".join(q.lower().split())


def corpus():
    out, seen = [], set()
    for name in DATASETS:
        rows = [r for r in load(name) if r["length"] <= MAX_WORDS]
        taken = 0
        for r in rows:
            if taken >= N_PER_DATASET:
                break
            if key(r["input"]) in seen:
                continue
            seen.add(key(r["input"]))
            out.append({
                "task_id": f"{name}-{r['_id']}",
                "dataset": name,
                "question": r["input"],
                "context": r["context"],
                "answers": tuple(r["answers"]),
            })
            taken += 1
    return out


def passages(context):
    return [p for p in re.split(r"(?=^Passage \d+:\n)", context, flags=re.M) if p.strip()]

# ---------------------------------------------------------------- grading


def norm(s):
    s = "".join(c for c in s.lower() if c not in set(string.punctuation))
    return " ".join(re.sub(r"\b(a|an|the)\b", " ", s).split())


def f1(a, b):
    a, b = norm(a).split(), norm(b).split()
    same = sum((Counter(a) & Counter(b)).values())
    return 0.0 if not same else 2 * same / (len(a) + len(b))


def grade(answer_text, answers):
    best_em = best_contains = 0
    best_f1 = 0.0
    for gold in answers:
        best_f1 = max(best_f1, f1(answer_text, gold))
        if norm(answer_text) == norm(gold):
            best_em = 1
        if norm(gold) and norm(gold) in norm(answer_text):
            best_contains = 1
    return {"em": best_em, "contains": best_contains, "f1": round(best_f1, 4)}


def gold_in(text, answers):
    return any(norm(g) and norm(g) in norm(text) for g in answers)

# ---------------------------------------------------------------- engine


def build_session(task, sid):
    auth = api.AuthContext(principal="offline", rights=frozenset(
        {"read", "write", "commit", "blob_write", "lease", "restore"}),
        branch="main", epoch=1, tenant="eval")
    s = api.ContextSession(api.MemoryStore(), auth, api.PolicySnapshot("extract", 8192, 0), session_id=sid)
    for part in passages(task["context"]):
        if not s.step(lossy_compress=True, original_input=part).blob_ref:
            raise ValueError("passage_not_archived")
    return s, auth


def static_hits_text(session, question):
    got = session.recall(question)
    if isinstance(got, api.Rejected):
        raise ValueError("recall_rejected")
    return "\n\n".join("\n".join(x.text for x in h.lines) for h in got.hits)

# ---------------------------------------------------------------- server


def invoke(messages, tools=None, max_tokens=900):
    body = {"model": "qwen3-4b-local", "messages": messages, "max_tokens": max_tokens}
    if tools:
        body["tools"] = tools
    req = urllib.request.Request(
        SERVER, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer local"})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=540) as resp:
        data = json.loads(resp.read())
    wall = time.time() - t0
    choice = data["choices"][0]
    usage = data.get("usage", {})
    return {
        "content": choice["message"].get("content") or "",
        "tool_calls": choice["message"].get("tool_calls") or [],
        "prompt_tokens": usage.get("prompt_tokens", 0),
        "completion_tokens": usage.get("completion_tokens", 0),
        "cached_tokens": (usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0),
        "wall_s": round(wall, 2),
    }

# ---------------------------------------------------------------- tools

TOOL_SCHEMAS = [
    {"type": "function", "function": {
        "name": "context.recall",
        "description": ("Search all archived passages for text relevant to a query. "
                        "Returns ranked snippets with their ref_ids."),
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "description": "what to look for"},
            "limit": {"type": "integer", "description": "max hits, 1-20, default 5"},
        }, "required": ["query"]},
    }},
    {"type": "function", "function": {
        "name": "context.search",
        "description": ("Find lines matching a pattern inside one archived passage. "
                        "Use a ref_id returned by context.recall."),
        "parameters": {"type": "object", "properties": {
            "ref_id": {"type": "string"},
            "pattern": {"type": "string"},
            "case_sensitive": {"type": "boolean"},
            "context_lines": {"type": "integer", "description": "0-5 lines of context around each hit"},
            "limit": {"type": "integer"},
        }, "required": ["ref_id", "pattern"]},
    }},
    {"type": "function", "function": {
        "name": "context.restore",
        "description": "Read a byte range of one archived passage in full detail.",
        "parameters": {"type": "object", "properties": {
            "ref_id": {"type": "string"},
            "start": {"type": "integer"},
            "end": {"type": "integer"},
        }, "required": ["ref_id"]},
    }},
]

RETRIEVAL_TOOLS = {"context.recall", "context.search", "context.restore"}


def execute_call(handler, session, auth, name, arguments):
    """One model tool call through the real ContextToolHandler — nothing stubbed."""
    if name not in RETRIEVAL_TOOLS:
        return {"status": "rejected", "reason": "unknown_tool", "data": {}}, "unknown_tool"
    scope = session.scope
    req = api.ToolRequest(
        tool=name,
        expected_revision=session.state().revision,
        scope_tenant=scope.tenant or "",
        scope_branch=scope.branch,
        arguments=arguments if isinstance(arguments, dict) else {},
    )
    resp = handler.handle(req, auth_context=auth)
    wire = {"status": resp.status, "reason": resp.reason, "data": resp.data}
    return wire, resp.reason


def tool_text(wire):
    return json.dumps(wire, ensure_ascii=False)

# ---------------------------------------------------------------- arms


def prompt_static(text, question):
    body = f"{RULE}\n\nThe following are given passages.\n{text}\n\n{RULE}\n\n" if text is not None \
        else f"Answer the question. {SHORT}\n\n"
    return f"{body}Question: {question}\nAnswer:"


ITER_SYSTEM = (
    "You must answer a question about archived passages you cannot see. "
    "Use the tools to find the answer: context.recall searches every passage at once, "
    "context.search finds a pattern inside one passage, context.restore reads one passage. "
    "Search before answering. When you have enough evidence, answer with ONLY the "
    "shortest exact answer: a name, place, date, number, yes or no. "
    "Never write a sentence, a reason, or an explanation — just the answer itself.")


def run_simple_arm(task, text):
    """closed/full/static: one invocation, no tools."""
    msgs = [{"role": "user", "content": prompt_static(text, task["question"])}]
    r = invoke(msgs)
    return {
        "answer": r["content"],
        "prompt_text": text or "",
        "rounds": 1,
        "prompt_tokens": r["prompt_tokens"],
        "completion_tokens": r["completion_tokens"],
        "cached_tokens": r["cached_tokens"],
        "wall_s": r["wall_s"],
        "tool_calls": 0, "malformed_calls": 0, "rejected_calls": 0,
        "retrieved_text": "",
    }


def run_iterative_arm(task, session, auth, upfront_text):
    """iterative/combined: the model drives the real tool loop."""
    n = len(passages(task["context"]))
    msgs = [
        {"role": "system", "content": ITER_SYSTEM},
    ]
    if upfront_text is None:
        msgs.append({"role": "user", "content":
                     f"{n} passages are archived. Question: {task['question']}\n"
                     f"Answer with only the shortest exact answer."})
    else:
        msgs.append({"role": "user", "content":
                     f"{n} passages are archived. Retrieval so far:\n{upfront_text}\n\n"
                     f"Question: {task['question']}\n"
                     f"Answer with only the shortest exact answer."})
    handler = api.ContextToolHandler(session)
    total = {"prompt_tokens": 0, "completion_tokens": 0, "cached_tokens": 0, "wall_s": 0.0}
    retrieved = []
    stats = {"tool_calls": 0, "malformed_calls": 0, "rejected_calls": 0,
             "rounds": 0, "no_tool_use": False, "budget_exhausted": False,
             "hallucinated_ref": 0}
    answer = ""
    for round_no in range(MAX_ROUNDS):
        r = invoke(msgs, tools=TOOL_SCHEMAS)
        stats["rounds"] += 1
        for k in total:
            total[k] += r[k if k != "wall_s" else "wall_s"] if k != "wall_s" else r["wall_s"]
        if not r["tool_calls"]:
            if stats["tool_calls"] == 0 and round_no == 0:
                stats["no_tool_use"] = True
            answer = r["content"]
            break
        msgs.append({"role": "assistant", "content": r["content"] or None,
                     "tool_calls": r["tool_calls"]})
        for call in r["tool_calls"]:
            stats["tool_calls"] += 1
            fn = call["function"]
            try:
                arguments = json.loads(fn.get("arguments") or "{}")
            except ValueError:
                stats["malformed_calls"] += 1
                wire, reason = {"status": "rejected", "reason": "malformed_arguments", "data": {}}, "malformed_arguments"
                msgs.append({"role": "tool", "tool_call_id": call["id"],
                             "content": tool_text(wire)})
                continue
            wire, reason = execute_call(handler, session, auth, fn["name"], arguments)
            if wire["status"] == "rejected":
                stats["rejected_calls"] += 1
                if reason == "unauthorised" and fn["name"] in ("context.search", "context.restore"):
                    stats["hallucinated_ref"] += 1
            for hit in wire["data"].get("hits", []) if isinstance(wire.get("data"), dict) else []:
                if "lines" in hit:
                    retrieved.extend(hit["lines"])
                elif "text" in hit:
                    retrieved.append(hit["text"])
            if isinstance(wire.get("data"), dict) and "text" in wire["data"]:
                retrieved.append(wire["data"]["text"])
            msgs.append({"role": "tool", "tool_call_id": call["id"],
                         "content": tool_text(wire)})
        if stats["tool_calls"] >= MAX_TOOL_CALLS:
            stats["budget_exhausted"] = True
            msgs.append({"role": "user", "content":
                         f"You have used all retrieval calls. Answer now with what you have. {SHORT}\n"
                         f"Question: {task['question']}\nAnswer:"})
            r = invoke(msgs)
            for k in total:
                total[k] += r[k] if k != "wall_s" else r["wall_s"]
            stats["rounds"] += 1
            answer = r["content"]
            break
    else:
        msgs.append({"role": "user", "content":
                     f"Answer now with what you have. {SHORT}\nQuestion: {task['question']}\nAnswer:"})
        r = invoke(msgs)
        for k in total:
            total[k] += r[k] if k != "wall_s" else r["wall_s"]
        answer = r["content"]
    retrieved_text = "\n".join(retrieved)
    return {
        "answer": answer,
        "rounds": stats["rounds"],
        "prompt_tokens": total["prompt_tokens"],
        "completion_tokens": total["completion_tokens"],
        "cached_tokens": total["cached_tokens"],
        "wall_s": round(total["wall_s"], 2),
        "tool_calls": stats["tool_calls"],
        "malformed_calls": stats["malformed_calls"],
        "rejected_calls": stats["rejected_calls"],
        "no_tool_use": stats["no_tool_use"],
        "budget_exhausted": stats["budget_exhausted"],
        "hallucinated_ref": stats["hallucinated_ref"],
        "retrieved_text": retrieved_text,
        "upfront_text": upfront_text,
    }

# ---------------------------------------------------------------- driver


def run_task(task, arms, tag):
    tid = task["task_id"]
    rows = {}
    need_session = arms & {"static", "iterative", "combined"}
    session = auth = None
    if need_session:
        session, auth = build_session(task, f"{tag}-{tid}")
    static_text = None
    if "static" in arms or "combined" in arms:
        static_text = static_hits_text(session, task["question"])

    if "closed" in arms:
        rows["closed"] = run_simple_arm(task, None)
    if "full" in arms:
        rows["full"] = run_simple_arm(task, task["context"])
    if "static" in arms:
        rows["static"] = run_simple_arm(task, static_text)
        rows["static"]["prompt_text"] = static_text
    if "iterative" in arms:
        rows["iterative"] = run_iterative_arm(task, session, auth, None)
    if "combined" in arms:
        rows["combined"] = run_iterative_arm(task, session, auth, static_text)

    out = {"task_id": tid, "dataset": task["dataset"], "arms": {}}
    for arm, row in rows.items():
        g = grade(row["answer"], task["answers"])
        evidence_text = ((row.get("retrieved_text") or "") + "\n"
                         + (row.get("prompt_text") or "") + "\n"
                         + (row.get("upfront_text") or ""))
        out["arms"][arm] = {
            **{k: v for k, v in row.items()
               if k not in ("answer", "prompt_text", "retrieved_text", "upfront_text")},
            "answer_sha256": hashlib.sha256(row["answer"].encode()).hexdigest()[:16],
            "answer_preview": row["answer"][:120],
            **g,
            "gold_in_evidence": gold_in(evidence_text, task["answers"]),
        }
    return out


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "smoke"
    tasks = corpus()
    if mode == "smoke":
        tasks = tasks[:1] + [t for t in tasks if t["dataset"] == "2wikimqa"][:1]
    arms = {"closed", "full", "static", "iterative", "combined"}
    results = []
    for i, task in enumerate(tasks):
        row = run_task(task, arms, mode)
        results.append(row)
        brief = {a: (r["f1"], r.get("tool_calls", 0)) for a, r in row["arms"].items()}
        print(f"[{i + 1}/{len(tasks)}] {row['task_id']} {brief}", flush=True)
        if mode == "run":
            with open(OUT / "result.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
    if mode == "run":
        aggregate(results)


def aggregate(results):
    agg = {}
    for arm in ("closed", "full", "static", "iterative", "combined"):
        rows = [r["arms"][arm] for r in results if arm in r["arms"]]
        if not rows:
            continue
        n = len(rows)
        agg[arm] = {
            "n": n,
            "em": sum(r["em"] for r in rows),
            "contains": sum(r["contains"] for r in rows),
            "f1": round(sum(r["f1"] for r in rows) / n, 4),
            "gold_in_evidence": sum(1 for r in rows if r["gold_in_evidence"]),
            "mean_prompt_tokens": round(sum(r["prompt_tokens"] for r in rows) / n, 1),
            "mean_completion_tokens": round(sum(r["completion_tokens"] for r in rows) / n, 1),
            "mean_cached_tokens": round(sum(r["cached_tokens"] for r in rows) / n, 1),
            "mean_wall_s": round(sum(r["wall_s"] for r in rows) / n, 2),
            "mean_tool_calls": round(sum(r.get("tool_calls", 0) for r in rows) / n, 2),
            "malformed_calls": sum(r.get("malformed_calls", 0) for r in rows),
            "rejected_calls": sum(r.get("rejected_calls", 0) for r in rows),
            "no_tool_use": sum(1 for r in rows if r.get("no_tool_use")),
            "budget_exhausted": sum(1 for r in rows if r.get("budget_exhausted")),
            "hallucinated_ref": sum(r.get("hallucinated_ref", 0) for r in rows),
        }
    summary = {
        "design": "benchmarks/iterative_retrieval/DESIGN.md pre-registered",
        "tasks": len(results),
        "model": "Qwen3-4B-Instruct-2507@cdbee75f 4bit-nf4 temp0.7/topp0.8 seed7",
        "arms": agg,
    }
    with open(OUT / "result.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    print(json.dumps(agg, indent=2)[:2000])


if __name__ == "__main__":
    main()
