"""Task-boundary vs capacity-trigger compaction replay on the dev split.

Measures the AutoCompact-style hypothesis that compacting completed tool outputs at
task boundaries beats capacity-triggered compaction.  Cache accounting is a
prefix-reuse replay over the joined tool-output prompt body only — measured in
tokens, with indicative prices attached as a clearly-labelled partial-cost lower
bound (see the reproduction notes in the report).  It is not exact KV-cache
economics: system instructions, tool schemas, user messages, output reserve,
provider minimum cacheable lengths, breakpoint behaviour and TTL are all outside
the measured prompt.  DEV SPLIT ONLY: the holdout is never read here (no code
path loads it).

    python -m benchmarks.session_corpus.replay_fitter --squeez PATH/TO/squeez
    python -m benchmarks.session_corpus.replay_fitter --squeez PATH --first-per-family   # quick iteration only

Arms:
  stock             no compaction (upper-bound cost, 100% fact visibility)
  capacity          FitSession defaults (activation 0.30, target 0.12, density-weighted)
  tb_phase          boundary-only: compress each completed output exactly once at a
                    task-phase boundary; frozen text is immutable afterwards
  tb_turn           same, at every turn boundary
  admit_capacity    admission-time reduction (admit_ratio 0.25) + capacity fit
  admit_tb_phase    admission-time reduction + boundary-only compaction

Methodology notes:
  * "tb" arms are index-anchored: a step's compressed form is computed once and never
    recompressed, so within a phase the prompt is pure append.  This is the only
    cache-honest form of boundary compaction; recompressing the whole prefix every
    turn would invalidate the cache every turn by construction.
  * Prefix accounting compares consecutive whole-prompt tokenisations.  With tiktoken
    installed the comparison is exact BPE (`verified: true` in the result); without it
    the shared character prefix is exact and its token length is estimated with the
    stock estimate:v2 tokenizer (`verified: false`).  Cache blocks are 64 tokens.
  * A "break" is a turn whose reusable prefix is more than one block shorter than the
    previous turn's total length — previously cached blocks were invalidated.
  * Fact visibility is scored leak-free: gold facts only score the final per-step
    shown text; they are never inputs to any policy decision.  `archive` counts facts
    absent from the final context but still verbatim in the step's original output
    (recoverable through scoped retrieval).
  * Costs are replay-only USD figures from src/tameru/context_planner/v1/prices.json
    (cache write at write price, cache read at read price); see the file's own caveat.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import platform
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))

from session_corpus import corpus  # noqa: E402

from tameru.compress_context import compress_context  # noqa: E402
from tameru.core.tokenizer import EstimateV2Tokenizer  # noqa: E402
from tameru.runtime.fitter import FitPolicy, FitSession, ToolResult  # noqa: E402

try:
    import tiktoken

    _EXACT_ENC = tiktoken.get_encoding("cl100k_base")
except ImportError:  # optional: exact mode is a convenience, not a requirement
    tiktoken = None
    _EXACT_ENC = None

HERE = Path(__file__).resolve().parent
PRICES_FILE = ROOT / "src" / "tameru" / "context_planner" / "v1" / "prices.json"
RESULT_FILE = HERE / "task-boundary-result.json"
BLOCK = 64
WINDOW = 128_000
TURN_LEN = 6
ADMIT_RATIO = 0.25
ARMS = ("stock", "capacity", "tb_phase", "tb_turn", "admit_capacity", "admit_tb_phase")
PRICE_PROFILES = ("anthropic-sonnet-5.5-5m", "deepseek-v4-pro")

_PHASES = {
    "explore": ("grep", "rg", "find", "ls", "cat", "head", "tail", "sed"),
    "build_test": ("pytest", "cargo", "npm", "npx", "mvn", "go", "rspec", "jest", "webpack", "gcc", "g++", "make"),
    "ops": ("git", "kubectl", "docker"),
}


def cmd_phase(step: dict) -> str:
    """Observable, leak-free task phase from tool + args (never reads facts)."""
    tool = step.get("tool", "")
    args = step.get("args") or {}
    cmd = str(args.get("command", "")).strip()
    if tool == "bash" and cmd:
        head = cmd.split()[0].rsplit("/", 1)[-1]
        for phase, heads in _PHASES.items():
            if head in heads:
                return phase
        return f"bash:{head}"
    return tool or "other"


def gold_facts(scenario: dict) -> list[tuple[int, str]]:
    out = []
    for st in scenario["steps"]:
        for fact in st.get("facts", ()):
            value = str(fact.get("value", "")).strip()
            if value:
                out.append((st["index"], value))
    return out


class TokenLedger:
    """Whole-prompt tokenisation with consecutive-turn prefix comparison.

    Streaming by construction: only the previous prompt (and its encoding)
    is retained, never the whole history — consecutive turns are the only
    comparisons the replay ever needs, so peak retention is two prompts
    regardless of scenario count.
    """

    def __init__(self) -> None:
        self.exact = _EXACT_ENC is not None
        self._est = EstimateV2Tokenizer()
        self._prev_text: str | None = None
        self._prev_ids: list[int] | None = None

    def reset(self) -> None:
        """Forget the retained prompt — scenario boundaries are not turns."""
        self._prev_text = None
        self._prev_ids = None

    def advance(self, text: str) -> tuple[int, int]:
        """(reusable_cached_tokens, total_tokens) against the previous prompt."""
        if self.exact:
            ids: list[int] = _EXACT_ENC.encode(text)  # type: ignore[union-attr]
        else:
            # Token ids are not available without tiktoken; synthesize a monotone
            # pseudo-id sequence of the estimated length.  Prefix comparison then
            # happens in character space instead.
            ids = list(range(self._est.count(text).value))
        shared = 0
        if self._prev_text is not None:
            if self.exact and self._prev_ids is not None:
                lim = min(len(self._prev_ids), len(ids))
                while shared < lim and self._prev_ids[shared] == ids[shared]:
                    shared += 1
            else:
                lim = min(len(self._prev_text), len(text))
                shared_chars = 0
                while shared_chars < lim and self._prev_text[shared_chars] == text[shared_chars]:
                    shared_chars += 1
                shared = self._est.count(text[:shared_chars]).value
        self._prev_text = text
        self._prev_ids = ids if self.exact else None
        return (shared // BLOCK) * BLOCK, len(ids)


def load_prices() -> dict:
    return json.loads(PRICES_FILE.read_text(encoding="utf-8"))["profiles"]


def git_revision(root: Path) -> str:
    """Resolve HEAD without subprocess/environment access: parse .git directly,
    following the linked-worktree indirection and packed-refs."""
    dotgit = root / ".git"
    gitdir = dotgit
    if dotgit.is_file():
        first = dotgit.read_text(encoding="utf-8").splitlines()[0]
        gitdir = (root / first.split(":", 1)[1].strip()).resolve()
    try:
        head = (gitdir / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
    if not head.startswith("ref: "):
        return head
    ref = head[5:].strip()
    commondir = gitdir
    try:
        common = (gitdir / "commondir").read_text(encoding="utf-8").strip()
        commondir = (gitdir / common).resolve()
    except OSError:
        pass
    for base in (gitdir, commondir):
        try:
            return (base / ref).read_text(encoding="utf-8").strip()
        except OSError:
            pass
    try:
        for line in (commondir / "packed-refs").read_text(encoding="utf-8").splitlines():
            if line.endswith(" " + ref):
                return line.split(" ", 1)[0]
    except OSError:
        pass
    return "unknown"


def cost_usd(profiles: dict, profile: str, cache_write: int, cache_read: int) -> float:
    absolute = profiles[profile]["absolute"]
    return (cache_write * absolute["cache_write"] + cache_read * absolute["cache_read"]) / 1e6


def _spread(values: list[float]) -> dict:
    if not values:
        return {"min": 0, "max": 0, "mean": 0}
    return {"min": round(min(values), 2), "max": round(max(values), 2),
            "mean": round(sum(values) / len(values), 2)}


@dataclasses.dataclass(frozen=True)
class ArmResult:
    arm: str
    scenarios: int
    final_tokens: int
    max_scenario_tokens: int
    over_window: int
    input_tokens: int
    cache_write_tokens: int
    cache_read_tokens: int
    prefix_breaks: int
    boundary_compressions: int
    facts_total: int
    facts_held: int
    facts_archived: int
    indicative_cost_usd: dict
    per_scenario: tuple
    spread: dict

    def row(self) -> dict:
        return {**dataclasses.asdict(self),
                "per_scenario": [dict(r) for r in self.per_scenario],
                "facts_held_pct": round(100 * self.facts_held / max(1, self.facts_total), 1)}


def replay(scenario: dict, arm: str, *, window: int, turn_len: int, ledger: TokenLedger, prices: dict) -> dict:
    use_capacity = arm in ("capacity", "admit_capacity")
    use_boundary = arm in ("tb_phase", "tb_turn", "admit_tb_phase")
    use_admit = arm in ("admit_capacity", "admit_tb_phase")
    policy = FitPolicy(activation=0.30, target=0.12, urgent=0.80, density_weighted=True,
                       admit_ratio=ADMIT_RATIO if use_admit else None)
    sess = FitSession(policy) if arm != "stock" else None
    parts: list[tuple[str, str]] = []  # (key, immutable base text after optional admission)
    fit_parts: list[ToolResult] = []
    archive: dict[int, str] = {}
    comp_map: dict[int, str] = {}
    shown_map: dict[int, str] = {}
    steps = scenario["steps"]
    facts = gold_facts(scenario)
    ledger.reset()
    prev_len = 0
    prev_phase = None
    input_tokens = breaks = compressions = 0
    cache_write_tokens = cache_read_tokens = 0
    cost = {p: 0.0 for p in PRICE_PROFILES}

    for turn_start in range(0, len(steps), turn_len):
        batch = steps[turn_start:turn_start + turn_len]
        phase_changed = False
        for st in batch:
            key = f"s{st['index']}"
            archive[st["index"]] = st["output_text"]
            phase = cmd_phase(st)
            if prev_phase is not None and phase != prev_phase:
                phase_changed = True
            prev_phase = phase
            if arm == "stock":
                parts.append((key, st["output_text"]))
                continue
            row = ToolResult(key=key, text=st["output_text"], ref=key, tool=st.get("tool", ""), label=key,
                             call=str((st.get("args") or {}).get("command", "")), query=scenario["task"], age=0)
            base = st["output_text"]
            if use_admit:
                admitted = sess.admit(row)
                if admitted is not None:
                    base = admitted.text
            parts.append((key, base))
            if use_capacity:
                fit_parts.append(row)

        cutoff = len(parts) - len(batch)
        if use_capacity:
            fit_parts = [dataclasses.replace(p, age=p.age + 1) if i < cutoff else p
                         for i, p in enumerate(fit_parts)]
            sess.fit(fit_parts, window)

        if use_boundary and cutoff > 0 and (arm == "tb_turn" or phase_changed):
            for key, base in parts[:cutoff]:
                idx = int(key[1:])
                if idx not in comp_map and len(base) > 1000:
                    res = compress_context(base, scenario["task"], ccr=False, citations=False, anchor_errors=True)
                    if res.compressed_text and len(res.compressed_text) < len(base) * 0.85:
                        comp_map[idx] = res.compressed_text
                        compressions += 1

        blocks = []
        for i, (key, base) in enumerate(parts):
            idx = int(key[1:])
            if idx in comp_map:
                text = comp_map[idx]
            elif use_capacity and i < len(fit_parts):
                shown = sess.shown.get(fit_parts[i].key)
                text = shown.text if shown is not None else base
            else:
                text = base
            shown_map[idx] = text
            blocks.append(text)
        prompt = "\n\n".join(blocks)

        reusable, total = ledger.advance(prompt)
        input_tokens += total
        if prev_len and reusable + BLOCK < prev_len:
            breaks += 1
        cache_write = total - reusable
        cache_write_tokens += cache_write
        cache_read_tokens += reusable
        for profile in PRICE_PROFILES:
            cost[profile] += cost_usd(prices, profile, cache_write, reusable)
        prev_len = total

    final_tokens = prev_len
    held = archived = 0
    for step_index, value in facts:
        if value in shown_map.get(step_index, ""):
            held += 1
        elif value in archive.get(step_index, ""):
            archived += 1
    return {
        "final_tokens": final_tokens,
        "input_tokens": input_tokens,
        "cache_write_tokens": cache_write_tokens,
        "cache_read_tokens": cache_read_tokens,
        "prefix_breaks": breaks,
        "boundary_compressions": compressions,
        "facts_total": len(facts),
        "facts_held": held,
        "facts_archived": archived,
        "over_window": int(final_tokens > window),
        "cost_usd": cost,
    }


def run_arm(arm: str, scenarios: list[dict], *, window: int, turn_len: int, prices: dict) -> tuple[ArmResult, float, int]:
    start = time.perf_counter()
    tracemalloc.start()
    ledger = TokenLedger()
    totals = {"final_tokens": 0, "input_tokens": 0, "cache_write_tokens": 0, "cache_read_tokens": 0,
              "prefix_breaks": 0, "boundary_compressions": 0,
              "facts_total": 0, "facts_held": 0, "facts_archived": 0, "over_window": 0}
    cost = {p: 0.0 for p in PRICE_PROFILES}
    max_scenario = 0
    per_scenario = []
    for scenario in scenarios:
        result = replay(scenario, arm, window=window, turn_len=turn_len, ledger=ledger, prices=prices)
        for key in totals:
            totals[key] += result[key]
        max_scenario = max(max_scenario, result["final_tokens"])
        for profile in PRICE_PROFILES:
            cost[profile] += result["cost_usd"][profile]
        facts_pct = round(100 * result["facts_held"] / max(1, result["facts_total"]), 2)
        per_scenario.append({
            "id": scenario["id"], "family": scenario["family"], "index": scenario["index"],
            "digest": hashlib.sha256(
                json.dumps(scenario["steps"], ensure_ascii=False, sort_keys=True).encode()
            ).hexdigest()[:16],
            "final_tokens": result["final_tokens"], "input_tokens": result["input_tokens"],
            "prefix_breaks": result["prefix_breaks"],
            "facts_held": result["facts_held"], "facts_total": result["facts_total"],
            "facts_held_pct": facts_pct, "over_window": result["over_window"],
        })
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    spread = {
        "facts_held_pct": _spread([r["facts_held_pct"] for r in per_scenario]),
        "input_tokens": _spread([float(r["input_tokens"]) for r in per_scenario]),
        "prefix_breaks": _spread([float(r["prefix_breaks"]) for r in per_scenario]),
    }
    result = ArmResult(arm=arm, scenarios=len(scenarios), final_tokens=totals["final_tokens"],
                       max_scenario_tokens=max_scenario, over_window=totals["over_window"],
                       input_tokens=totals["input_tokens"],
                       cache_write_tokens=totals["cache_write_tokens"],
                       cache_read_tokens=totals["cache_read_tokens"],
                       prefix_breaks=totals["prefix_breaks"],
                       boundary_compressions=totals["boundary_compressions"], facts_total=totals["facts_total"],
                       facts_held=totals["facts_held"], facts_archived=totals["facts_archived"],
                       indicative_cost_usd={k: round(v, 4) for k, v in cost.items()},
                       per_scenario=tuple(per_scenario), spread=spread)
    return result, time.perf_counter() - start, peak


def select_scenarios(split: str, squeez: Path | None, window: int, first_per_family: bool) -> list[dict]:
    """Whole dev split by default; never touches the holdout."""
    if split != "dev":
        raise ValueError("replay_fitter is dev-split only by design; the holdout is never read here")
    seen: dict[str, dict] = {}
    everything = []
    for scenario in corpus.scenarios("dev", squeez=squeez, window=window):
        everything.append(scenario)
        seen.setdefault(scenario["family"], scenario)
    return [seen[k] for k in sorted(seen)] if first_per_family else everything


def _arm_worker(job: tuple) -> tuple:
    """Pool worker: arms are independent replays, so each worker reloads the
    corpus itself instead of pickling scenario payloads between processes.
    Determinism is unaffected — no arm reads another arm's state."""
    arm, squeez, window, turn_len, first_per_family = job
    scenarios = select_scenarios("dev", squeez, window, first_per_family)
    prices = load_prices()
    result, seconds, peak = run_arm(arm, scenarios, window=window, turn_len=turn_len, prices=prices)
    return arm, result, seconds, peak


def _scenario_row(scenario: dict, result: dict) -> dict:
    return {
        "id": scenario["id"], "family": scenario["family"], "index": scenario["index"],
        "digest": hashlib.sha256(
            json.dumps(scenario["steps"], ensure_ascii=False, sort_keys=True).encode()
        ).hexdigest()[:16],
        "final_tokens": result["final_tokens"], "input_tokens": result["input_tokens"],
        "prefix_breaks": result["prefix_breaks"],
        "facts_held": result["facts_held"], "facts_total": result["facts_total"],
        "facts_held_pct": round(100 * result["facts_held"] / max(1, result["facts_total"]), 2),
        "over_window": result["over_window"],
    }


def _shard_worker(job: tuple) -> tuple:
    """Pool worker for one (arm, strided position subset) shard. Scenario
    replays are independent — FitSession and the ledger reset per scenario —
    so sharding changes execution layout, never results."""
    arm, squeez, window, turn_len, first_per_family, positions = job
    scenarios = select_scenarios("dev", squeez, window, first_per_family)
    prices = load_prices()
    start = time.perf_counter()
    tracemalloc.start()
    ledger = TokenLedger()
    out = []
    for pos in positions:
        scenario = scenarios[pos]
        result = replay(scenario, arm, window=window, turn_len=turn_len, ledger=ledger, prices=prices)
        out.append((pos, _scenario_row(scenario, result), result))
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return arm, out, time.perf_counter() - start, peak


def merge_arm_shards(arm: str, shards: list[tuple]) -> tuple[ArmResult, float, int]:
    """Merge strided shard outputs in canonical scenario order. Integer totals
    are order-exact; per-scenario costs sum in the same order the serial loop
    would use, so cross-mode results are byte-identical."""
    entries = sorted((entry for _a, out, _s, _p in shards for entry in out), key=lambda e: e[0])
    totals = {"final_tokens": 0, "input_tokens": 0, "cache_write_tokens": 0, "cache_read_tokens": 0,
              "prefix_breaks": 0, "boundary_compressions": 0,
              "facts_total": 0, "facts_held": 0, "facts_archived": 0, "over_window": 0}
    cost = {p: 0.0 for p in PRICE_PROFILES}
    max_scenario = 0
    per_scenario = []
    for _pos, row, result in entries:
        for key in totals:
            totals[key] += result[key]
        max_scenario = max(max_scenario, result["final_tokens"])
        for profile in PRICE_PROFILES:
            cost[profile] += result["cost_usd"][profile]
        per_scenario.append(row)
    spread = {
        "facts_held_pct": _spread([r["facts_held_pct"] for r in per_scenario]),
        "input_tokens": _spread([float(r["input_tokens"]) for r in per_scenario]),
        "prefix_breaks": _spread([float(r["prefix_breaks"]) for r in per_scenario]),
    }
    result = ArmResult(arm=arm, scenarios=len(per_scenario), final_tokens=totals["final_tokens"],
                       max_scenario_tokens=max_scenario, over_window=totals["over_window"],
                       input_tokens=totals["input_tokens"],
                       cache_write_tokens=totals["cache_write_tokens"],
                       cache_read_tokens=totals["cache_read_tokens"],
                       prefix_breaks=totals["prefix_breaks"],
                       boundary_compressions=totals["boundary_compressions"], facts_total=totals["facts_total"],
                       facts_held=totals["facts_held"], facts_archived=totals["facts_archived"],
                       indicative_cost_usd={k: round(v, 4) for k, v in cost.items()},
                       per_scenario=tuple(per_scenario), spread=spread)
    seconds = max((s for _a, _o, s, _p in shards), default=0.0)
    peak = max((p for _a, _o, _s, p in shards), default=0)
    return result, seconds, peak


SHARDS_PER_ARM = 6


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--squeez", type=Path, required=True, help="squeez test-output checkout for real texts")
    ap.add_argument("--window", type=int, default=WINDOW)
    ap.add_argument("--turn-len", type=int, default=TURN_LEN)
    ap.add_argument("--first-per-family", action="store_true",
                    help="one scenario per family, for quick iteration only — the registered run is the full dev split")
    ap.add_argument("--arms", nargs="*", default=list(ARMS), choices=ARMS)
    ap.add_argument("--out", type=Path, help="write the registered result JSON here instead of the default")
    args = ap.parse_args(argv)

    scenarios = select_scenarios("dev", args.squeez, args.window, args.first_per_family)
    ledger_probe = TokenLedger()
    rows = []
    diagnostics = {}
    if len(args.arms) > 1:
        import multiprocessing as mp
        jobs = []
        for a in args.arms:
            for shard in range(SHARDS_PER_ARM):
                positions = list(range(shard, len(scenarios), SHARDS_PER_ARM))
                if positions:
                    jobs.append((a, args.squeez, args.window, args.turn_len, args.first_per_family, positions))
        with mp.Pool(min(len(jobs), 15)) as pool:
            shard_outcomes = pool.map(_shard_worker, jobs)
        by_arm: dict[str, list] = {}
        for arm_name, out, seconds, peak in shard_outcomes:
            by_arm.setdefault(arm_name, []).append((arm_name, out, seconds, peak))
        outcomes = []
        for a in args.arms:
            result, seconds, peak = merge_arm_shards(a, by_arm[a])
            outcomes.append((a, result, seconds, peak))
    else:
        outcomes = [_arm_worker((args.arms[0], args.squeez, args.window, args.turn_len, args.first_per_family))]
    for _arm_name, result, seconds, peak in outcomes:
        rows.append(result.row())
        diagnostics[result.arm] = {"seconds": round(seconds, 1), "python_heap_peak_bytes": peak}
        print(f"{result.arm:16s} final={result.final_tokens:>9,} max={result.max_scenario_tokens:>7,} "
              f"over={result.over_window}/{result.scenarios} input={result.input_tokens:>10,} "
              f"write={result.cache_write_tokens:>10,} read={result.cache_read_tokens:>10,} "
              f"breaks={result.prefix_breaks:>3} tb={result.boundary_compressions:>3} "
              f"held={result.facts_held}/{result.facts_total} ({100 * result.facts_held / max(1, result.facts_total):.1f}%) "
              f"archive={result.facts_archived} "
              + " ".join(f"{p.split('-')[0]}~${result.indicative_cost_usd[p]:.3f}" for p in PRICE_PROFILES)
              + f" ({seconds:.1f}s)")

    exactness = "exact cl100k_base (tiktoken)" if ledger_probe.exact else "estimate:v2 fallback (install tiktoken for exact)"
    invocation = "python -m benchmarks.session_corpus.replay_fitter --squeez " + str(args.squeez)
    if not args.first_per_family:
        invocation += "  # full dev split (default)"
    report = {
        "schema": 2,
        "benchmark": "task-boundary vs capacity-trigger compaction replay",
        "split": "dev (holdout never read)",
        "window": args.window,
        "turn_len": args.turn_len,
        "cache_block_tokens": BLOCK,
        "scenario_selection": "first-per-family (iteration only)" if args.first_per_family else "full dev split",
        "scenario_count": len(scenarios),
        "tokenization": {"mode": exactness, "verified": ledger_probe.exact},
        "cache_accounting": {
            "measured": "cache_write_tokens / cache_read_tokens per arm — prefix reuse over the joined "
                        "tool-output prompt body, consecutive-turn comparison, 64-token blocks",
            "not_included": "system instructions, tool schemas, user messages, output reserve, provider "
                            "minimum cacheable lengths, breakpoint behaviour, TTL/expiry — this is a "
                            "partial-cost replay over the context payload only, not exact KV-cache economics",
        },
        "pricing": {"file": "src/tameru/context_planner/v1/prices.json", "profiles": list(PRICE_PROFILES),
                    "field": "indicative_cost_usd",
                    "caveat": "indicative lower bound from replayed token counts at list prices — "
                              "replay-only until a live billed probe lands within 10%"},
        "admit_ratio": ADMIT_RATIO,
        "fit_policy": {"activation": 0.30, "target": 0.12, "urgent": 0.80, "density_weighted": True},
        "arms": rows,
        "facts_note": "held = gold value verbatim in the final shown text of its origin step; "
                      "archive = absent from context but verbatim in the archived original (scoped retrieval)",
        "reproduction": {
            "command": invocation,
            "base_revision": git_revision(ROOT),
            "python": platform.python_version(),
            "python_implementation": platform.python_implementation(),
            "platform": platform.platform(),
            "tiktoken": getattr(tiktoken, "__version__", None) if tiktoken is not None else None,
            "prices_sha256": hashlib.sha256(PRICES_FILE.read_bytes()).hexdigest(),
            "scenario_ids": [s["id"] for s in scenarios],
        },
        "diagnostics_file": "task-boundary-diagnostics.json — host-dependent wall-clock seconds and "
                            "python-heap peaks per arm, written separately so the registered artifact "
                            "reproduces byte-exactly on a correct rerun; never part of the evidence",
    }
    out = args.out or RESULT_FILE
    blob = json.dumps(report, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    out.write_text(blob, encoding="utf-8", newline="\n")
    diag_blob = json.dumps({"note": "host-dependent diagnostics, not evidence; tracemalloc covers the "
                                    "Python heap only (tiktoken's native buffers excluded)",
                            "arms": diagnostics}, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    (out.parent / "task-boundary-diagnostics.json").write_text(diag_blob, encoding="utf-8", newline="\n")
    print(f"wrote {out} sha256={hashlib.sha256(blob.encode()).hexdigest()[:16]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
