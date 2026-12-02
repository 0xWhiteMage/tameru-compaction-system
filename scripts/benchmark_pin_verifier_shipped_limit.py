"""Measure fixed-budget compression around the shipped exact-pin work limit.

Each workload runs in a fresh Python process so peak RSS is process-local. The
worker wraps the pin verifier to record the actual verifier decision rather than
inferring it from output equality.
"""
import json
import resource
import subprocess
import sys
import time

import tameru.compress_context as cc

PINS = ["a" * k for k in range(1, 51)]
NOISE = [f"noise block {i}\n" + "routine noise output text\n" * 8 for i in range(100)]


def make_text(count):
    targets = [("a" * 50) + f" target{i}" for i in range(count)]
    return "\n\n".join(targets + NOISE + PINS)


def worker(count):
    text = make_text(count)
    original_counter = cc._count_pin_block_occurrences_many
    decision = {"reached": False, "state_limit_exceeded": False, "exhausted": False}

    def probe(text_arg, parts_arg, max_work_arg, max_states_arg):
        decision["reached"] = True
        decision["state_limit_exceeded"] = sum(map(len, parts_arg)) + 1 > max_states_arg
        counts = original_counter(text_arg, parts_arg, max_work_arg, max_states_arg)
        if counts is None and not decision["state_limit_exceeded"]:
            decision["exhausted"] = True
        return counts

    cc._count_pin_block_occurrences_many = probe
    start = time.perf_counter()
    result = cc.compress_context(
        text, "target", ccr=False, citations=False, pin_recent=50,
        min_savings_ratio=0.0, budget_ratio=0.95, mode="fixed",
    )
    elapsed = time.perf_counter() - start
    rss_unit = 1 if sys.platform == "darwin" else 1024
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * rss_unit
    print(json.dumps({
        "target_lines": count,
        "elapsed_seconds": round(elapsed, 3),
        "peak_memory_bytes": peak,
        "verifier_reached": decision["reached"],
        "state_limit_exceeded": decision["state_limit_exceeded"],
        "work_limit_exhausted": decision["exhausted"],
        "original_returned": result.compressed_text == text,
        "fail_open": result.fail_open,
    }, sort_keys=True))


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--worker":
        worker(int(sys.argv[2]))
        return
    for count in (6000, 7000):
        completed = subprocess.run(
            [sys.executable, __file__, "--worker", str(count)],
            check=True, capture_output=True, text=True,
        )
        row = json.loads(completed.stdout)
        expected = count >= 7000
        assert row["verifier_reached"], row
        assert not row["state_limit_exceeded"], row
        assert row["work_limit_exhausted"] is expected, row
        assert row["original_returned"] is expected, row
        print(json.dumps(row, sort_keys=True))


if __name__ == "__main__":
    main()
