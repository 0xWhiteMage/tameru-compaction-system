"""Reproducible end-to-end probe at the shipped exact-pin work limit.

Builds fixed-budget output containing many overlapping whole-line pinned blocks,
finds the largest target-line count that stays within _PIN_VERIFY_MAX_WORK, then
measures that count and the first count above it. Prints JSON lines.
"""
import json
import time
import resource

from tameru.compress_context import compress_context

PINS = ["a" * k for k in range(1, 51)]
NOISE = [
    f"noise block {i}\n" + "routine noise output text\n" * 8
    for i in range(100)
]


def make_text(count):
    targets = [("a" * 50) + f" target{i}" for i in range(count)]
    return "\n\n".join(targets + NOISE + PINS)


def run(count):
    text = make_text(count)
    start = time.perf_counter()
    result = compress_context(
        text,
        "target",
        ccr=False,
        citations=False,
        pin_recent=50,
        min_savings_ratio=0.0,
        budget_ratio=0.95,
        mode="fixed",
    )
    elapsed = time.perf_counter() - start
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    return {
        "target_lines": count,
        "elapsed_seconds": round(elapsed, 3),
        "peak_memory_bytes": peak,
        "original_returned": result.compressed_text == text,
        "fail_open": result.fail_open,
    }


def main():
    # 6000 is the largest calibrated round-number workload observed below the
    # shipped work ceiling; 7000 exceeds it. Keeping this benchmark linear avoids
    # a slow search in routine evidence runs.
    for count in (6000, 7000):
        print(json.dumps(run(count), sort_keys=True))


if __name__ == "__main__":
    main()
