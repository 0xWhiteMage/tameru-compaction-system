#!/usr/bin/env python3
"""Controlled scaling benchmark for comma runs after scalar log tags."""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tameru.structured_reports import _json_structured_suffix  # noqa: E402

SIZES = (100_000, 1_000_000)
REPS = 5
RATIO_CEILING = 30.0


def measure(commas: int) -> float:
    text = "[0x0001] [2024-01-02]" + "," * commas + " heartbeat"
    samples = []
    for _ in range(REPS):
        started = time.perf_counter()
        if _json_structured_suffix(text):
            raise AssertionError("comma-only scalar tag row must remain log-shaped")
        samples.append(time.perf_counter() - started)
    return statistics.median(samples)


def run() -> dict:
    measurements = {str(size): measure(size) for size in SIZES}
    ratio = measurements[str(SIZES[1])] / measurements[str(SIZES[0])]
    return {
        "version": 1,
        "sizes": list(SIZES),
        "repetitions": REPS,
        "seconds": measurements,
        "large_to_small_ratio": ratio,
        "ratio_ceiling": RATIO_CEILING,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", type=Path)
    parser.add_argument("--verify-against", type=Path)
    args = parser.parse_args()
    result = run()
    if args.write:
        args.write.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["large_to_small_ratio"] > RATIO_CEILING:
        print("comma scan scaling is worse than the linear-complexity ceiling", file=sys.stderr)
        return 1
    if args.verify_against:
        baseline = json.loads(args.verify_against.read_text())
        if baseline.get("sizes") != list(SIZES) or baseline.get("version") != 1:
            print("comma scan baseline schema does not match", file=sys.stderr)
            return 1
        baseline_ratio = baseline["large_to_small_ratio"]
        allowed = min(RATIO_CEILING, baseline_ratio * 2.0)
        print("baseline large_to_small_ratio: %.3f" % baseline_ratio)
        if result["large_to_small_ratio"] > allowed:
            print("comma scan scaling regressed beyond the recorded baseline", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
