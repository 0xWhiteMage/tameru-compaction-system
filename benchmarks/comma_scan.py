#!/usr/bin/env python3
"""Controlled scaling benchmark for comma runs after scalar log tags.

Write the baseline and verify the candidate on the same runner and Python
runtime. Verification rejects mismatched runtimes, runner configurations or
repetition counts. Generated baseline files passed with ``--write`` or
``--verify-against`` are artifacts and do not count as source changes. With
``--allow-runner-mismatch``, runner differences produce standalone candidate
measurements instead of baseline verification.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tameru.structured_reports import _json_structured_suffix  # noqa: E402

SIZES = (100_000, 1_000_000)
REPS = 5
RATIO_CEILING = 30.0
RUNTIME_ENVIRONMENT_KEYS = ("python_implementation", "python_version", "machine")
RUNNER_ENVIRONMENT_KEYS = ("host", "platform", "cpu_count")
_SOURCE_REVISION_RE = re.compile(r"[0-9a-f]{40}")


def checkout_revision(ignored_paths: list[Path] | None = None) -> tuple[str | None, bool]:
    pathspecs = ["."]
    for path in ignored_paths or []:
        try:
            relative = path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            continue
        pathspecs.append(":(exclude,literal)" + relative)
    try:
        revision_run = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            check=True,
            text=True,
            timeout=10,
        )
        tracked_run = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=ROOT,
            capture_output=True,
            check=True,
            text=True,
            timeout=10,
        )
        untracked_run = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard", "--"] + pathspecs,
            cwd=ROOT,
            capture_output=True,
            check=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None, False
    return (revision_run.stdout.strip(),
            not tracked_run.stdout and not untracked_run.stdout)


def measure(commas: int) -> float:
    text = "[0x0001] [2024-01-02]" + "," * commas + " heartbeat"
    samples = []
    for _ in range(REPS):
        started = time.perf_counter()
        if _json_structured_suffix(text):
            raise AssertionError("comma-only scalar tag row must remain log-shaped")
        samples.append(time.perf_counter() - started)
    return statistics.median(samples)


def environment_mismatches(baseline: dict, result: dict, keys: tuple[str, ...]) -> list[str]:
    return [
        "%s (baseline=%r, candidate=%r)" % (key, baseline.get(key), result.get(key))
        for key in keys
        if baseline.get(key) != result.get(key)
    ]


def measurement_environment() -> dict:
    return {
        "cpu_count": os.cpu_count(),
        "host": platform.node() or "unknown",
        "machine": platform.machine(),
        "platform": platform.platform(),
        "python_implementation": platform.python_implementation(),
        "python_version": platform.python_version(),
    }


def run(source_revision: str | None = None) -> dict:
    measurements = {str(size): measure(size) for size in SIZES}
    ratio = measurements[str(SIZES[1])] / measurements[str(SIZES[0])]
    result = {
        "version": 2,
        "sizes": list(SIZES),
        "repetitions": REPS,
        "seconds": measurements,
        "large_to_small_ratio": ratio,
        "ratio_ceiling": RATIO_CEILING,
        "environment": measurement_environment(),
    }
    if source_revision is not None:
        result["source_revision"] = source_revision
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", type=Path)
    parser.add_argument("--verify-against", type=Path)
    parser.add_argument("--source-revision")
    parser.add_argument(
        "--allow-runner-mismatch",
        action="store_true",
        help="report standalone measurements when host, platform or CPU count differs",
    )
    args = parser.parse_args()
    if (args.source_revision is not None
            and _SOURCE_REVISION_RE.fullmatch(args.source_revision) is None):
        parser.error("--source-revision must be a full commit hash")
    if args.write and not args.source_revision:
        parser.error("--write requires --source-revision")
    if args.verify_against and not args.source_revision:
        parser.error("--verify-against requires --source-revision")
    if args.source_revision is not None:
        artifact_paths = [path for path in (args.write, args.verify_against)
                          if path is not None]
        checkout, clean_checkout = checkout_revision(artifact_paths)
        if checkout is None:
            print("comma scan requires a git checkout to identify the measured source",
                  file=sys.stderr)
            return 1
        if not clean_checkout:
            print("comma scan checkout is not clean; commit or remove working-tree changes",
                  file=sys.stderr)
            return 1
        if args.source_revision != checkout:
            print("supplied source revision does not match the checkout commit: "
                  "supplied=%s checkout=%s" % (args.source_revision, checkout),
                  file=sys.stderr)
            return 1
    result = run(args.source_revision)
    if args.write:
        args.write.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["large_to_small_ratio"] > RATIO_CEILING:
        print("comma scan scaling is worse than the linear-complexity ceiling", file=sys.stderr)
        return 1
    if args.verify_against:
        baseline = json.loads(args.verify_against.read_text())
        baseline_environment = baseline.get("environment")
        environment_keys = {
            "cpu_count", "host", "machine", "platform",
            "python_implementation", "python_version",
        }
        if (baseline.get("sizes") != list(SIZES) or baseline.get("version") != 2
                or not isinstance(baseline.get("source_revision"), str)
                or _SOURCE_REVISION_RE.fullmatch(baseline["source_revision"]) is None
                or not isinstance(baseline_environment, dict)
                or not environment_keys.issubset(baseline_environment)):
            print("comma scan baseline schema does not match", file=sys.stderr)
            return 1
        if baseline.get("repetitions") != REPS:
            print("comma scan baseline repetition count does not match", file=sys.stderr)
            return 1
        runtime_mismatches = environment_mismatches(
            baseline_environment, result["environment"], RUNTIME_ENVIRONMENT_KEYS)
        if runtime_mismatches:
            print("comma scan runtime does not match the baseline: "
                  + "; ".join(runtime_mismatches), file=sys.stderr)
            return 1
        runner_mismatches = environment_mismatches(
            baseline_environment, result["environment"], RUNNER_ENVIRONMENT_KEYS)
        if runner_mismatches:
            message = ("comma scan runner configuration does not match the baseline: "
                       + "; ".join(runner_mismatches))
            if not args.allow_runner_mismatch:
                print(message + "; measure the baseline and candidate under matched conditions",
                      file=sys.stderr)
                return 1
            print("warning: " + message, file=sys.stderr)
            print("baseline verification skipped; reporting standalone candidate measurements")
            return 0
        baseline_ratio = baseline["large_to_small_ratio"]
        allowed = min(RATIO_CEILING, baseline_ratio * 2.0)
        print("baseline large_to_small_ratio: %.3f" % baseline_ratio)
        if result["large_to_small_ratio"] > allowed:
            print("comma scan scaling regressed beyond the recorded baseline", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
