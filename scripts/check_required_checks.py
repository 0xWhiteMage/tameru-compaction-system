#!/usr/bin/env python3
"""Verify that every required CI job actually ran and passed.

    python scripts/check_required_checks.py --needs needs.json --checks check-runs.json --event pull_request

``needs.json`` is ``${{ toJson(needs) }}`` from the aggregator job; ``check-runs.json`` is the
output of ``gh api repos/<repo>/commits/<sha>/check-runs?per_page=100`` for the commit the
aggregator runs on; ``--event`` is ``github.event_name``.

A job that is skipped, cancelled or silently absent is *not* green. Two layers are checked:

1. ``needs`` results — a required job whose aggregate result is not ``success`` fails. A job may
   legitimately skip only on events it is not declared for (``scripts/ci_expected_checks.json``).
2. Check-run enumeration — every expected check name (including each matrix leg) must have a
   completed check run with conclusion ``success`` on the commit. This catches a matrix leg that
   was skipped or never scheduled, which ``needs.<job>.result`` cannot see. When ``run_id`` is
   given, only check runs belonging to that workflow run count: the commit-level endpoint also
   returns superseded runs cancelled by concurrency on the same SHA, and their conclusions must
   not fail (or satisfy) the current run's legs.

The expected job/check list is versioned data in ``scripts/ci_expected_checks.json``; adding a
required CI leg means adding it there too (the file is CODEOWNERS-protected).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

EXPECTED = Path(__file__).resolve().parent / "ci_expected_checks.json"

_BAD_CONCLUSIONS = {"failure", "cancelled", "timed_out", "startup_failure", "action_required", "stale"}


def evaluate(expected: dict[str, Any], needs: dict[str, Any], checks: dict[str, Any], event: str,
             run_id: str | None = None) -> list[str]:
    """Return a list of failure reasons; empty means the required surface is green.

    ``run_id`` binds the check-run enumeration to one workflow run: only runs whose
    ``html_url`` points at ``/actions/runs/<run_id>/`` are evidence. ``None`` keeps the
    unfiltered commit-wide view (tests and standalone use).
    """
    failures: list[str] = []
    jobs: dict[str, Any] = expected.get("jobs", {})

    for job_id in sorted(needs):
        if job_id not in jobs:
            failures.append(f"needs entry {job_id!r} is not registered in {EXPECTED.name}")
    for job_id, spec in sorted(jobs.items()):
        entry = needs.get(job_id)
        if entry is None:
            failures.append(f"expected job {job_id!r} has no needs result")
            continue
        result = entry.get("result")
        required = event in spec.get("events", [])
        if required and result != "success":
            failures.append(f"job {job_id!r} result is {result!r}, expected 'success'")
        elif not required and result not in ("success", "skipped"):
            failures.append(f"job {job_id!r} (not required on {event}) result is {result!r}")

    total = checks.get("total_count")
    runs = checks.get("check_runs", [])
    if not isinstance(runs, list):
        return failures + ["check-runs payload has no 'check_runs' list"]
    if total is not None and total > len(runs):
        failures.append(
            f"check-runs payload truncated: total_count {total} > {len(runs)} returned; "
            "cannot prove required legs ran"
        )
    if run_id is not None:
        marker = f"/actions/runs/{run_id}/"
        runs = [r for r in runs if marker in str(r.get("html_url", ""))]
    by_name: dict[str, list[dict[str, Any]]] = {}
    for run in runs:
        by_name.setdefault(run.get("name", ""), []).append(run)

    for job_id, spec in sorted(jobs.items()):
        if event not in spec.get("events", []):
            continue
        for name in spec.get("check_runs", []):
            found = by_name.get(name, [])
            if not found:
                failures.append(f"required check run {name!r} is missing on this commit")
                continue
            for run in found:
                conclusion = run.get("conclusion")
                if conclusion in _BAD_CONCLUSIONS:
                    failures.append(f"check run {name!r} concluded {conclusion!r}")
            if not any(r.get("conclusion") == "success" for r in found):
                failures.append(f"check run {name!r} has no 'success' conclusion")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--needs", type=Path, required=True, help="JSON of toJson(needs)")
    parser.add_argument("--checks", type=Path, required=True, help="gh api check-runs JSON for the commit")
    parser.add_argument("--event", required=True, help="github.event_name")
    parser.add_argument("--run-id", required=True,
                        help="github.run_id; only check runs of this workflow run count")
    parser.add_argument("--expected", type=Path, default=EXPECTED, help="expected-checks data file")
    args = parser.parse_args(argv)

    expected = json.loads(args.expected.read_text(encoding="utf-8"))
    needs = json.loads(args.needs.read_text(encoding="utf-8"))
    checks = json.loads(args.checks.read_text(encoding="utf-8"))
    failures = evaluate(expected, needs, checks, args.event, run_id=args.run_id)
    if failures:
        for line in failures:
            print(f"required-checks: FAIL: {line}", file=sys.stderr)
        return 1
    print(f"required-checks: all expected jobs and check runs green on event {args.event!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
