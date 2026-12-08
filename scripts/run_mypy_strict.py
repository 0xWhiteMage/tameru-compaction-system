#!/usr/bin/env python3
"""Run ``mypy --strict`` on every new engine package and the allow-listed checker scripts.

    python scripts/run_mypy_strict.py

Targets are:

* every package directory under ``src/tameru/`` (i.e. ``src/tameru/*/`` containing
  ``__init__.py``) — new code enters the tree as subpackages and must be strict-clean; and
* the files listed in ``scripts/mypy_strict_paths.txt`` (the CI checker scripts themselves).

If no targets exist yet the run is reported as vacuous and succeeds — the gate's purpose is to
keep *new* packages strict, not to force-typed the v1 flat modules (recorded debt is handled by
the ruff baseline). CI fails if mypy is not installed, so a missing toolchain can never pass
silently.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "tameru"
PATHS_FILE = Path(__file__).resolve().parent / "mypy_strict_paths.txt"


def collect_targets(src: Path, paths_file: Path) -> list[str]:
    targets: list[str] = []
    for init in sorted(src.glob("*/__init__.py")):
        targets.append(str(init.parent.relative_to(ROOT)))
    if paths_file.is_file():
        for line in paths_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, default=SRC)
    parser.add_argument("--paths-file", type=Path, default=PATHS_FILE)
    args = parser.parse_args(argv)

    targets = collect_targets(args.src, args.paths_file)
    if not targets:
        print("mypy-strict: no new packages or listed paths yet (vacuous)")
        return 0
    # follow_imports=silent scopes the strictness to the targets themselves:
    # legacy flat modules the packages still import are typechecked silently
    # and earn their strictness when the strangler moves them into a package.
    # Without it every legacy module would need full annotations before the
    # first package could exist — the inverse of the incremental migration.
    proc = subprocess.run(
        [sys.executable, "-m", "mypy", "--strict", "--follow-imports=silent"] + targets, cwd=ROOT
    )
    if proc.returncode != 0:
        print("mypy-strict: FAIL", file=sys.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
