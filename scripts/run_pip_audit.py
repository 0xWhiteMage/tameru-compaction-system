#!/usr/bin/env python3
"""Run ``pip-audit`` over the project's declared runtime dependencies.

    python scripts/run_pip_audit.py

Dependencies are read from ``pyproject.toml`` ``project.dependencies`` with stdlib ``tomllib``
(Python 3.11+; the CI leg pins a supported interpreter). The project is stdlib-only today, so
the audit is vacuous-clean until a dependency is added — at which point this gate starts
auditing it automatically. Optional extras are development-only and out of scope.

CI fails if pip-audit is not installed, so a missing toolchain never passes silently.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = ROOT / "pyproject.toml"


def runtime_dependencies(pyproject: Path) -> list[str]:
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    return list(data.get("project", {}).get("dependencies", []))


def main() -> int:
    deps = runtime_dependencies(PYPROJECT)
    if not deps:
        print("pip-audit: no runtime dependencies declared; audit is vacuous-clean")
        return 0
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fh:
        fh.write("\n".join(deps) + "\n")
        req = fh.name
    print(f"pip-audit: auditing {len(deps)} runtime dependenc(ies): {deps}")
    proc = subprocess.run([sys.executable, "-m", "pip_audit", "-r", req, "--strict"], cwd=ROOT)
    if proc.returncode != 0:
        print("pip-audit: FAIL", file=sys.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
