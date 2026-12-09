#!/usr/bin/env python3
"""Lint the test traceability registry (tests/registry.json).

    python scripts/check_registry.py

Every row names a requirement or threat, the work package that owns it, its positive and
negative controls, and bindings to the tests, jobs or scripts that execute the control. This
lint enforces:

* schema: required fields present, enums valid, ids unique, ``schema`` id correct;
* ownership: ``owner`` is a work-package id (``WP-*``) — never a component, gate or contract id;
* repository qualifier: every binding declares the repository it belongs to;
* bindings are executed, not merely declared: a ``pytest`` binding must resolve to an existing
  test function in an existing file, a ``job`` binding to a job name in a workflow file, a
  ``script`` binding to an existing file;
* ``required`` rows must carry at least one binding;
* ``threat`` rows must carry an owner (an orphan threat blocks the lint) plus the security
  extras: severity, affected versions, false-positive rate, resource bounds, residual risk.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "tests" / "registry.json"
WORKFLOWS = ROOT / ".github" / "workflows"

SCHEMA_ID = "tameru.test-registry/1"
ID_RE = re.compile(r"^[A-Z][A-Z0-9_-]{1,40}$")
OWNER_RE = re.compile(r"^WP-[A-Z0-9][A-Z0-9-]{1,30}$")
NOT_AN_OWNER = re.compile(r"^(C\d+b?|NS-\d+|GR-\d+|PG-\d+|MG-\d+|FZ-\d+|RG-\d+|TCB-\d+|TSB-\d+|V\d+|ADR-\d+)$")
KINDS = {"requirement", "threat"}
FAIL_CLASSES = {"functional_fail_open", "security_fail_closed"}
HOST_PROFILES = {"host", "service", "any", "none"}
SECURITY_EXTRA_FIELDS = ("severity", "affected_versions", "false_positive_rate", "resource_bounds", "residual_risk")
REQUIRED_FIELDS = (
    "id", "kind", "repo", "owner", "summary", "positive_control", "negative_control",
    "expected_result", "fail_class", "host_profile", "required", "evidence",
    "failure_taxonomy",
)
PYTEST_REF = re.compile(r"^(?P<path>[^:]+?\.py)::(?P<test>[A-Za-z_][A-Za-z0-9_]*)$")


def _collectable_test(path: Path, test: str) -> bool:
    """True when pytest would collect ``test`` from ``path``: a top-level (or Test-class
    method) function whose name carries the test prefix. Helpers, nested functions and
    commented-out code never count as evidence."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError:
        return False
    if not test.startswith("test"):
        return False
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == test:
            return True
        if isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == test:
                    return True
    return False


def local_repo(root: Path) -> str | None:
    """The checkout's own 'owner/name', parsed from the origin remote; None when unknown."""
    proc = subprocess.run(
        ["git", "remote", "get-url", "origin"], cwd=root, capture_output=True, text=True
    )
    if proc.returncode != 0:
        return None
    m = re.search(r"[:/]([^/:]+/[^/]+?)(?:\.git)?$", proc.stdout.strip())
    return m.group(1) if m else None


def _binding_problems(
    binding: dict[str, Any], workflows_text: str, root: Path, local: str | None
) -> list[str]:
    problems: list[str] = []
    if not binding.get("repo"):
        problems.append("binding lacks a repository qualifier")
    kind = binding.get("kind")
    ref = binding.get("ref", "")
    foreign = local is not None and binding.get("repo") not in (None, "", local)
    if foreign and kind in ("pytest", "script", "job"):
        problems.append(
            f"binding names foreign repository {binding.get('repo')!r}: executable evidence "
            f"cannot be verified by this lint (checkout is {local!r}); cross-repository evidence "
            "belongs in the row's 'evidence' text"
        )
        return problems
    if kind == "pytest":
        m = PYTEST_REF.match(ref)
        if not m:
            problems.append(f"pytest binding {ref!r} is not '<path>::<test>'")
        elif not foreign:
            path = root / m.group("path")
            if not path.is_file():
                problems.append(f"pytest binding {ref!r}: file does not exist")
            elif not _collectable_test(path, m.group("test")):
                problems.append(
                    f"pytest binding {ref!r}: not a collectible pytest test in the file"
                )
    elif kind == "job":
        if not foreign and not re.search(rf"\n  {re.escape(ref)}:\s*\n", workflows_text):
            problems.append(f"job binding {ref!r}: not a job key in any workflow file")
    elif kind == "script":
        if not foreign and not (root / ref).is_file():
            problems.append(f"script binding {ref!r}: file does not exist")
    else:
        problems.append(f"binding kind {kind!r} unknown (expected pytest|job|script)")
    return problems


def lint_registry(registry: dict[str, Any], root: Path, local: str | None = None) -> list[str]:
    failures: list[str] = []
    if registry.get("schema") != SCHEMA_ID:
        failures.append(f"registry schema is {registry.get('schema')!r}, expected {SCHEMA_ID!r}")
    rows = registry.get("rows")
    if not isinstance(rows, list) or not rows:
        return failures + ["registry has no 'rows' list"]
    workflows_text = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted(root.glob(".github/workflows/*.yml"))
    )
    if local is None:
        local = local_repo(root)
    seen: set[str] = set()
    for i, row in enumerate(rows):
        label = row.get("id", f"row[{i}]")
        for field in REQUIRED_FIELDS:
            if field not in row:
                failures.append(f"{label}: missing field {field!r}")
        rid = row.get("id", "")
        if not ID_RE.match(str(rid)):
            failures.append(f"{label}: id {rid!r} is not a valid registry id")
        if rid in seen:
            failures.append(f"{label}: duplicate id")
        seen.add(rid)
        if row.get("kind") not in KINDS:
            failures.append(f"{label}: kind must be one of {sorted(KINDS)}")
        owner = str(row.get("owner", ""))
        if not OWNER_RE.match(owner):
            failures.append(f"{label}: owner {owner!r} is not a work-package id (WP-*)")
        elif NOT_AN_OWNER.match(owner):
            failures.append(f"{label}: owner {owner!r} names a component/gate/contract, not a work package")
        if row.get("kind") == "threat":
            if not owner:
                failures.append(f"{label}: orphan threat — every threat needs an owner")
            for field in SECURITY_EXTRA_FIELDS:
                if field not in row:
                    failures.append(f"{label}: threat row missing security field {field!r}")
        if row.get("fail_class") not in FAIL_CLASSES:
            failures.append(f"{label}: fail_class must be one of {sorted(FAIL_CLASSES)}")
        if row.get("host_profile") not in HOST_PROFILES:
            failures.append(f"{label}: host_profile must be one of {sorted(HOST_PROFILES)}")
        bindings = row.get("bindings", [])
        if row.get("required") is True and not bindings:
            failures.append(f"{label}: required row has no bindings to executed controls")
        for binding in bindings:
            for problem in _binding_problems(binding, workflows_text, root, local):
                failures.append(f"{label}: {problem}")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REGISTRY)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    registry = json.loads(args.registry.read_text(encoding="utf-8"))
    failures = lint_registry(registry, args.root)
    for line in failures:
        print(f"registry-lint: FAIL: {line}", file=sys.stderr)
    if failures:
        return 1
    print(f"registry-lint: {len(registry['rows'])} row(s) valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
