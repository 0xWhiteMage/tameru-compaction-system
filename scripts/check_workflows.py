#!/usr/bin/env python3
"""Security lint for GitHub Actions workflow files.

    python scripts/check_workflows.py            # lint .github/workflows/*.yml

Enforced rules (deliberately text-based, no YAML dependency — a conservative scan):

1. Forbidden triggers: ``pull_request_target`` and ``workflow_run`` never appear as event
   triggers. Both run candidate-controlled context with elevated token/secrets access.
2. Permissions: every workflow must declare a ``permissions:`` block, and every grant must be
   ``read`` or ``none``. ``write``, ``admin`` and ``write-all`` grants fail unless explicitly
   recorded in ``scripts/workflow_allow.json`` (maintainer-approved exceptions).
3. Action pinning: every ``uses:`` must pin a full 40-hex commit SHA (``owner/repo@<sha>``) or be
   a local ``./`` path or a ``docker://`` image. Mutable tags and branch refs fail unless
   allow-listed.

Exceptions live in ``scripts/workflow_allow.json``::

    {
      "permissions": {"ci.yml": {"<job>": ["checks: read"]}},
      "unpinned_uses": {"ci.yml": ["owner/repo@why-not-sha"]}
    }
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
ALLOW = Path(__file__).resolve().parent / "workflow_allow.json"

FORBIDDEN_TRIGGERS = ("pull_request_target", "workflow_run")
SHA_PIN_RE = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
PERMISSION_RE = re.compile(r"^\s*([a-zA-Z-]+)\s*:\s*(read|write|admin|none)\s*$")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*(\S+)\s*$")


def strip_yaml_comment(line: str) -> str:
    """Remove a YAML comment while preserving # inside quoted scalars."""
    single = False
    double = False
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and double:
            escaped = True
            continue
        if ch == "'" and not double:
            single = not single
            continue
        if ch == '"' and not single:
            double = not double
            continue
        if ch == "#" and not single and not double and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
    return line.rstrip()


def _top_level_trigger_lines(lines: list[str]) -> list[str]:
    """Return the lines that declare event triggers inside the top-level ``on:`` block."""
    out: list[str] = []
    in_on = False
    for line in lines:
        # Strip comments first: ``on: # comment`` still opens the block,
        # a quoted ``"on":``/``'on':`` key counts, and a column-0 comment
        # must not end the block early and hide the triggers below it.
        line = strip_yaml_comment(line)
        if not in_on:
            m = re.match(r"^(?:\"on\"|'on'|on):\s*(.*)$", line)
            if m:
                inline = m.group(1).strip()
                if inline:
                    out.append(inline)
                else:
                    in_on = True
            continue
        if re.match(r"^\S", line):  # next top-level key ends the block
            break
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            out.append(stripped)
    return out


def lint_workflow(text: str, allow: dict[str, Any], filename: str = "<file>") -> list[str]:
    """Return lint findings for one workflow file's text."""
    findings: list[str] = []
    lines = text.splitlines()

    for trig in _top_level_trigger_lines(lines):
        for forbidden in FORBIDDEN_TRIGGERS:
            if re.search(rf"(?<![\w-]){forbidden}(?![\w-])", trig):
                findings.append(f"{filename}: forbidden trigger {forbidden!r} in on: block")

    perms_allow = allow.get("permissions", {}).get(filename, {})
    allowed_scopes = [s for scopes in perms_allow.values() for s in scopes]
    has_permissions = False
    for lineno, line in enumerate(lines, 1):
        line = strip_yaml_comment(line)
        m_scalar = re.match(r"^\s*permissions:\s*(\S.*?)\s*$", line)
        if m_scalar:
            has_permissions = True
            grant = m_scalar.group(1)
            if grant == "read-all" or re.fullmatch(r"\{\s*\}", grant):
                continue
            inline = re.fullmatch(r"\{(.*)\}", grant)
            if inline:
                for entry in (e.strip() for e in inline.group(1).split(",") if e.strip()):
                    em = re.fullmatch(r"([a-zA-Z-]+)\s*:\s*(\S+)", entry)
                    if not em:
                        findings.append(f"{filename}:{lineno}: unrecognized inline permission entry {entry!r}")
                        break
                    scope, level = em.groups()
                    if len(level) >= 2 and level[0] == level[-1] and level[0] in "'\"":
                        level = level[1:-1]
                    grant_text = f"{scope}: {level}"
                    if level in ("read", "none") or grant_text in allowed_scopes:
                        continue
                    findings.append(f"{filename}:{lineno}: permission grant {grant_text!r} is not read-level (allow-list: {perms_allow or 'none'})")
                    break
                continue
            findings.append(f"{filename}:{lineno}: scalar permissions grant {grant!r} is not 'read-all' or an inline map of read-level grants")
            continue
        if re.match(r"^\s*permissions:\s*$", line):
            has_permissions = True
            continue
        m = PERMISSION_RE.match(line)
        if not m:
            continue
        scope, level = m.groups()
        # only grant-looking lines inside a permissions block; a bare `key: read` elsewhere is
        # still harmless to flag, so treat matches conservatively but skip obvious non-permission
        # keys that are part of `with:`/`env:` values by requiring the level word
        if level in ("read", "none"):
            continue
        grant = f"{scope}: {level}"
        if grant in allowed_scopes:
            continue
        findings.append(f"{filename}:{lineno}: permission grant {grant!r} is not read-level (allow-list: {perms_allow or 'none'})")
    if not has_permissions:
        findings.append(f"{filename}: no top-level or job 'permissions:' block; every job must declare 'contents: read' or less")

    unpinned_allow = set(allow.get("unpinned_uses", {}).get(filename, []))
    for lineno, line in enumerate(lines, 1):
        m = USES_RE.match(strip_yaml_comment(line))
        if not m:
            continue
        ref = m.group(1)
        if len(ref) >= 2 and ref[0] == ref[-1] and ref[0] in "'\"":
            ref = ref[1:-1]
        if ref.startswith("./") or ref.startswith("docker://") or SHA_PIN_RE.match(ref) or ref in unpinned_allow:
            continue
        findings.append(f"{filename}:{lineno}: action {ref!r} is not pinned to a 40-hex commit SHA")
    return findings


def lint_tree(workflows: Path, allow: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    files = sorted(list(workflows.glob("*.yml")) + list(workflows.glob("*.yaml")))
    if not files:
        return [f"no workflow files under {workflows}"]
    for path in files:
        findings.extend(lint_workflow(path.read_text(encoding="utf-8"), allow, path.name))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workflows", type=Path, default=WORKFLOWS)
    parser.add_argument("--allow", type=Path, default=ALLOW)
    args = parser.parse_args(argv)
    allow: dict[str, Any] = {}
    if args.allow.is_file():
        allow = json.loads(args.allow.read_text(encoding="utf-8"))
    findings = lint_tree(args.workflows, allow)
    for line in findings:
        print(f"workflow-lint: FAIL: {line}", file=sys.stderr)
    if findings:
        return 1
    print(f"workflow-lint: {len(list(args.workflows.glob('*.yml')))} workflow(s) clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
