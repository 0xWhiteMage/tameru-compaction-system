#!/usr/bin/env python3
"""Dependency-DAG checker for the engine package layout.

    python scripts/check_dag.py                    # verify the tree against map + baseline
    python scripts/check_dag.py --write-baseline   # maintainer: record current violations
    python scripts/check_dag.py --report           # print the observed edge table

Reads every ``src/tameru/**/*.py`` with stdlib ``ast`` and records module->module import edges,
including **indirection**: function-level (lazy) imports, ``importlib.import_module``,
``__import__`` and ``sys.modules["tameru.x"]`` access — a lazy import counts as an edge exactly
like a top-level one. Edges are counted per imported name (``from m import a, b`` is two sites),
which is the per-symbol granularity a 1:1 relocation needs. Each module is assigned to a
component by ``scripts/dag_module_map.json`` (longest package-prefix match, then the
flat-module table).

The allowed-edge list in the map is the rule. An edge that is not allowed is a *violation*:
violations recorded in ``scripts/dag_baseline.json`` may exist but may only **shrink** (fewer
call sites), never grow; a new violating edge or extra call site fails the check. A move PR may
relocate a baseline entry 1:1 by adding the module rename to the baseline's ``"moved"`` map —
the renamed module must exist in the tree.

Other enforced rules:

* ``__init__.py`` files of packages under ``tameru/`` may not create edges outside their own
  subtree, except entries in the map's ``init_import_whitelist`` (the top-level
  ``tameru/__init__.py`` facade is exempt — re-exporting the surface is its job).
* No new flat modules under ``src/tameru/`` — a file must be in the map's ``modules`` table or
  the ``compat_shims`` list (compat shims may import any in-engine package; nothing inside a
  package may import a shim or the facade).
* Every package directory must contain ``__init__.py``.

Exit 0 = the DAG held (or only shrank). Exit 1 = a new edge, a grown call site, an unmapped
module, a shim leak, or a relocation that names a module not in the tree.
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "tameru"
MODULE_MAP = Path(__file__).resolve().parent / "dag_module_map.json"
BASELINE = Path(__file__).resolve().parent / "dag_baseline.json"

PACKAGE_ROOT = "tameru"


@dataclass(frozen=True)
class Edge:
    src: str  # dotted module path without the leading "tameru."
    dst: str
    line: int
    kind: str  # import | from | importlib | sys.modules


# ---------------------------------------------------------------- edge collection


def _relative_target(parts: list[str], level: int, module: str | None) -> str | None:
    """Resolve a relative import inside package ``parts`` to a dotted module path."""
    up = level - 1  # level 1 == current package
    if up > len(parts):
        return None
    anchor = parts[: len(parts) - up]
    base = ".".join(anchor)
    if module:
        return f"{base}.{module}" if base else module
    # "" is a valid resolution: the tameru root package itself. Only an
    # import reaching beyond the root is unresolvable (None above).
    return base


def collect_edges(path: Path, rel_parts: list[str], modules: dict[str, Path] | None = None) -> list[Edge]:
    """Import edges declared anywhere in one module (top-level or inside functions)."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    src = ".".join(rel_parts)
    edges: list[Edge] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == PACKAGE_ROOT:
                    tgt = "__init__"  # bare `import tameru` binds the facade itself
                else:
                    tgt = _module_of(alias.name)
                if tgt is not None and tgt != src:
                    edges.append(Edge(src, tgt, node.lineno, "import"))
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = _relative_target(rel_parts[:-1], node.level, node.module)
                if base is None:
                    continue
                if node.module:
                    for alias in node.names:
                        tgt = f"{base}.{alias.name}"
                        if tgt != src:
                            edges.append(Edge(src, tgt, node.lineno, "from"))
                else:
                    for alias in node.names:
                        tgt = f"{base}.{alias.name}" if base else alias.name
                        if tgt and tgt != src:
                            edges.append(Edge(src, tgt, node.lineno, "from"))
            elif node.module and node.module.split(".")[0] == PACKAGE_ROOT:
                rest = node.module.split(".", 1)[1] if "." in node.module else ""
                for alias in node.names:
                    if rest:
                        tgt = f"{rest}.{alias.name}"
                    elif modules is not None and (
                        alias.name in modules or f"{alias.name}.__init__" in modules
                    ):
                        tgt = alias.name  # `from tameru import <submodule or subpackage>`
                    else:
                        tgt = "__init__"  # a facade symbol: the facade is the dependency
                    if tgt != src:
                        edges.append(Edge(src, tgt, node.lineno, "from"))
        elif isinstance(node, ast.Call):
            func = node.func
            fname = func.attr if isinstance(func, ast.Attribute) else (
                func.id if isinstance(func, ast.Name) else ""
            )
            if (
                fname in ("import_module", "__import__")
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and node.args[0].value.startswith(f"{PACKAGE_ROOT}.")
            ):
                tgt = _strip_root(node.args[0].value)
                if tgt != src:
                    edges.append(Edge(src, tgt, node.lineno, "importlib"))
        elif isinstance(node, ast.Subscript):
            value = node.value
            if (
                isinstance(value, ast.Attribute)
                and value.attr == "modules"
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)
                and node.slice.value.startswith(f"{PACKAGE_ROOT}.")
            ):
                tgt = _strip_root(node.slice.value)
                if tgt != src:
                    edges.append(Edge(src, tgt, node.lineno, "sys.modules"))
    return edges


def _strip_root(dotted: str) -> str:
    return dotted.split(".", 1)[1] if dotted.startswith(f"{PACKAGE_ROOT}.") else dotted


def _module_of(dotted: str) -> str | None:
    return _strip_root(dotted) if dotted.split(".")[0] == PACKAGE_ROOT else None


# ------------------------------------------------------------- module -> component


def discover_modules(src: Path) -> tuple[dict[str, Path], list[str]]:
    """Return ({dotted-module: path}, problems). Keys omit the 'tameru.' root;
    package ``__init__.py`` files are keyed ``<pkg>.__init__``."""
    modules: dict[str, Path] = {}
    problems: list[str] = []
    if not src.is_dir():
        return modules, [f"engine package not found at {src}"]
    for path in sorted(src.rglob("*.py")):
        rel = path.relative_to(src).with_suffix("")
        parts = list(rel.parts)
        for depth in range(1, len(parts)):
            pkg_dir = src.joinpath(*parts[:depth])
            if not (pkg_dir / "__init__.py").is_file():
                problems.append(f"{path.relative_to(src)} lives in a package without __init__.py")
                break
        if parts[-1] == "__init__" and len(parts) > 1:
            modules[".".join(parts[:-1]) + ".__init__"] = path
        else:
            modules[".".join(parts)] = path
    return modules, problems


def component_of(module: str, spec: dict[str, Any]) -> str | None:
    if module in spec["compat_shims"]:
        return "compat"
    if module in spec["modules"]:
        return str(spec["modules"][module])
    pkg = module[: -len(".__init__")] if module.endswith(".__init__") else module
    best: tuple[int, str] | None = None
    for prefix, comp in spec["package_prefixes"].items():
        if pkg == prefix or pkg.startswith(prefix + ".") or pkg.startswith(prefix + "/"):
            if best is None or len(prefix) > best[0]:
                best = (len(prefix), comp)
    return str(best[1]) if best else None


# ------------------------------------------------------------- allowed-edge logic


def edge_allowed(src: str, dst_raw: str, dst_mod: str, spec: dict[str, Any]) -> bool:
    """dst_raw is the imported name as written; dst_mod is the resolvable module."""
    src_comp = component_of(src, spec)
    dst_comp = component_of(dst_mod, spec)
    if src_comp is None or dst_comp is None:
        return False  # unmapped modules are reported separately
    if src_comp in ("facade", "compat"):
        return dst_comp != "facade"
    if dst_comp in ("facade", "compat"):
        return False  # nothing inside a package may import a shim or the facade
    if src_comp == dst_comp:
        return True
    if dst_comp in spec["universal_imports"]:
        return True
    for rule in spec["allowed_edges"]:
        if rule["from"] != src_comp or rule["to"] != dst_comp:
            continue
        from_only = rule.get("only_from_module")
        if from_only and src != from_only and f"{PACKAGE_ROOT}.{src}" != from_only:
            continue
        to_only = rule.get("only_to_submodule")
        if to_only and dst_mod.split(".")[-1] != to_only:
            continue
        return True
    return False


def _canon(mod: str, modules: dict[str, Path]) -> str:
    """Reduce an imported dotted name to the longest existing module path."""
    cur = mod
    while cur and cur not in modules and "." in cur:
        cur = cur.rsplit(".", 1)[0]
    return cur


# --------------------------------------------------------------------- checking


def check(src: Path, spec: dict[str, Any], baseline: dict[str, Any]) -> tuple[list[str], list[str], dict[tuple[str, str], int]]:
    """Return (failures, notes, observed-violation site counts)."""
    failures: list[str] = []
    notes: list[str] = []
    modules, problems = discover_modules(src)
    failures.extend(problems)

    for name in sorted(modules):
        if name == "__init__":
            continue  # the top-level facade is always a flat file
        if "." not in name and name not in spec["modules"] and name not in spec["compat_shims"]:
            failures.append(
                f"new flat module {name!r}: list it in the module map or move it into a component package"
            )
        if component_of(name, spec) is None:
            failures.append(f"module {name!r} is not assigned to a component")

    moved: dict[str, str] = baseline.get("moved", {})
    for old, new in sorted(moved.items()):
        if new not in modules:
            failures.append(f"baseline relocation {old!r} -> {new!r}: {new!r} does not exist in the tree")

    def relocate(mod: str) -> str:
        seen = {mod}
        cur = mod
        while cur in moved and moved[cur] not in seen:
            cur = moved[cur]
            seen.add(cur)
        return cur

    baseline_sites: dict[tuple[str, str], int] = {}
    for entry in baseline.get("edges", []):
        key = (relocate(entry["from"]), relocate(entry["to"]))
        baseline_sites[key] = baseline_sites.get(key, 0) + entry["sites"]

    init_whitelist: dict[str, Any] = spec.get("init_import_whitelist", {})
    observed: dict[tuple[str, str], list[Edge]] = {}
    for name, path in sorted(modules.items()):
        for edge in collect_edges(path, name.split("."), modules):
            if component_of(edge.src, spec) is None:
                failures.append(f"{edge.src}: line {edge.line}: module is not assigned to a component")
                continue
            dst = _canon(edge.dst, modules)
            if dst not in modules and component_of(dst, spec) is None:
                continue  # import of a name with no tree module and no mapping (optional extras)
            if component_of(dst, spec) is None:
                failures.append(f"{edge.src}: line {edge.line}: target {dst!r} is not assigned to a component")
                continue
            if edge.src.endswith(".__init__") and component_of(edge.src, spec) != "facade":
                pkg = edge.src[: -len(".__init__")]
                if not (dst == pkg or dst.startswith(pkg + ".")) and dst not in init_whitelist.get(pkg, []):
                    failures.append(
                        f"{edge.src}: line {edge.line}: package __init__ imports {dst!r} outside its subtree"
                    )
                continue
            if edge_allowed(edge.src, edge.dst, dst, spec):
                continue
            observed.setdefault((edge.src, dst), []).append(edge)

    for key in sorted(set(baseline_sites) | set(observed)):
        have = len(observed.get(key, []))
        allowed = baseline_sites.get(key)
        if allowed is None:
            if have:
                failures.append(
                    f"new DAG violation: added edge {key[0]} -> {key[1]} "
                    f"({have} call site(s), lines {[e.line for e in observed[key]]})"
                )
            continue
        if have > allowed:
            failures.append(
                f"new DAG violation: edge {key[0]} -> {key[1]} grew: {have} call site(s) > baseline {allowed}"
            )
        elif have == allowed:
            notes.append(f"baselined edge {key[0]} -> {key[1]}: {have} call site(s) unchanged")
        elif have:
            notes.append(f"baselined edge {key[0]} -> {key[1]}: shrank {allowed} -> {have} (baseline may be regenerated)")
        else:
            notes.append(f"baselined edge {key[0]} -> {key[1]}: removed")
    return failures, notes, {k: len(v) for k, v in observed.items()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, default=SRC)
    parser.add_argument("--map", type=Path, default=MODULE_MAP, dest="map_file")
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    parser.add_argument("--write-baseline", action="store_true", help="record current violations (maintainer only)")
    parser.add_argument("--report", action="store_true", help="print the observed edge table")
    args = parser.parse_args(argv)

    spec = json.loads(args.map_file.read_text(encoding="utf-8"))

    if args.write_baseline:
        _, _, observed = check(args.src, spec, {"moved": {}, "edges": []})
        data = {
            "version": 1,
            "comment": "Recorded DAG violations, shrink-only. A move PR adds entries to 'moved' (old dotted module -> new dotted module) to relocate a baseline entry 1:1; the new module must exist in the tree.",
            "moved": {},
            "edges": [
                {"from": a, "to": b, "sites": n}
                for (a, b), n in sorted(observed.items())
            ],
        }
        args.baseline.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"dag-check: wrote {len(observed)} violation entr(ies) to {args.baseline}")
        return 0

    baseline: dict[str, Any] = (
        json.loads(args.baseline.read_text(encoding="utf-8"))
        if args.baseline.is_file()
        else {"moved": {}, "edges": []}
    )
    failures, notes, _ = check(args.src, spec, baseline)
    if args.report:
        for line in notes:
            print(f"dag-check: {line}")
    for line in failures:
        print(f"dag-check: FAIL: {line}", file=sys.stderr)
    if failures:
        return 1
    print(f"dag-check: DAG holds ({len(notes)} baselined edge(s) observed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
