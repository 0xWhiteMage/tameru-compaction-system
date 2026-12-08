"""Snapshot the engine's import surface for strangler-move identity proofs.

For every flat module and package under ``src/tameru`` this records the set of
public names (no leading underscore) and private names (single leading
underscore) that ``dir()`` reports after import. A behaviour-neutral move PR
must leave the snapshot byte-identical: every name importable before the move
is importable after, from the same dotted path, and no names are added (the
shim contract forbids growing the surface).

Usage:

    python tools/snapshot_import_surface.py --out surface.json
    python tools/snapshot_import_surface.py --assert-identical tests/contract/import_surface.json

The snapshot covers module attribute identity for callables too: when a name
moves behind a shim, ``shim.f is pkg.f`` must hold — recorded as the fully
qualified ``__module__`` of each function/class so a wrapper object (which
would break identity) is visible as a changed owner.
"""
from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"


def discover() -> list[str]:
    """Every importable dotted module path under tameru, sorted."""
    pkg_root = SRC / "tameru"
    out = []
    for path in sorted(pkg_root.rglob("*.py")):
        rel = path.relative_to(pkg_root).with_suffix("")
        parts = list(rel.parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        dotted = ".".join(["tameru", *parts]) if parts else "tameru"
        out.append(dotted)
    return sorted(set(out))


def snapshot() -> dict:
    """Import every module and record its attribute surface."""
    sys.path.insert(0, str(SRC))
    surface: dict[str, dict] = {}
    problems: list[str] = []
    for dotted in discover():
        try:
            mod = importlib.import_module(dotted)
        except Exception as exc:  # import-time failure is snapshot-relevant
            problems.append(f"{dotted}: import failed: {exc}")
            continue
        public, private = [], []
        owners: dict[str, str] = {}
        for name in dir(mod):
            if name.startswith("__") and name.endswith("__"):
                continue  # dunder is Python's own surface, not the engine's
            obj = getattr(mod, name, None)
            if name.startswith("_"):
                private.append(name)
            else:
                public.append(name)
            owner = getattr(obj, "__module__", None)
            if isinstance(owner, str) and owner.startswith("tameru"):
                owners[name] = owner
        surface[dotted] = {
            "public": sorted(public),
            "private": sorted(private),
            "owners": dict(sorted(owners.items())),
        }
    result = {"modules": dict(sorted(surface.items()))}
    if problems:
        result["import_problems"] = problems
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=None)
    parser.add_argument("--assert-identical", default=None, metavar="BASELINE")
    args = parser.parse_args(argv)

    snap = snapshot()
    text = json.dumps(snap, indent=2, sort_keys=True) + "\n"

    if args.assert_identical:
        baseline = json.loads(Path(args.assert_identical).read_text(encoding="utf-8"))
        if baseline != snap:
            before_mods = baseline.get("modules", {})
            after_mods = snap.get("modules", {})
            diffs: list[str] = []
            for dotted in sorted(set(before_mods) | set(after_mods)):
                if before_mods.get(dotted) != after_mods.get(dotted):
                    diffs.append(dotted)
            print(f"import surface CHANGED in {len(diffs)} module(s):", file=sys.stderr)
            for dotted in diffs[:20]:
                b, a = before_mods.get(dotted, {}), after_mods.get(dotted, {})
                for key in ("public", "private"):
                    added = sorted(set(a.get(key, [])) - set(b.get(key, [])))
                    removed = sorted(set(b.get(key, [])) - set(a.get(key, [])))
                    for n in added:
                        print(f"  {dotted}: +{n} (added {key[:-1]})", file=sys.stderr)
                    for n in removed:
                        print(f"  {dotted}: -{n} (removed {key[:-1]})", file=sys.stderr)
                for name in sorted(set(b.get("owners", {})) | set(a.get("owners", {}))):
                    if b.get("owners", {}).get(name) != a.get("owners", {}).get(name):
                        print(f"  {dotted}.{name}: owner "
                              f"{b.get('owners', {}).get(name)!r} -> {a.get('owners', {}).get(name)!r}",
                              file=sys.stderr)
            return 1
        print(f"import surface identical ({len(snap['modules'])} modules)")
        return 0

    if args.out:
        Path(args.out).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.out} ({len(snap['modules'])} modules)")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
