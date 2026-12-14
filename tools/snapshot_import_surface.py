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
        # Strangler-move semantics: the layered packages (foundation/, core/, and
        # their future siblings) are EXPECTED to grow as moves land — new modules
        # appear, package __init__ objects gain submodule attributes, and moved
        # symbols change their recorded owner to the layered module (that change
        # IS the per-shim identity proof: shim.f is pkg.f). The invariant under
        # test is the PRE-V2 FLAT surface: no name added or removed in any module
        # the baseline records outside the layered packages, and no owner change
        # whose destination is not a layered package.
        layered = ("tameru.foundation", "tameru.core", "tameru.formats", "tameru.analysis", "tameru.trust", "tameru.context_planner", "tameru.transcript", "tameru.protocol", "tameru.model", "tameru.verification", "tameru.observation", "tameru.evidence", "tameru.intent", "tameru.storage", "tameru.projection", "tameru.runtime", "tameru.api")

        def is_layered(dotted: str) -> bool:
            return any(dotted == pkg or dotted.startswith(pkg + ".") for pkg in layered)

        before_mods = baseline.get("modules", {})
        after_mods = snap.get("modules", {})

        # A layered root that exists in the frozen flat baseline keeps its
        # name-set contract: the flat module's surface must survive the
        # package conversion. Only strict descendants (new modules), owner
        # moves, and roots absent from the baseline are exempt as growth.
        def exempt(dotted: str) -> bool:
            return is_layered(dotted) and not (dotted in layered and dotted in before_mods)

        # Names a layered root gains purely by exposing a new descendant
        # module are layered growth, not surface additions.
        def descendant_attrs(dotted: str) -> set[str]:
            prefix = dotted + "."
            return {
                m[len(prefix):].split(".", 1)[0]
                for m in after_mods
                if m.startswith(prefix)
            }

        viol: list[str] = []
        for dotted in sorted(set(before_mods) | set(after_mods)):
            if exempt(dotted):
                continue  # layered growth is the exercise itself
            if dotted not in before_mods:
                viol.append(f"{dotted}: new module outside the layered packages")
                continue
            if dotted not in after_mods:
                viol.append(f"{dotted}: module missing")
                continue
            b, a = before_mods[dotted], after_mods[dotted]
            allowed_added = descendant_attrs(dotted) if dotted in layered else set()
            for key in ("public", "private"):
                added = sorted(set(a.get(key, [])) - set(b.get(key, [])))
                removed = sorted(set(b.get(key, [])) - set(a.get(key, [])))
                for n in added:
                    if n in allowed_added:
                        continue
                    viol.append(f"{dotted}: +{n} (added {key[:-1]} in flat surface)")
                for n in removed:
                    viol.append(f"{dotted}: -{n} (removed {key[:-1]} from flat surface)")
            for name in sorted(set(b.get("owners", {})) | set(a.get("owners", {}))):
                bo = b.get("owners", {}).get(name)
                ao = a.get("owners", {}).get(name)
                if bo != ao and not (ao and is_layered(ao)):
                    viol.append(f"{dotted}.{name}: owner {bo!r} -> {ao!r} (not a layered relocation)")
        if viol:
            print(f"import surface VIOLATED ({len(viol)}):", file=sys.stderr)
            for v in viol[:30]:
                print(f"  {v}", file=sys.stderr)
            return 1
        grown = sorted(d for d in set(after_mods) - set(before_mods) if is_layered(d))
        note = f", +{len(grown)} layered module(s)" if grown else ""
        print(f"import surface holds ({len(after_mods)} modules{note})")
        return 0

    if args.out:
        Path(args.out).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.out} ({len(snap['modules'])} modules)")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
