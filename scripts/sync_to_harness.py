#!/usr/bin/env python3
"""Sync vendored Tameru modules into a harness plugin directory.

Vendored integrations (the Hermes plugin repo's `hermes_tameru_plugin/tameru/`,
Pi/OpenCode extensions, etc.) track this repo by copying the export set of
`src/tameru` wholesale. This script makes that a single command:

    python scripts/sync_to_harness.py <target_plugin_dir> [--manifest plugin.yaml]

Ownership contract:
  * Upstream (this repo) owns every exported file: all `*.py` except the root
    `__init__.py`/`__main__.py`, all `*.json` package data (nested included),
    plus the repository `LICENSE` and `NOTICE`. The export set is defined by
    `scripts/vendor_manifest.py`; `--profile host-embedded|full` selects which
    approved export profile is synced (default `full`).
  * The harness owns its registration glue (the vendored dir's `__init__.py`,
    engine class, hook entry point) and its manifest (`plugin.yaml`,
    package.json, ...). This script never touches those — except for stamping
    the `Tameru X.Y.Z` engine reference in `description` when --manifest is
    given. The harness owns its own `version:`; it is bumped by the harness's
    release process.
  * `VENDORED.json` is written by this script: a `tameru.vendor-manifest/1`
    record of the exact commit, version, protocol, profile, provenance label
    and per-file digests that were synced. `scripts/vendor_manifest.py verify`
    checks a vendored tree against it strictly.

Stale files: a `.py` file in the target that is not in the export set is
removed (any depth), and so is any file the previous `VENDORED.json` recorded
that is no longer exported — that is how removed `.json` data and notices go
away. A `.json`/other file that was never vendored is left alone: the harness
may own data files in the same directory.

Denylist: if the engine version, provenance label or commit being synced is on
`scripts/vendor_denylist.json`, the sync refuses outright — a recalled engine
is never vendored.

It refuses to run if the target dir does not already exist (create the
harness-owned files first), copies all upstream modules, then verifies the
result byte-compiles.

--manifest paths are resolved relative to the TARGET directory, not the current
directory (absolute paths are used as given). With the manifest next to a
vendored subpackage, e.g. `hermes_tameru_plugin/plugin.yaml` for the target
`hermes_tameru_plugin/tameru`, pass `--manifest ../plugin.yaml`:

    python scripts/sync_to_harness.py hermes_tameru_plugin/tameru --manifest ../plugin.yaml

--check is a read-only drift check for CI. It reports what a sync would change
(modules whose content differs, upstream modules missing from the target, stale
vendored modules a sync would remove, a missing or stale `VENDORED.json`,
manifest description stamps that would change, manifest files that cannot be
found) and exits 1 with that list if anything differs, 0 if the target is in
sync. It never writes anything.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src" / "tameru"

# Files the harness owns inside the vendored directory itself.
# Root-level only: a nested ``sub/__main__.py`` is upstream-owned package code.
_HOST_OWNED = {"__init__.py", "__main__.py", "VENDORED.json"}


def _load_vendor_manifest():
    spec = importlib.util.spec_from_file_location(
        "vendor_manifest", Path(__file__).with_name("vendor_manifest.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vm = _load_vendor_manifest()


def _attribution_problems() -> list[str]:
    """Dirty or untracked exportable state that would misattribute the sync.

    The sync copies working-tree bytes but stamps VENDORED.json with the HEAD
    commit, so anything uncommitted in the export scopes makes the recorded
    provenance a lie. Mirrors the generation-side invariant in
    scripts/vendor_manifest.py.
    """
    if not (REPO_ROOT / ".git").exists():
        return []
    dirty = vm.export_dirty_lines(REPO_ROOT)
    if dirty is None:
        return ["git status failed inside the checkout; cannot verify the export tree is clean"]
    return dirty


def _upstream_version() -> str:
    return vm.engine_version(REPO_ROOT) or "0.0.0"


def _stamped(text: str, version: str) -> str:
    return re.sub(r"Tameru \d+\.\d+\.\d+", f"Tameru {version}", text)


def _stamp_manifest(manifest: Path, version: str, *, write: bool = True) -> bool:
    """Update the 'Tameru X.Y.Z' engine reference in `description:`. Returns True if changed.

    With ``write=False`` nothing is written; the return value says whether a
    write would have changed the file.
    """
    if not manifest.is_file():
        return False
    text = manifest.read_text(encoding="utf-8")
    out = _stamped(text, version)
    if out != text:
        if write:
            manifest.write_text(out, encoding="utf-8")
        return True
    return False


def _read_lf(path: Path) -> bytes:
    # Normalize to LF so vendored files match git blobs regardless of the
    # platform checkout's line-ending convention.
    return path.read_bytes().replace(b"\r\n", b"\n")


def _wanted(profile: str, stamp_only: bool) -> dict[str, Path]:
    """Relative POSIX path -> upstream source for the export set."""
    if stamp_only:
        return {}
    return vm.upstream_files(SRC, REPO_ROOT, profile)


def _prev_vendored(target: Path) -> set[str]:
    """Paths the last sync recorded in VENDORED.json (engine-owned entries)."""
    sidecar = target / "VENDORED.json"
    if not sidecar.is_file():
        return set()
    try:
        manifest = json.loads(sidecar.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return set()
    return {
        e["path"] for e in manifest.get("files", [])
        if isinstance(e, dict) and e.get("owner", "engine") == "engine"
        and isinstance(e.get("path"), str)
    }


def _stale(target: Path, wanted: dict[str, Path], prev: set[str]) -> list[str]:
    """Vendored files in the target that are no longer upstream-owned.

    Any `.py` not in the export set is stale at any depth; other suffixes
    (`.json`, notices) go stale only when the previous VENDORED.json recorded
    them — a never-vendored data file may belong to the harness.
    """
    out: list[str] = []
    for p in sorted(target.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        if "__pycache__" in p.parts:
            continue
        rel = p.relative_to(target).as_posix()
        if rel in wanted or rel in _HOST_OWNED:
            continue
        if p.suffix == ".py" or rel in prev:
            out.append(rel)
    return out


def _expected_vendored_json(profile: str) -> str:
    """The VENDORED.json this sync would write (deterministic for the commit)."""
    commit = vm.head_commit(REPO_ROOT) or ""
    manifest = vm.build_manifest(
        SRC, REPO_ROOT, profile=profile,
        commit=commit,
        version=_upstream_version(),
        protocol_version=vm.protocol_version(REPO_ROOT) or "",
        provenance_label=vm.describe_provenance(REPO_ROOT) or "",
        denylist=vm.load_denylist(vm.DENYLIST_PATH),
    )
    return vm.manifest_text(manifest)


def _denylisted_engine() -> str | None:
    engine = {
        "version": _upstream_version(),
        "provenance_label": vm.describe_provenance(REPO_ROOT) or "",
        "commit": vm.head_commit(REPO_ROOT) or "",
    }
    return vm.denylist_hit(engine, vm.load_denylist(vm.DENYLIST_PATH))


def _manifest_paths(target: Path, entries: list[str] | None) -> list[Path]:
    manifests: list[Path] = []
    for entry in entries or []:
        manifests.extend(target / m.strip() for m in entry.split(",") if m.strip())
    return manifests


def _check(target: Path, entries: list[str] | None, stamp_only: bool,
           profile: str) -> int:
    """Read-only drift check. Prints a list of differences, returns 0 or 1."""
    attribution = _attribution_problems()
    if attribution:
        print("error: refusing to check from an unclean export tree; commit or remove "
              "uncommitted export-relevant state first:", file=sys.stderr)
        for line in attribution[:10]:
            print(f"  {line}", file=sys.stderr)
        return 2
    version = _upstream_version()
    problems: list[str] = []
    wanted = _wanted(profile, stamp_only)
    prev = set() if stamp_only else _prev_vendored(target)
    for rel, src in wanted.items():
        dst = target / rel
        if not dst.is_file():
            problems.append(f"missing:  {rel} (upstream file absent from target)")
        elif _read_lf(dst) != _read_lf(src):
            problems.append(f"differs:  {rel} (content differs from upstream)")
    if not stamp_only:
        # stamp-only means glue-only: no modules are copied, so nothing can be stale.
        for rel in _stale(target, wanted, prev):
            problems.append(f"stale:    {rel} (no longer upstream; a sync would remove it)")
    if not stamp_only:
        sidecar = target / "VENDORED.json"
        expected = _expected_vendored_json(profile)
        if not sidecar.is_file():
            problems.append("vendored-json: VENDORED.json missing "
                            "(a sync would record the vendored provenance)")
        elif sidecar.read_text(encoding="utf-8") != expected:
            problems.append("vendored-json: VENDORED.json differs from what this "
                            "engine's sync would write")
    for manifest in _manifest_paths(target, entries):
        if not manifest.is_file():
            problems.append(
                f"manifest: {manifest} not found "
                "(--manifest is resolved relative to the target dir)"
            )
        elif _stamp_manifest(manifest, version, write=False):
            problems.append(f"manifest: {manifest} would be re-stamped to {version}")
    if problems:
        print(f"tameru {version} -> {target}: OUT OF SYNC")
        for line in problems:
            print(f"  {line}")
        print("run without --check to apply")
        return 1
    print(f"tameru {version} -> {target}: in sync")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("target", help="vendored plugin directory (must exist)")
    p.add_argument(
        "--manifest",
        default=None,
        help=(
            "manifest file(s) to version-stamp, comma-separated or repeated. "
            "Resolved relative to the TARGET dir, not the cwd "
            "(e.g. --manifest ../plugin.yaml)"
        ),
        action="append",
    )
    p.add_argument(
        "--profile",
        choices=vm.PROFILES,
        default="full",
        help="approved export profile to sync (default: full)",
    )
    p.add_argument("--dry-run", action="store_true")
    p.add_argument(
        "--stamp-only",
        action="store_true",
        help="glue-only target: stamp the manifest's engine reference, copy no modules",
    )
    p.add_argument(
        "--check",
        action="store_true",
        help=(
            "read-only drift check: list what a sync would change (differing, "
            "missing and stale modules, VENDORED.json, manifest stamps) and "
            "exit 1 if anything differs, else 0. Never writes"
        ),
    )
    args = p.parse_args(argv)

    target = Path(args.target)
    if not target.is_dir():
        print(f"error: target dir does not exist: {target}", file=sys.stderr)
        print("create it plus the harness-owned __init__.py/manifest first", file=sys.stderr)
        return 2

    if args.check:
        return _check(target, args.manifest, args.stamp_only, args.profile)

    if not args.stamp_only:
        hit = _denylisted_engine()
        if hit:
            print(f"error: refusing to sync a denylisted engine: {hit}", file=sys.stderr)
            return 2
        attribution = _attribution_problems()
        if attribution:
            print("error: refusing to sync from an unclean export tree; the vendored "
                  "provenance would misattribute uncommitted bytes to the HEAD commit. "
                  "Commit or remove export-relevant state first:", file=sys.stderr)
            for line in attribution[:10]:
                print(f"  {line}", file=sys.stderr)
            return 2

    version = _upstream_version()
    wanted = _wanted(args.profile, args.stamp_only)
    prev = set() if args.stamp_only else _prev_vendored(target)
    changed = []
    for rel, src in wanted.items():
        dst = target / rel
        payload = _read_lf(src)
        if dst.is_file() and _read_lf(dst) == payload:
            continue
        changed.append(rel)
        if not args.dry_run:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(payload)

    # Remove stale vendored files that no longer exist upstream. Stamp-only
    # syncs copy no modules, so nothing can be stale and no pruning happens.
    stale = [] if args.stamp_only else _stale(target, wanted, prev)
    for rel in stale:
        if not args.dry_run:
            (target / rel).unlink()
    if not args.dry_run and stale:
        # Drop directories left empty by stale removal, deepest first.
        for d in sorted((d for d in target.rglob("*") if d.is_dir()),
                        key=lambda d: len(d.parts), reverse=True):
            if not any(d.iterdir()):
                d.rmdir()

    manifests = _manifest_paths(target, args.manifest)
    for m in manifests:
        if not m.is_file():
            print(
                f"warning: manifest not found: {m} "
                "(--manifest is resolved relative to the target dir)",
                file=sys.stderr,
            )
    stamped = [
        m.name
        for m in manifests
        if _stamp_manifest(m, version, write=not args.dry_run)
    ]

    if not args.dry_run:
        # Byte-compile check: catches a truncated or corrupt copy. The built-in
        # compile() leaves no __pycache__ behind in the vendored tree.
        for rel in wanted:
            if rel.endswith(".py"):
                compile(_read_lf(target / rel), str(target / rel), "exec")
        if not args.stamp_only:
            (target / "VENDORED.json").write_text(
                _expected_vendored_json(args.profile), encoding="utf-8", newline="\n")

    prefix = "[dry-run] " if args.dry_run else ""
    print(f"{prefix}tameru {version} -> {target} (profile {args.profile})")
    print(f"  updated: {changed or 'none'}")
    print(f"  removed: {stale or 'none'}")
    if manifests:
        print(f"  manifests stamped: {stamped or 'none'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
