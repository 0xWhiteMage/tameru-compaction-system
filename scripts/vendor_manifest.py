#!/usr/bin/env python3
"""Generate and verify ``tameru.vendor-manifest/1`` export records.

A vendor manifest records exactly which upstream files a harness-side copy of
the engine must contain: every entry is keyed by its POSIX relative path and
carries the SHA-256 and byte size of its **LF-normalised** exported content
(line endings are always LF in a vendored copy, so digests compare equal across
platform checkouts). The manifest also records the engine commit, version,
protocol and export profile it was generated from, plus the set of host-owned
files (``__init__.py`` and ``VENDORED.json``) that live in the vendored
directory but are not part of digest parity.

Usage:

    python scripts/vendor_manifest.py generate [--profile host-embedded|full]
        [--commit SHA] [--provenance LABEL] [--module-map FILE] [-o FILE]

    python scripts/vendor_manifest.py verify <vendored_dir>
        [--manifest FILE] [--denylist FILE]

    python scripts/vendor_manifest.py check-version [--tag vX.Y.Z]

``generate`` walks ``src/tameru`` recursively (every ``.py`` except the root
``__init__.py``/``__main__.py``, every ``.json``, plus the repository ``LICENSE``
and ``NOTICE``) and emits a deterministic manifest: same inputs, same bytes, on
any platform. Commit and provenance default to ``git rev-parse HEAD`` and
``git describe --tags --long`` when run inside a checkout; pass them explicitly
for reproducible output without git.

``verify`` is the strict parity check: it validates the manifest itself, then
reports missing files, content mismatches, unexpected (extra) files, symlinks,
path-traversal entries, duplicate or case-colliding paths, a recomputed-digest
mismatch, and a vendored version that appears on the recall denylist.

``check-version`` is the single-version-authority check: ``__version__`` in
``src/tameru/__init__.py``, ``ENGINE_VERSION`` in ``compress_context.py`` and the
``[project]`` version in ``pyproject.toml`` must agree, and a release tag must
round-trip through the PEP 440 mapping (``1.10.0`` <-> ``v1.10.0``,
``2.0.0a1`` <-> ``v2.0.0-alpha.1``).

The recall denylist lives in ``scripts/vendor_denylist.json`` next to this
script. A denylisted version may never be vendored: generation stamps the
current denylist into the manifest, ``sync_to_harness.py`` refuses to sync a
denylisted engine, and ``verify`` fails a vendored copy whose recorded version,
provenance label or commit is on the list.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src" / "tameru"
DENYLIST_PATH = REPO_ROOT / "scripts" / "vendor_denylist.json"

SCHEMA_ID = "tameru.vendor-manifest/1"
REPOSITORY = "0xWhiteMage/tameru-compaction-system"

PROFILES = ("host-embedded", "full")
# Files that ship in the "full" profile but not in the minimal host-embedded
# copy. semantic.py only matters with the optional `semantic` extra, which no
# embedded host may require.
_HOST_EMBEDDED_EXCLUDE = frozenset({"semantic.py"})

# Upstream files that are never vendored: the harness writes its own root
# __init__.py (registration glue) and __main__.py.
_ROOT_SKIP = {"__init__.py", "__main__.py"}
# Non-.py package data read at run time (presets, prices, calibration, loss
# profiles) plus anything else vendored alongside the modules.
_DATA_SUFFIXES = {".json"}
# Licence/notice files from the repository root that travel with the bundle.
_REPO_FILES = ("LICENSE", "NOTICE")
# Host-owned names recorded in the manifest outside digest parity.
HOST_OWNED = ("__init__.py", "VENDORED.json")

_PATH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_VERSION_RE = re.compile(
    r"^(\d+)\.(\d+)\.(\d+)"
    r"(?:(a|b|rc)(\d+))?(?:\.post(\d+))?(?:\.dev(\d+))?$"
)
_DESCRIBE_RE = re.compile(r"^(.*)-(\d+)-g([0-9a-f]+)$")
_PRERELEASE_NAMES = {"a": "alpha", "b": "beta", "rc": "rc"}


# ---------------------------------------------------------------- inventory

def _lf_bytes(path: Path) -> bytes:
    """Exported bytes: LF-normalised so they compare equal across checkouts."""
    return path.read_bytes().replace(b"\r\n", b"\n")


def upstream_files(src_root: Path = SRC, repo_root: Path = REPO_ROOT,
                   profile: str = "full") -> dict[str, Path]:
    """Relative POSIX path -> source file for every upstream-owned vendored file.

    The root ``__init__.py``/``__main__.py`` are harness-owned and skipped;
    nested package ``__init__.py`` files are upstream-owned and included.
    """
    if profile not in PROFILES:
        raise ValueError(f"unknown export profile {profile!r}: expected one of {PROFILES}")
    if not src_root.is_dir():
        raise ValueError(f"source tree not found: {src_root}")
    files: dict[str, Path] = {}
    for path in sorted(src_root.rglob("*")):
        if not path.is_file():
            continue
        if path.is_symlink():
            raise ValueError(f"refusing to export symlinked source: {path}")
        rel = path.relative_to(src_root).as_posix()
        if any(part.startswith(".") or part == "__pycache__"
               for part in path.relative_to(src_root).parts):
            continue
        if path.suffix == ".py":
            if "/" not in rel and rel in _ROOT_SKIP:
                continue
        elif path.suffix not in _DATA_SUFFIXES:
            continue
        if profile == "host-embedded" and rel in _HOST_EMBEDDED_EXCLUDE:
            continue
        files[rel] = path
    for name in _REPO_FILES:
        p = repo_root / name
        if p.is_file():
            files.setdefault(name, p)
    lowered: dict[str, str] = {}
    for rel in files:
        key = rel.casefold()
        if key in lowered:
            raise ValueError(
                f"case-colliding export paths: {lowered[key]!r} and {rel!r}"
            )
        lowered[key] = rel
    return dict(sorted(files.items()))


# ------------------------------------------------------------------ manifest

def file_entry(path: Path, rel: str) -> dict:
    payload = _lf_bytes(path)
    return {
        "path": rel,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size": len(payload),
        "owner": "engine",
    }


def canonical_digest(entries: list[dict]) -> str:
    """SHA-256 of the canonical JSON file inventory (engine-owned entries only).

    Host-owned entries and the ``manifest_digest`` field itself are excluded:
    the digest covers exactly the bytes a vendored copy must reproduce.
    """
    inventory = [
        {"path": e["path"], "sha256": e["sha256"], "size": e["size"]}
        for e in entries
        if e.get("owner", "engine") == "engine"
    ]
    canon = json.dumps(inventory, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


def manifest_text(manifest: dict) -> str:
    """Deterministic serialisation: sorted keys, 2-space indent, LF, final \\n."""
    return json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def load_denylist(path: Path = DENYLIST_PATH) -> list[dict]:
    """Recall entries [{kind, value, reason}]; an absent file means no recalls."""
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("entries", []) if isinstance(data, dict) else data
    out = []
    for e in entries or []:
        if isinstance(e, dict) and "value" in e:
            out.append({"kind": e.get("kind", "version"),
                        "value": str(e["value"]),
                        "reason": str(e.get("reason", ""))})
    return out


def denylist_hit(engine: dict, denylist: list[dict]) -> str | None:
    """Reason string if the engine's version/provenance/commit is recalled."""
    fields = {
        "version": str(engine.get("version", "")),
        "provenance_label": str(engine.get("provenance_label", "")),
        "commit": str(engine.get("commit", "")),
    }
    for entry in denylist:
        kind = entry.get("kind", "version")
        value = entry.get("value", "")
        if kind in fields and fields[kind] == value:
            return entry.get("reason") or f"{kind} {value!r} is denylisted"
    return None


def build_manifest(src_root: Path = SRC, repo_root: Path = REPO_ROOT, *,
                   profile: str = "full", commit: str, version: str,
                   protocol_version: str, provenance_label: str = "",
                   module_map: dict | None = None,
                   denylist: list[dict] | None = None,
                   exceptions: list[dict] | None = None) -> dict:
    files = [file_entry(p, rel) for rel, p in
             upstream_files(src_root, repo_root, profile).items()]
    files += [{"path": name, "owner": "host"} for name in HOST_OWNED]
    files.sort(key=lambda e: e["path"].casefold())
    manifest = {
        "schema": SCHEMA_ID,
        "engine": {
            "repository": REPOSITORY,
            "commit": commit,
            "version": version,
            "protocol_version": str(protocol_version),
            "export_profile": profile,
            "provenance_label": provenance_label,
            "manifest_digest": canonical_digest(files),
        },
        "files": files,
        "exceptions": list(exceptions or []),
        "denylisted": list(denylist or []),
    }
    if module_map is not None:
        manifest["module_map"] = module_map
    return manifest


# --------------------------------------------------------------- validation

def _path_ok(rel: object) -> bool:
    return isinstance(rel, str) and bool(_PATH_RE.match(rel)) and ".." not in rel.split("/")


def validate_manifest(manifest) -> list[str]:
    """Structural problems with a manifest (untrusted input). [] means clean."""
    problems: list[str] = []
    if not isinstance(manifest, dict):
        return ["manifest: not a JSON object"]
    if manifest.get("schema") != SCHEMA_ID:
        problems.append(f"manifest: schema is {manifest.get('schema')!r}, expected {SCHEMA_ID!r}")
    engine = manifest.get("engine")
    if not isinstance(engine, dict):
        problems.append("manifest: missing engine object")
    else:
        for key in ("repository", "commit", "version", "protocol_version",
                    "export_profile", "provenance_label", "manifest_digest"):
            if not isinstance(engine.get(key), str):
                problems.append(f"manifest: engine.{key} missing or not a string")
        commit = engine.get("commit")
        if isinstance(commit, str) and not _COMMIT_RE.match(commit):
            problems.append(f"manifest: engine.commit is not a 40-char hex sha: {commit!r}")
        digest = engine.get("manifest_digest")
        if isinstance(digest, str) and not _SHA256_RE.match(digest):
            problems.append(f"manifest: engine.manifest_digest is not a sha256: {digest!r}")
        profile = engine.get("export_profile")
        if isinstance(profile, str) and profile not in PROFILES:
            problems.append(f"manifest: unknown export_profile {profile!r}")
    files = manifest.get("files")
    if not isinstance(files, list):
        problems.append("manifest: missing files array")
        files = []
    seen: dict[str, int] = {}
    folded: dict[str, str] = {}
    for i, entry in enumerate(files):
        if not isinstance(entry, dict):
            problems.append(f"manifest: files[{i}] is not an object")
            continue
        rel = entry.get("path")
        if not _path_ok(rel):
            problems.append(f"manifest: files[{i}] has an unsafe or missing path: {rel!r}")
            continue
        if rel in seen:
            problems.append(f"manifest: duplicate path {rel!r}")
        seen[rel] = i
        key = rel.casefold()
        if key in folded and folded[key] != rel:
            problems.append(f"manifest: case-colliding paths {folded[key]!r} and {rel!r}")
        folded[key] = rel
        owner = entry.get("owner", "engine")
        if owner not in ("engine", "host"):
            problems.append(f"manifest: files[{i}] bad owner {owner!r}")
        if owner == "engine":
            if not _SHA256_RE.match(str(entry.get("sha256", ""))):
                problems.append(f"manifest: {rel}: missing/invalid sha256")
            if not (isinstance(entry.get("size"), int) and entry["size"] >= 0):
                problems.append(f"manifest: {rel}: missing/invalid size")
    exceptions = manifest.get("exceptions")
    if exceptions is not None and not isinstance(exceptions, list):
        problems.append("manifest: exceptions is not an array")
        exceptions = []
    for i, exc in enumerate(exceptions or []):
        if not isinstance(exc, dict) or not _path_ok(exc.get("path")):
            problems.append(f"manifest: exceptions[{i}] has an unsafe or missing path")
            continue
        for field in ("reason", "approved_by"):
            if not (isinstance(exc.get(field), str) and exc[field].strip()):
                problems.append(f"manifest: exceptions[{i}] missing non-empty {field!r}")
    denylisted = manifest.get("denylisted")
    if denylisted is not None and not isinstance(denylisted, list):
        problems.append("manifest: denylisted is not an array")
        denylisted = []
    for i, ent in enumerate(denylisted or []):
        kinds = ("version", "provenance_label", "commit")
        if not isinstance(ent, dict) or ent.get("kind") not in kinds \
                or not isinstance(ent.get("value"), str):
            problems.append(f"manifest: denylisted[{i}] is malformed")
    if "module_map" in manifest and not isinstance(manifest["module_map"], dict):
        problems.append("manifest: module_map is not an object")
    return problems


# -------------------------------------------------------------- verification

def _inside(target: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(target.resolve())
        return True
    except ValueError:
        return False


def verify_tree(target: Path, manifest, *,
                denylist: list[dict] | None = None) -> list[str]:
    """Strict parity of a vendored directory against a manifest.

    Reports missing files — including recorded host-owned files, which must
    exist as regular non-symlink files even though their contents stay out of
    digest parity — content drift, unexpected files, symlinks and a doctored
    manifest digest. ``__pycache__`` subtrees and ``*.pyc`` files are runtime
    artifacts, not vendored content, and are ignored.
    """
    target = Path(target)
    problems = validate_manifest(manifest)
    if problems:
        # Structural validation gates everything else: canonical_digest indexes
        # entry fields directly, so a malformed manifest must report its
        # validation problems rather than crash the verifier.
        return problems
    engine = manifest.get("engine") if isinstance(manifest, dict) else {}
    if isinstance(engine, dict) and isinstance(engine.get("manifest_digest"), str):
        listed = [e for e in (manifest.get("files") or []) if isinstance(e, dict)]
        actual = canonical_digest(listed)
        if _SHA256_RE.match(engine["manifest_digest"]) and actual != engine["manifest_digest"]:
            problems.append(
                "manifest: manifest_digest does not match the file inventory "
                "(manifest was doctored or generated inconsistently)"
            )
    hit = denylist_hit(engine if isinstance(engine, dict) else {}, denylist or [])
    if hit:
        problems.append(f"denylisted: {hit}")
    if problems:
        return problems
    if not target.is_dir():
        return [f"target: directory does not exist: {target}"]

    listed_paths = set()
    for entry in manifest.get("files", []):
        rel = entry["path"]
        listed_paths.add(rel)
        owner = entry.get("owner", "engine")
        p = target / rel
        if not _inside(target, p):
            problems.append(f"unsafe:    {rel} resolves outside the target")
            continue
        if p.is_symlink():
            problems.append(f"symlink:   {rel} is a symlink; vendored files are regular files")
            continue
        if not p.is_file():
            problems.append(f"missing:   {rel} (manifest file absent from target)")
            continue
        if owner != "engine":
            continue  # host-owned: presence proven above; contents stay out of parity
        payload = _lf_bytes(p)
        if len(payload) != entry["size"] or \
                hashlib.sha256(payload).hexdigest() != entry["sha256"]:
            problems.append(f"differs:   {rel} (content differs from the manifest)")
    allowed_extra = {e["path"] for e in manifest.get("exceptions") or [] if isinstance(e, dict)}
    for p in sorted(target.rglob("*")):
        if p.is_symlink():
            problems.append(f"symlink:   {p.relative_to(target).as_posix()} is an unexpected symlink")
            continue
        if not p.is_file():
            continue
        rel = p.relative_to(target).as_posix()
        if "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        if rel not in listed_paths and rel not in allowed_extra:
            problems.append(f"extra:     {rel} (not in the manifest; host-owned files need an exceptions entry)")
    return problems


# --------------------------------------------------------- version authority

def _regex_field(path: Path, name: str) -> str | None:
    # Accepts quoted strings and bare numbers (PROTOCOL_VERSION = 3).
    m = re.search(rf'^{name}\s*=\s*(?:"([^"]+)"|(\d+))', path.read_text(encoding="utf-8"), re.M)
    if not m:
        return None
    return m.group(1) if m.group(1) is not None else m.group(2)


def _pyproject_version(repo_root: Path) -> str | None:
    """The ``[project]`` table's own ``version`` key — never a later table's.

    TOML strings may be single- or double-quoted; a regex that scans past the
    table boundary or only accepts one quote style misreads the document, so
    parse properly when a TOML parser is importable and otherwise fall back to
    a table-scoped scan that stops at the next table header.
    """
    text = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    try:
        try:
            import tomllib  # Python 3.11+
        except ImportError:
            import tomli as tomllib  # type: ignore[no-redef]
        data = tomllib.loads(text)
        version = data.get("project", {}).get("version")
        return version if isinstance(version, str) else None
    except ImportError:
        pass
    except Exception:
        return None  # a TOML parse error means the version cannot be read
    scope = re.search(r"(?ms)^\[project\][ \t]*$(.*?)(?=^\[|\Z)", text)
    if not scope:
        return None
    m = re.search(r"""(?m)^version\s*=\s*("[^"]+"|'[^']+')""", scope.group(1))
    if not m:
        return None
    return m.group(1)[1:-1]


def version_sources(repo_root: Path = REPO_ROOT) -> dict[str, str | None]:
    """The three places the engine version is stated. They must all agree.

    The strangler decomposition moved ``ENGINE_VERSION`` into
    ``foundation/version.py``; ``compress_context`` re-exports it there, so no
    assignment remains to parse. Read the canonical location when it exists
    and the legacy flat location otherwise."""
    foundation = repo_root / "src/tameru/foundation/version.py"
    if foundation.is_file():
        engine = _regex_field(foundation, "ENGINE_VERSION")
        engine_label = "foundation/version ENGINE_VERSION"
    else:
        engine = _regex_field(repo_root / "src/tameru/compress_context.py", "ENGINE_VERSION")
        engine_label = "compress_context ENGINE_VERSION"
    return {
        "__init__.py __version__": _regex_field(repo_root / "src/tameru/__init__.py", "__version__"),
        engine_label: engine,
        "pyproject [project] version": _pyproject_version(repo_root),
    }


def version_to_tag(version: str) -> str:
    """PEP 440 -> release tag: ``2.0.0a1`` -> ``v2.0.0-alpha.1``."""
    m = _VERSION_RE.match(version)
    if not m:
        raise ValueError(f"not a PEP 440 version this mapping covers: {version!r}")
    major, minor, patch, pre, pre_n, post_n, dev_n = m.groups()
    tag = f"v{major}.{minor}.{patch}"
    if pre:
        tag += f"-{_PRERELEASE_NAMES[pre]}.{pre_n}"
    if post_n is not None:
        tag += f"-post.{post_n}"
    if dev_n is not None:
        tag += f"-dev.{dev_n}"
    return tag


def tag_to_version(tag: str) -> str:
    """Release tag -> PEP 440: ``v2.0.0-alpha.1`` -> ``2.0.0a1``."""
    m = re.match(
        r"^v(\d+)\.(\d+)\.(\d+)"
        r"(?:-(alpha|beta|rc)\.(\d+))?(?:-post\.(\d+))?(?:-dev\.(\d+))?$",
        tag,
    )
    if not m:
        raise ValueError(f"not a release tag this mapping covers: {tag!r}")
    major, minor, patch, pre, pre_n, post_n, dev_n = m.groups()
    version = f"{major}.{minor}.{patch}"
    if pre:
        version += {"alpha": "a", "beta": "b", "rc": "rc"}[pre] + pre_n
    if post_n is not None:
        version += f".post{post_n}"
    if dev_n is not None:
        version += f".dev{dev_n}"
    return version


def check_version_authority(repo_root: Path = REPO_ROOT) -> list[str]:
    sources = version_sources(repo_root)
    problems = [f"version: could not read {name}" for name, v in sources.items() if not v]
    values = {v for v in sources.values() if v}
    if len(values) > 1:
        detail = ", ".join(f"{n}={v}" for n, v in sources.items())
        problems.append(f"version: sources disagree: {detail}")
    else:
        for v in values:
            try:
                if tag_to_version(version_to_tag(v)) != v:
                    problems.append(f"version: tag round-trip fails for {v!r}")
            except ValueError as exc:
                problems.append(f"version: {exc}")
    return problems


# ------------------------------------------------------------------------ git

def _git(repo_root: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip() or None


def head_commit(repo_root: Path = REPO_ROOT) -> str | None:
    return _git(repo_root, "rev-parse", "HEAD")


def resolve_commit(repo_root: Path, value: str) -> str | None:
    """Full 40-hex commit id for any revision expression, or None if unknown."""
    return _git(repo_root, "rev-parse", "--verify", f"{value}^{{commit}}")


def _git_lines(repo_root: Path, *args: str) -> list[str] | None:
    """stdout lines of a git call; [] for empty output, None on failure.

    Unlike :func:`_git` this distinguishes 'ran clean with no output' from
    'could not run', which the dirty-tree invariant depends on.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    return [line for line in out.stdout.splitlines() if line.strip()]


# Paths whose state decides whether working-tree bytes can be attributed to a
# commit: the export tree itself, the travelling repository files, the version
# metadata that lands in the manifest header, and the generation inputs whose
# bytes shape the output — this generator and the recall list it embeds.
# ``.gitignore`` is included because it defines which files the ignored-input
# check below can see.
_EXPORT_DIRTY_SCOPES = (
    "src/tameru", "LICENSE", "NOTICE", "pyproject.toml", ".gitignore",
    "scripts/vendor_manifest.py", "scripts/vendor_denylist.json",
)


def export_dirty_lines(repo_root: Path,
                       scopes: list[str] | tuple[str, ...] | None = None) -> list[str] | None:
    """git status lines inside the generation scopes; None when git cannot answer."""
    return _git_lines(repo_root, "status", "--porcelain", "--untracked-files=all",
                      "--", *(scopes if scopes is not None else _EXPORT_DIRTY_SCOPES))


def export_ignored_lines(repo_root: Path,
                         scopes: list[str] | tuple[str, ...] | None = None) -> list[str] | None:
    """Ignored untracked files inside the generation scopes.

    ``git status`` never reports ignored paths, but ``upstream_files`` walks the
    working tree with ``rglob`` and would happily hash an ignored exportable
    file — the unreproducible-attribution gap the cleanliness proof exists to
    close. Returns repo-relative paths, or None when git cannot answer.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z", "--others", "--ignored",
             "--exclude-standard", "--",
             *(scopes if scopes is not None else _EXPORT_DIRTY_SCOPES)],
            capture_output=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    # ``-z`` emits raw NUL-separated paths: ``core.quotePath`` quoting of
    # non-ASCII names never applies, so ``os.fsdecode`` restores the real
    # repo-relative spelling the working-tree walk will see.
    return [os.fsdecode(part) for part in out.stdout.split(b"\0") if part.strip()]


def _ignored_affects_generation(repo_rel: str) -> bool:
    """Whether an ignored untracked path can change generated manifest bytes.

    Under ``src/tameru`` only exportable suffixes matter (``.py``/``.json``
    outside dot-directories and ``__pycache__``); the root ``__init__.py`` is
    generation-affecting through the version read even though it is not
    exported, so every ``.py``/``.json`` candidate is treated as affecting.
    Every other scope is a single file that always affects output.
    """
    parts = repo_rel.split("/")
    if len(parts) > 2 and parts[0] == "src" and parts[1] == "tameru":
        if any(part.startswith(".") or part == "__pycache__" for part in parts[2:]):
            return False
        return Path(repo_rel).suffix in (".py", ".json")
    return True


def _in_repo_scopes(repo_root: Path, *paths: Path | None) -> list[str]:
    """Repo-relative POSIX paths for caller-supplied inputs inside the checkout.

    Inputs outside the repository (``--src`` trees, external denylist or
    module-map files) are declared non-git inputs, like ``--commit`` labels:
    their bytes are the caller's responsibility, not the commit's.
    """
    root = repo_root.resolve()
    out: list[str] = []
    for path in paths:
        if path is None:
            continue
        try:
            rel = path.resolve().relative_to(root).as_posix()
        except (OSError, ValueError):
            continue
        if rel not in out:
            out.append(rel)
    return out


def describe_provenance(repo_root: Path = REPO_ROOT) -> str | None:
    """``v1.10.0-763-g79addb9`` -> ``1.10.0+763.g79addb9``; None without git/tags."""
    desc = _git(repo_root, "describe", "--tags", "--long")
    if not desc:
        return None
    m = _DESCRIBE_RE.match(desc)
    if not m:
        return None
    tag, distance, sha = m.groups()
    try:
        version = tag_to_version(tag)
    except ValueError:
        version = tag.lstrip("v")
    return f"{version}+{distance}.g{sha}"


def protocol_version(repo_root: Path = REPO_ROOT) -> str | None:
    schema = repo_root / "src/tameru/protocol/schema.py"
    path = schema if schema.is_file() else repo_root / "src/tameru/protocol.py"
    return _regex_field(path, "PROTOCOL_VERSION")


def engine_version(repo_root: Path = REPO_ROOT) -> str | None:
    return _regex_field(repo_root / "src/tameru/__init__.py", "__version__")


# ------------------------------------------------------------------------ cli

def _cmd_generate(args) -> int:
    repo_root = Path(args.repo_root)
    src_root = Path(args.src) if args.src else repo_root / "src" / "tameru"
    commit = args.commit or head_commit(repo_root)
    if not commit:
        print("error: no --commit given and git rev-parse HEAD failed "
              "(not a checkout?); pass --commit explicitly", file=sys.stderr)
        return 2
    if args.commit and args.src is None and (repo_root / ".git").exists():
        # An abbreviated sha in the manifest would fail downstream validation;
        # pin the exact commit the revision names. With --src the input is
        # declared non-git and the commit is a label, not an attribution.
        resolved = resolve_commit(repo_root, args.commit)
        if resolved is None:
            print(f"error: --commit {args.commit!r} does not resolve to a commit in this repository",
                  file=sys.stderr)
            return 2
        commit = resolved
    if not _COMMIT_RE.match(commit):
        print(f"error: commit {commit!r} is not a full 40-char lowercase hex sha; "
              "pass a revision that resolves inside a checkout", file=sys.stderr)
        return 2
    if args.src is None and (repo_root / ".git").exists():
        # Working-tree bytes are hashed, so they must be exactly what the
        # recorded commit contains: same commit, no uncommitted or untracked
        # exportable state.
        head = head_commit(repo_root)
        if head and head != commit:
            print(f"error: the manifest would attribute working-tree content to {commit[:12]} "
                  f"but HEAD is {head[:12]}; check out the target commit first "
                  "or pass --src for non-git input", file=sys.stderr)
            return 2
        explicit_scopes = set(_in_repo_scopes(
            repo_root, Path(args.denylist),
            Path(args.module_map) if args.module_map else None))
        scopes = list(_EXPORT_DIRTY_SCOPES) + [
            s for s in explicit_scopes if s not in _EXPORT_DIRTY_SCOPES]
        dirty = export_dirty_lines(repo_root, scopes)
        if dirty is None:
            print("error: git status failed inside the checkout; cannot verify the "
                  "export tree is clean", file=sys.stderr)
            return 2
        if dirty:
            print("error: export-relevant paths have uncommitted or untracked state; "
                  "commit or remove them before generating a manifest:",
                  file=sys.stderr)
            for line in dirty[:10]:
                print(f"  {line}", file=sys.stderr)
            return 2
        ignored = export_ignored_lines(repo_root, scopes)
        if ignored is None:
            print("error: git ls-files failed inside the checkout; cannot verify "
                  "ignored generation inputs", file=sys.stderr)
            return 2
        # An explicitly named input is generation-affecting by declaration:
        # even an ignored path the suffix rules would wave through (a dot
        # directory under ``src/tameru``) must refuse, because its bytes are
        # stamped into the manifest.
        affecting = [line for line in ignored
                     if line in explicit_scopes or _ignored_affects_generation(line)]
        if affecting:
            print("error: ignored files that can change the manifest are present; "
                  "track or remove them before generating:", file=sys.stderr)
            for line in affecting[:10]:
                print(f"  {line}", file=sys.stderr)
            return 2
    provenance = args.provenance
    if provenance is None:
        provenance = describe_provenance(repo_root) or ""
    version = engine_version(repo_root)
    protocol = protocol_version(repo_root)
    if not version or not protocol:
        print("error: could not read engine/protocol version from the source tree",
              file=sys.stderr)
        return 2
    module_map = None
    if args.module_map:
        module_map = json.loads(Path(args.module_map).read_text(encoding="utf-8"))
        if not isinstance(module_map, dict):
            print("error: --module-map must be a JSON object", file=sys.stderr)
            return 2
    try:
        manifest = build_manifest(
            src_root, repo_root, profile=args.profile, commit=commit,
            version=version, protocol_version=protocol,
            provenance_label=provenance,
            module_map=module_map,
            denylist=load_denylist(Path(args.denylist)),
        )
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    hit = denylist_hit(manifest["engine"], manifest["denylisted"])
    if hit:
        print(f"error: refusing to generate a manifest for a denylisted engine: {hit}",
              file=sys.stderr)
        return 2
    invalid = validate_manifest(manifest)
    if invalid:
        print("error: generated manifest fails its own validation; refusing to write it:",
              file=sys.stderr)
        for line in invalid:
            print(f"  {line}", file=sys.stderr)
        return 2
    text = manifest_text(manifest)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.output} ({len(manifest['files'])} file entries, "
              f"profile {args.profile}, digest {manifest['engine']['manifest_digest'][:16]}...)")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_verify(args) -> int:
    target = Path(args.target)
    manifest_path = Path(args.manifest) if args.manifest else target / "VENDORED.json"
    if not manifest_path.is_file():
        print(f"error: manifest not found: {manifest_path}", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"error: manifest is not valid JSON: {exc}", file=sys.stderr)
        return 2
    problems = verify_tree(target, manifest,
                           denylist=load_denylist(Path(args.denylist)))
    if problems:
        print(f"{target}: OUT OF SYNC ({len(problems)} problem(s))")
        for line in problems:
            print(f"  {line}")
        return 1
    print(f"{target}: verified against {manifest_path.name}")
    return 0


def _cmd_check_version(args) -> int:
    problems = check_version_authority(Path(args.repo_root))
    if args.tag:
        try:
            if tag_to_version(args.tag) != version_sources(Path(args.repo_root))["__init__.py __version__"]:
                problems.append(f"version: tag {args.tag} does not map to the engine version")
        except ValueError as exc:
            problems.append(f"version: {exc}")
    if problems:
        for line in problems:
            print(f"  {line}")
        return 1
    sources = version_sources(Path(args.repo_root))
    print(f"version {next(iter(sources.values()))} agrees across __init__.py, "
          f"compress_context and pyproject; tag {version_to_tag(next(iter(sources.values())))}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="emit a deterministic vendor manifest")
    g.add_argument("--profile", choices=PROFILES, default="full")
    g.add_argument("--commit", default=None, help="engine commit sha; default: git rev-parse HEAD")
    g.add_argument("--provenance", default=None,
                   help="provenance label like 1.10.0+763.g79addb9; default: git describe --tags --long")
    g.add_argument("--module-map", default=None, help="JSON file with the versioned module->component map to embed")
    g.add_argument("--denylist", default=str(DENYLIST_PATH))
    g.add_argument("--repo-root", default=str(REPO_ROOT))
    g.add_argument("--src", default=None, help="override the source package dir (tests)")
    g.add_argument("-o", "--output", default=None, help="write here instead of stdout")
    g.set_defaults(func=_cmd_generate)

    v = sub.add_parser("verify", help="strictly verify a vendored directory")
    v.add_argument("target", help="vendored directory")
    v.add_argument("--manifest", default=None, help="default: <target>/VENDORED.json")
    v.add_argument("--denylist", default=str(DENYLIST_PATH))
    v.set_defaults(func=_cmd_verify)

    c = sub.add_parser("check-version", help="single-version-authority and tag round-trip check")
    c.add_argument("--repo-root", default=str(REPO_ROOT))
    c.add_argument("--tag", default=None, help="also verify this tag maps to the engine version")
    c.set_defaults(func=_cmd_check_version)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
