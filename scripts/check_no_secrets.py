#!/usr/bin/env python3
"""Scan the working tree and git history for committed secrets.

    python scripts/check_no_secrets.py                  # tree + full history (scheduled)
    python scripts/check_no_secrets.py --rev-range A..B # tree + commits in A..B (CI)
    python scripts/check_no_secrets.py --worktree-only  # tracked files at HEAD only
    python scripts/check_no_secrets.py --write-baseline # maintainer: record current literals

``--rev-range`` scans only the commits reachable from ``B`` but not ``A``. If either endpoint
is all zeros or cannot be resolved, the worktree is still scanned and the script exits
non-zero (fail closed) instead of passing or falling back to all history.

The pattern set is small and high-precision on purpose (complete PEM private-key blocks, cloud
and platform access tokens). A bare PEM header is only a search hint, not the baselined secret:
exemptions digest the complete key block, so two different key bodies cannot share one fixture
exemption. Test fixtures that deliberately contain *fake* credentials are recorded in
``scripts/secret_scan_baseline.json`` by the SHA-256 of the matched literal — the literal itself
is never printed to CI logs and the baseline records no plaintext.

Output is redacted: a finding prints ``<source>:<path>:<line> pattern=<id> sha256=<prefix>``
and never the matched text. A real finding is a security incident — stop and escalate; do not
publish details.

Requires ``git`` on PATH. History scanning needs a non-shallow checkout (``fetch-depth: 0``).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
BASELINE = Path(__file__).resolve().parent / "secret_scan_baseline.json"

PATTERNS: dict[str, str] = {
    "pem-private-key": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    "aws-access-key": r"AKIA[0-9A-Z]{16}",
    "github-token": r"(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})",
    "slack-token": r"xox[baprs]-[0-9A-Za-z-]{10,}",
    "openai-key": r"sk-[A-Za-z0-9]{20,}",
    "google-api-key": r"AIza[0-9A-Za-z_-]{35}",
}
_COMPILED = {name: re.compile(pat) for name, pat in PATTERNS.items()}
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----\r?\n.*?-----END \1-----",
    re.DOTALL,
)
_REV_CHUNK = 200


def literal_digest(literal: str) -> str:
    literal = literal.replace(chr(13) + chr(10), chr(10))
    return hashlib.sha256(literal.encode("utf-8")).hexdigest()


def scan_text(text: str) -> list[tuple[int, str, str]]:
    """Return (line, pattern_id, matched_literal) hits for a whole text blob."""
    hits: list[tuple[int, str, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for name, rx in _COMPILED.items():
            if name == "pem-private-key":
                continue
            for m in rx.finditer(line):
                hits.append((lineno, name, m.group(0)))
    for m in _PEM_BLOCK_RE.finditer(text):
        lineno = text.count(chr(10), 0, m.start()) + 1
        hits.append((lineno, "pem-private-key", m.group(0)))
    return sorted(hits)


def scan_line(line: str) -> list[tuple[str, str]]:
    """Return (pattern_id, matched_literal) hits for one line of text."""
    return [(name, literal) for _, name, literal in scan_text(line)]


def _pem_blocks(text: str) -> list[tuple[int, str]]:
    return [(lineno, literal) for lineno, name, literal in scan_text(text) if name == "pem-private-key"]


def _git(args: list[str], cwd: Path) -> str:
    proc = subprocess.run(
        ["git"] + args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if proc.returncode not in (0, 1):  # git grep exits 1 on no matches
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {proc.stderr.strip()[:300]}")
    return proc.stdout


def scan_worktree(root: Path) -> list[tuple[str, int, str, str]]:
    """Tracked files at HEAD: returns (path, lineno, pattern_id, literal)."""
    hits: list[tuple[str, int, str, str]] = []
    pem_scanned: set[str] = set()
    for name, pat in PATTERNS.items():
        out = _git(["grep", "-I", "-n", "-E", "-e", pat, "--", "."], root)
        for line in out.splitlines():
            path, num, content = line.split(":", 2)
            if name == "pem-private-key":
                if path in pem_scanned:
                    continue
                pem_scanned.add(path)
                blob = (root / path).read_bytes().decode("utf-8", errors="replace")
                for pem_lineno, literal in _pem_blocks(blob):
                    hits.append((path, pem_lineno, name, literal))
                continue
            for m in _COMPILED[name].finditer(content):
                hits.append((path, int(num), name, m.group(0)))
    return hits


def _scan_revs(root: Path, revs: list[str]) -> list[tuple[str, str, int, str, str]]:
    """Scan the given revisions: returns (rev, path, lineno, pattern_id, literal)."""
    hits: list[tuple[str, str, int, str, str]] = []
    pem_scanned: set[tuple[str, str]] = set()
    for name, pat in PATTERNS.items():
        for i in range(0, max(len(revs), 1), _REV_CHUNK):
            chunk = revs[i : i + _REV_CHUNK]
            if not chunk:
                break
            out = _git(["grep", "-I", "-n", "-E", "-e", pat] + chunk, root)
            for line in out.splitlines():
                rev, path, num, content = line.split(":", 3)
                if name == "pem-private-key":
                    if (rev, path) in pem_scanned:
                        continue
                    pem_scanned.add((rev, path))
                    blob = _git(["show", f"{rev}:{path}"], root)
                    for pem_lineno, literal in _pem_blocks(blob):
                        hits.append((rev[:12], path, pem_lineno, name, literal))
                    continue
                for m in _COMPILED[name].finditer(content):
                    hits.append((rev[:12], path, int(num), name, m.group(0)))
    return hits


def scan_history(root: Path) -> list[tuple[str, str, int, str, str]]:
    """All revs: returns (rev, path, lineno, pattern_id, literal)."""
    return _scan_revs(root, _git(["rev-list", "--all"], root).split())


def _resolvable_commit(root: Path, rev: str) -> bool:
    if not rev or rev.startswith("-") or set(rev) == {"0"}:
        return False
    try:
        out = _git(["rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"], root).strip()
    except RuntimeError:
        return False
    return bool(out)


def scan_range(root: Path, rev_range: str) -> list[tuple[str, str, int, str, str]] | None:
    """Scan only revisions in ``BASE..HEAD``; return None if the range cannot be resolved."""
    base, sep, head = rev_range.partition("..")
    if not sep or not base or not head or ".." in head:
        return None
    if not _resolvable_commit(root, base) or not _resolvable_commit(root, head):
        return None
    try:
        revs = _git(["rev-list", rev_range], root).split()
    except RuntimeError:
        return None
    return _scan_revs(root, revs)


def load_baseline(path: Path) -> set[tuple[str, str]]:
    if not path.is_file():
        return set()
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return {(e["pattern"], e["sha256"]) for e in data.get("allowed", [])}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    scan_mode = parser.add_mutually_exclusive_group()
    scan_mode.add_argument("--worktree-only", action="store_true", help="skip the history scan")
    scan_mode.add_argument(
        "--rev-range",
        metavar="BASE..HEAD",
        help="scan the worktree plus only commits in BASE..HEAD; fail closed if the range cannot be resolved",
    )
    parser.add_argument("--write-baseline", action="store_true", help="record current literals as allowed (maintainer only)")
    args = parser.parse_args(argv)

    tree_hits = scan_worktree(args.root)
    hist_hits: list[tuple[str, str, int, str, str]] = []
    range_unresolved = False
    if args.worktree_only:
        pass
    elif args.rev_range:
        ranged_hits = scan_range(args.root, args.rev_range)
        if ranged_hits is None:
            range_unresolved = True
        else:
            hist_hits = ranged_hits
    else:
        hist_hits = scan_history(args.root)
    seen_literals: set[tuple[str, str]] = set()
    findings: list[str] = []
    for path, num, pat, lit in tree_hits:
        seen_literals.add((pat, literal_digest(lit)))
        findings.append(f"worktree:{path}:{num} pattern={pat} sha256={literal_digest(lit)[:16]}")
    for rev, path, num, pat, lit in hist_hits:
        seen_literals.add((pat, literal_digest(lit)))
        findings.append(f"history:{rev}:{path}:{num} pattern={pat} sha256={literal_digest(lit)[:16]}")

    allowed_prefixes = {digest[:16] for _, digest in load_baseline(args.baseline)}
    bad = [f for f in findings if _digest_of(f) not in allowed_prefixes]
    if range_unresolved:
        for line in sorted(set(bad)):
            print(f"secret-scan: FAIL: {line}", file=sys.stderr)
        print(
            "secret-scan: FAIL: revision range could not be resolved; scanned the worktree only (fail closed).",
            file=sys.stderr,
        )
        return 1

    if args.write_baseline:
        data = {
            "version": 1,
            "comment": "SHA-256 digests of matched literals that are verified fakes (test fixtures). PEM exemptions digest the complete key block rather than a bare header. Generated with --write-baseline; entries are maintainer-approved only.",
            "allowed": [
                {"pattern": pat, "sha256": digest}
                for pat, digest in sorted(seen_literals)
            ],
        }
        args.baseline.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"secret-scan: wrote {len(seen_literals)} baseline entr(ies) to {args.baseline}")
        return 0

    for line in sorted(set(bad)):
        print(f"secret-scan: FAIL: {line}", file=sys.stderr)
    if bad:
        print("secret-scan: un-baselined matches found — a real hit is a security incident; escalate.", file=sys.stderr)
        return 1
    print(f"secret-scan: clean ({len(tree_hits)} tree + {len(hist_hits)} history baselined match(es))")
    return 0


def _digest_of(finding_line: str) -> str:
    """The redacted line carries only a 16-hex prefix; recompute is impossible, so parse it."""
    return finding_line.rsplit("sha256=", 1)[1]


if __name__ == "__main__":
    raise SystemExit(main())
