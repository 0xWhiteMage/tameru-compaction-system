"""The pre-push hook refuses pushes of backup/* branches.

Local backup refs hold pre-rewrite history that must never reach the remote.
The hook is exercised by feeding it the same stdin lines git passes it:
``<local ref> <local sha> <remote ref> <remote sha>``.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parents[1] / "scripts" / "git-hooks" / "pre-push"
SHA = "1" * 40
ZERO = "0" * 40

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None, reason="needs a POSIX shell to run the hook"
)


def run_hook(stdin: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sh", str(HOOK)],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_blocks_creating_a_backup_branch_on_the_remote():
    result = run_hook(f"refs/heads/backup/pre-squash {SHA} refs/heads/backup/pre-squash {ZERO}\n")
    assert result.returncode == 1
    assert "backup" in result.stderr


def test_blocks_pushing_a_backup_branch_under_another_name():
    # The history is sensitive regardless of the name it is pushed to.
    result = run_hook(f"refs/heads/backup/pre-squash {SHA} refs/heads/main {SHA}\n")
    assert result.returncode == 1


def test_blocks_updating_an_existing_backup_branch():
    result = run_hook(f"refs/heads/backup/x {SHA} refs/heads/backup/x {SHA}\n")
    assert result.returncode == 1


def test_allows_ordinary_branches():
    result = run_hook(f"refs/heads/fix/thing {SHA} refs/heads/fix/thing {ZERO}\n")
    assert result.returncode == 0


def test_allows_deleting_a_remote_backup_branch():
    # An all-zero local sha means the remote ref is being deleted, which is
    # the one backup/* operation we want to permit.
    result = run_hook(f"(delete) {ZERO} refs/heads/backup/x {SHA}\n")
    assert result.returncode == 0


def test_pre_push_hook_enforces_lf_endings_under_autocrlf():
    repo_root = HOOK.parents[2]
    attr = subprocess.run(
        ["git", "check-attr", "eol", "scripts/git-hooks/pre-push"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert attr.stdout.strip().endswith(": lf"), attr.stdout
    raw = HOOK.read_bytes()
    assert b"\r\n" not in raw
    syntax = subprocess.run(["sh", "-n", str(HOOK)], capture_output=True, text=True, timeout=30)
    assert syntax.returncode == 0, syntax.stderr
