"""Tests for the protected CI evaluator scripts.

These are the controls that keep the evaluator honest: a skipped or missing required leg must
fail, a seeded secret must be caught, and a forbidden workflow trigger or unpinned action must
be caught. Each test feeds the scripts synthetic JSON/text so no GitHub API call is needed.
"""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_no_secrets  # noqa: E402
import check_required_checks  # noqa: E402
import check_ruff_baseline  # noqa: E402
import check_workflows  # noqa: E402

EXPECTED = json.loads(
    (ROOT / "scripts" / "ci_expected_checks.json").read_text(encoding="utf-8")
)


def _needs(result: str = "success") -> dict:
    return {job_id: {"result": result} for job_id in EXPECTED["jobs"]}


def _checks(conclusion: str = "success") -> dict:
    runs = [
        {"name": name, "status": "completed", "conclusion": conclusion}
        for spec in EXPECTED["jobs"].values()
        for name in spec["check_runs"]
    ]
    return {"total_count": len(runs), "check_runs": runs}


def test_evaluator_accepts_green_pr_run():
    failures = check_required_checks.evaluate(EXPECTED, _needs(), _checks(), "pull_request")
    assert failures == []


def test_evaluator_accepts_green_push_run():
    # attribution is pull_request-only; it legitimately skips on push.
    needs = _needs()
    needs["attribution"]["result"] = "skipped"
    checks = {
        "total_count": 0,
        "check_runs": [r for r in _checks()["check_runs"] if r["name"] != "contributor attribution"],
    }
    checks["total_count"] = len(checks["check_runs"])
    failures = check_required_checks.evaluate(EXPECTED, needs, checks, "push")
    assert failures == []


def test_evaluator_rejects_missing_job():
    needs = _needs()
    needs["lint"]["result"] = "skipped"
    checks = {
        "total_count": 0,
        "check_runs": [r for r in _checks()["check_runs"] if r["name"] != "lint (ruff debt baseline)"],
    }
    failures = check_required_checks.evaluate(EXPECTED, needs, checks, "pull_request")
    assert any("lint" in f for f in failures)


def test_evaluator_rejects_silently_not_run_leg():
    # The seeded "silently not run" fixture: the tests job reports success at job level but one
    # matrix leg has no check run at all. needs-based aggregation cannot see this — the
    # enumeration layer must.
    checks = {
        "total_count": 0,
        "check_runs": [
            r for r in _checks()["check_runs"] if r["name"] != "tests (windows-latest, Python 3.13)"
        ],
    }
    failures = check_required_checks.evaluate(EXPECTED, _needs(), checks, "pull_request")
    assert any("tests (windows-latest, Python 3.13)" in f for f in failures)


def test_evaluator_rejects_skipped_matrix_leg():
    runs = _checks()["check_runs"]
    for r in runs:
        if r["name"] == "tests (windows-latest, Python 3.10)":
            r["conclusion"] = "skipped"
    checks = {"total_count": len(runs), "check_runs": runs}
    failures = check_required_checks.evaluate(EXPECTED, _needs(), checks, "pull_request")
    assert any("tests (windows-latest, Python 3.10)" in f for f in failures)


def test_evaluator_rejects_failed_leg():
    runs = _checks()["check_runs"]
    runs[0]["conclusion"] = "failure"
    checks = {"total_count": len(runs), "check_runs": runs}
    failures = check_required_checks.evaluate(EXPECTED, _needs(), checks, "pull_request")
    assert failures


def test_evaluator_rejects_truncated_checkruns_page():
    checks = _checks()
    checks["total_count"] = len(checks["check_runs"]) + 5
    failures = check_required_checks.evaluate(EXPECTED, _needs(), checks, "pull_request")
    assert any("truncated" in f for f in failures)


def test_evaluator_rejects_attribution_skip_on_pr():
    needs = _needs()
    needs["attribution"]["result"] = "skipped"
    checks = {
        "total_count": 0,
        "check_runs": [r for r in _checks()["check_runs"] if r["name"] != "contributor attribution"],
    }
    failures = check_required_checks.evaluate(EXPECTED, needs, checks, "pull_request")
    assert any("attribution" in f for f in failures)


def test_workflow_lint_rejects_pull_request_target():
    text = "on:\n  pull_request_target:\n\npermissions:\n  contents: read\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
    findings = check_workflows.lint_workflow(text, {}, "bad.yml")
    assert any("pull_request_target" in f for f in findings)


def test_workflow_lint_rejects_workflow_run():
    text = "on:\n  workflow_run:\n    workflows: [CI]\n\npermissions:\n  contents: read\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
    findings = check_workflows.lint_workflow(text, {}, "bad.yml")
    assert any("workflow_run" in f for f in findings)


def test_workflow_lint_rejects_write_permission():
    text = "on: pull_request\npermissions:\n  contents: write\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
    findings = check_workflows.lint_workflow(text, {}, "bad.yml")
    assert any("contents: write" in f for f in findings)


def test_workflow_lint_rejects_unpinned_action():
    text = (
        "on: pull_request\npermissions:\n  contents: read\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n"
    )
    findings = check_workflows.lint_workflow(text, {}, "bad.yml")
    assert any("not pinned" in f for f in findings)


def test_workflow_lint_accepts_current_workflows():
    findings = check_workflows.lint_tree(ROOT / ".github" / "workflows", {})
    assert findings == []


def test_secret_scan_flags_seeded_literal():
    hits = check_no_secrets.scan_line("token = 'AKIAZZZZZZZZZZZZZZZZ'  # fake-looking")
    assert hits and hits[0][0] == "aws-access-key"


def test_secret_scan_clean_line():
    assert check_no_secrets.scan_line("totally ordinary log line") == []


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    return repo


def _commit(repo: Path, filename: str, content: str, message: str) -> str:
    (repo / filename).write_text(content, encoding="utf-8", newline="\n")
    _git(repo, "add", filename)
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def test_secret_scan_rev_range_finds_literal_in_non_head_commit(tmp_path):
    repo = _init_repo(tmp_path)
    base = _commit(repo, "app.txt", "clean\n", "base")
    secret_commit = _commit(repo, "app.txt", "token = 'AKIAZZZZZZZZZZZZZZZZ'\n", "add fake secret")
    head = _commit(repo, "app.txt", "clean again\n", "remove fake secret")
    baseline = tmp_path / "baseline.json"

    hits = check_no_secrets.scan_range(repo, f"{base}..{head}")
    assert hits is not None
    assert [(rev, path, pat) for rev, path, _, pat, _ in hits] == [
        (secret_commit[:12], "app.txt", "aws-access-key")
    ]

    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        rc = check_no_secrets.main(
            ["--root", str(repo), "--baseline", str(baseline), "--rev-range", f"{base}..{head}"]
        )
    assert rc == 1
    output = stderr.getvalue()
    assert f"history:{secret_commit[:12]}:app.txt:1 pattern=aws-access-key" in output
    assert "AKIAZZZZZZZZZZZZZZZZ" not in output


def test_secret_scan_rev_range_ignores_revisions_outside_range(tmp_path):
    repo = _init_repo(tmp_path)
    _commit(repo, "old.txt", "token = 'AKIAZZZZZZZZZZZZZZZZ'\n", "old fake secret")
    base = _commit(repo, "old.txt", "clean\n", "remove old fake secret")
    head = _commit(repo, "new.txt", "hello\n", "new file")
    baseline = tmp_path / "baseline.json"

    assert check_no_secrets.scan_range(repo, f"{base}..{head}") == []
    assert any(hit[3] == "aws-access-key" for hit in check_no_secrets.scan_history(repo))
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        rc = check_no_secrets.main(
            ["--root", str(repo), "--baseline", str(baseline), "--rev-range", f"{base}..{head}"]
        )
    assert rc == 0
    assert "secret-scan: clean (0 tree + 0 history" in stdout.getvalue()


def test_secret_scan_rev_range_all_zero_before_scans_worktree_and_fails_closed(tmp_path):
    repo = _init_repo(tmp_path)
    head = _commit(repo, "app.txt", "token = 'AKIAZZZZZZZZZZZZZZZZ'\n", "add fake secret")
    baseline = tmp_path / "baseline.json"
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        rc = check_no_secrets.main(
            ["--root", str(repo), "--baseline", str(baseline), "--rev-range", f"{'0' * 40}..{head}"]
        )
    assert rc == 1
    output = stderr.getvalue()
    assert "worktree:app.txt:1 pattern=aws-access-key" in output
    assert "fail closed" in output
    assert "AKIAZZZZZZZZZZZZZZZZ" not in output


def test_secret_scan_rev_range_unresolvable_fails_closed(tmp_path):
    repo = _init_repo(tmp_path)
    head = _commit(repo, "app.txt", "clean\n", "base")
    baseline = tmp_path / "baseline.json"
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        rc = check_no_secrets.main(
            ["--root", str(repo), "--baseline", str(baseline), "--rev-range", f"{'f' * 40}..{head}"]
        )
    assert rc == 1
    assert "fail closed" in stderr.getvalue()


def test_secret_scan_workflow_uses_rev_range_and_schedule_is_separate():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python scripts/check_no_secrets.py --rev-range" in ci
    assert "--worktree-only" not in ci
    scheduled = (ROOT / ".github" / "workflows" / "secret-scan-history.yml").read_text(encoding="utf-8")
    assert "schedule:" in scheduled
    assert "python scripts/check_no_secrets.py\n" in scheduled
    assert "--rev-range" not in scheduled


def test_ci_all_job_enumerates_pr_head_check_runs():
    # pull_request check runs attach to the head commit, not the synthetic merge SHA.
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "pull_request.head.sha" in workflow
    assert "commits/${{ github.sha }}/check-runs" not in workflow


def test_workflow_lint_rejects_unpinned_action_with_inline_comment():
    text = """on: pull_request
permissions:
  contents: read
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4 # comment
"""
    findings = check_workflows.lint_workflow(text, {}, "bad.yml")
    assert any("not pinned" in f for f in findings)


def test_workflow_lint_allows_empty_permissions_map():
    text = """on: pull_request
permissions: {}
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
"""
    assert check_workflows.lint_workflow(text, {}, "ok.yml") == []


def test_workflow_lint_allows_inline_read_permissions_map():
    text = """on: pull_request
permissions: { contents: read, actions: read }
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
"""
    assert check_workflows.lint_workflow(text, {}, "ok.yml") == []


def test_workflow_lint_rejects_inline_write_permission():
    text = """on: pull_request
permissions: { contents: write }
jobs:
  x:
    runs-on: ubuntu-latest
"""
    findings = check_workflows.lint_workflow(text, {}, "bad.yml")
    assert any("contents: write" in f for f in findings)


def test_workflow_lint_allows_quoted_sha_pin_with_inline_comment():
    text = """on: pull_request
permissions:
  contents: read
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1' # pinned
"""
    assert check_workflows.lint_workflow(text, {}, "ok.yml") == []


def test_workflow_lint_rejects_quoted_mutable_tag():
    text = """on: pull_request
permissions:
  contents: read
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: "actions/checkout@v4"
"""
    findings = check_workflows.lint_workflow(text, {}, "bad.yml")
    assert any("not pinned" in f for f in findings)


def test_workflow_lint_preserves_hash_inside_quotes():
    line = '      - run: echo "a # b" # comment'
    assert check_workflows.strip_yaml_comment(line) == '      - run: echo "a # b"'


def test_secret_scan_pem_digest_depends_on_complete_key_body():
    key1 = """-----BEGIN RSA PRIVATE KEY-----
AAAA1111
-----END RSA PRIVATE KEY-----"""
    key2 = """-----BEGIN RSA PRIVATE KEY-----
BBBB2222
-----END RSA PRIVATE KEY-----"""
    hits1 = check_no_secrets.scan_text(key1)
    hits2 = check_no_secrets.scan_text(key2)
    assert [h[1] for h in hits1] == ["pem-private-key"]
    assert [h[1] for h in hits2] == ["pem-private-key"]
    assert check_no_secrets.literal_digest(hits1[0][2]) != check_no_secrets.literal_digest(hits2[0][2])
    assert check_no_secrets.scan_text("-----BEGIN RSA PRIVATE KEY-----") == []


def test_ruff_baseline_rejects_new_rule():
    failures = check_ruff_baseline.compare([{"code": "F999"}], {"F401": 21})
    assert any("F999" in f for f in failures)


def test_ruff_baseline_rejects_growth_accepts_shrink():
    assert check_ruff_baseline.compare([{"code": "F401"}] * 22, {"F401": 21})
    assert check_ruff_baseline.compare([{"code": "F401"}] * 20, {"F401": 21}) == []


@pytest.mark.parametrize("script", [
    "check_required_checks.py",
    "check_workflows.py",
    "check_no_secrets.py",
    "check_ruff_baseline.py",
    "run_mypy_strict.py",
    "run_pip_audit.py",
])
def test_scripts_are_strict_mypy_targets(script):
    listed = (ROOT / "scripts" / "mypy_strict_paths.txt").read_text(encoding="utf-8")
    assert f"scripts/{script}" in listed
