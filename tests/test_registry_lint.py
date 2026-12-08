"""tests/registry.json lint tests — the shipped registry must validate, and doctored
registries (missing owner, wrong binding repo, non-existent test) must fail."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_registry  # noqa: E402

REGISTRY = json.loads((ROOT / "tests" / "registry.json").read_text(encoding="utf-8"))


def _row(**overrides):
    row = {
        "id": "T-01", "kind": "requirement", "repo": "o/r", "owner": "WP-XX",
        "summary": "s", "positive_control": "p", "negative_control": "n",
        "expected_result": "e", "fail_class": "functional_fail_open",
        "host_profile": "any", "required": False, "evidence": "e",
        "failure_taxonomy": "t", "bindings": [],
    }
    row.update(overrides)
    return row


def _lint(rows, local="o/r"):
    return check_registry.lint_registry({"schema": "tameru.test-registry/1", "rows": rows}, ROOT, local=local)


def test_shipped_registry_is_valid():
    rows = {"schema": "tameru.test-registry/1", "rows": REGISTRY["rows"]}
    assert check_registry.lint_registry(rows, ROOT) == []


def test_orphan_threat_fails():
    failures = _lint([_row(kind="threat", owner="")])
    assert any("orphan" in f or "owner" in f for f in failures)


def test_component_owner_fails():
    assert _lint([_row(owner="C03")])


def test_missing_repo_qualifier_fails():
    row = _row(bindings=[{"kind": "script", "ref": "scripts/check_dag.py"}])
    assert any("repository qualifier" in f for f in _lint([row]))


def test_binding_to_nonexistent_test_fails():
    row = _row(bindings=[{"repo": "o/r", "kind": "pytest", "ref": "tests/test_layering.py::test_no_such_test"}])
    assert _lint([row])


def test_binding_to_missing_file_fails():
    row = _row(bindings=[{"repo": "o/r", "kind": "pytest", "ref": "tests/nope.py::test_x"}])
    assert _lint([row])


def test_required_row_needs_binding():
    assert _lint([_row(required=True)])


def test_valid_row_passes():
    row = _row(bindings=[{"repo": "o/r", "kind": "pytest", "ref": "tests/test_layering.py::test_clean_tree_passes"}])
    assert _lint([row]) == []


def test_foreign_repo_binding_fails():
    row = _row(bindings=[{"repo": "other/foreign", "kind": "pytest", "ref": "tests/test_layering.py::test_real_tree_matches_baseline"}])
    assert any("foreign repository" in f for f in _lint([row]))


def test_helper_function_is_not_evidence():
    row = _row(bindings=[{"repo": "o/r", "kind": "pytest", "ref": "tests/test_registry_lint.py::_row"}])
    assert any("not a collectible" in f for f in _lint([row]))


def test_nested_function_is_not_evidence(tmp_path):
    test_file = ROOT / "tests" / "_tmp_nested_probe.py"
    test_file.write_text(
        "def outer():\n    def test_inner():\n        pass\n",
        encoding="utf-8",
    )
    try:
        row = _row(bindings=[{"repo": "o/r", "kind": "pytest", "ref": "tests/_tmp_nested_probe.py::test_inner"}])
        assert any("not a collectible" in f for f in _lint([row]))
    finally:
        test_file.unlink()


def test_collectable_test_passes():
    row = _row(bindings=[{"repo": "o/r", "kind": "pytest", "ref": "tests/test_registry_lint.py::test_collectable_test_passes"}])
    assert _lint([row]) == []
