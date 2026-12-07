"""Dependency-DAG checker tests (scripts/check_dag.py).

The checker enforces the layered component DAG over ``src/tameru/``: an import that is not on
the allowed-edge list is a violation; recorded violations are shrink-only. Indirection —
function-level imports, ``importlib.import_module``, ``__import__``, ``sys.modules`` — counts
as an edge. These tests run the real check logic against synthetic trees in ``tmp_path`` plus
once against the actual repository.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_dag  # noqa: E402

SPEC = {
    "universal_imports": ["LOW"],
    "allowed_edges": [{"from": "HIGH", "to": "MID"}],
    "package_prefixes": {"low": "LOW", "mid": "MID", "high": "HIGH"},
    "modules": {},
    "compat_shims": [],
    "init_import_whitelist": {},
}
"""A three-tier toy DAG: HIGH may import MID; everything may import LOW; nothing may go up."""


def write_tree(root: Path, files: dict[str, str]) -> Path:
    src = root / "src" / "tameru"
    for name, text in files.items():
        path = src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return src


def run_check(root: Path, files: dict[str, str], spec=None, baseline=None):
    src = write_tree(root, files)
    failures, notes, observed = check_dag.check(src, spec or SPEC, baseline or {"moved": {}, "edges": []})
    return failures


BASE_FILES = {
    "__init__.py": "",
    "low/__init__.py": "",
    "low/util.py": "X = 1\n",
    "mid/__init__.py": "",
    "mid/feature.py": "from tameru.low import util\n",
    "high/__init__.py": "",
    "high/engine.py": "from tameru.mid import feature\n",
}


def test_clean_tree_passes(tmp_path):
    assert run_check(tmp_path, BASE_FILES) == []


def test_seeded_upward_edge_fails(tmp_path):
    files = dict(BASE_FILES)
    files["low/util.py"] = "from tameru.high import engine\n"
    failures = run_check(tmp_path, files)
    assert any("low.util -> high.engine" in f for f in failures)


def test_seeded_importlib_indirection_fails(tmp_path):
    files = dict(BASE_FILES)
    files["low/util.py"] = "import importlib\nm = importlib.import_module('tameru.high.engine')\n"
    failures = run_check(tmp_path, files)
    assert any("low.util -> high.engine" in f for f in failures)


def test_seeded_sys_modules_indirection_fails(tmp_path):
    files = dict(BASE_FILES)
    files["low/util.py"] = "import sys\nm = sys.modules['tameru.high.engine']\n"
    failures = run_check(tmp_path, files)
    assert any("low.util -> high.engine" in f for f in failures)


def test_lazy_function_import_fails(tmp_path):
    files = dict(BASE_FILES)
    files["low/util.py"] = "def go():\n    import tameru.high.engine\n"
    failures = run_check(tmp_path, files)
    assert any("low.util -> high.engine" in f for f in failures)


def test_baseline_entry_growing_fails(tmp_path):
    files = dict(BASE_FILES)
    files["low/util.py"] = "import tameru.high.engine\nimport tameru.high.engine\n"
    baseline = {"moved": {}, "edges": [{"from": "low.util", "to": "high.engine", "sites": 1}]}
    src = write_tree(tmp_path, files)
    failures, _, _ = check_dag.check(src, SPEC, baseline)
    assert any("grew" in f for f in failures)


def test_baseline_entry_at_or_below_count_passes(tmp_path):
    files = dict(BASE_FILES)
    files["low/util.py"] = "import tameru.high.engine\n"
    baseline = {"moved": {}, "edges": [{"from": "low.util", "to": "high.engine", "sites": 1}]}
    src = write_tree(tmp_path, files)
    assert check_dag.check(src, SPEC, baseline)[0] == []


def test_new_flat_module_fails(tmp_path):
    files = dict(BASE_FILES)
    files["sneaky.py"] = "X = 1\n"
    failures = run_check(tmp_path, files)
    assert any("new flat module" in f and "sneaky" in f for f in failures)


def test_package_importing_compat_shim_fails(tmp_path):
    spec = dict(SPEC, compat_shims=["oldshim"])
    files = dict(BASE_FILES)
    files["oldshim.py"] = "from tameru.low import util\n"
    files["mid/feature.py"] = "import tameru.oldshim\n"
    failures = run_check(tmp_path, files, spec=spec)
    assert any("mid.feature -> oldshim" in f for f in failures)


def test_compat_shim_may_import_packages(tmp_path):
    spec = dict(SPEC, compat_shims=["oldshim"])
    files = dict(BASE_FILES)
    files["oldshim.py"] = "from tameru.high import engine\n"  # shim -> anything is legal
    assert run_check(tmp_path, files, spec=spec) == []


def test_relocation_one_to_one_passes(tmp_path):
    # 'low.util' moved to 'low.moved_util': the baseline entry relocates with it.
    files = dict(BASE_FILES)
    files["low/util.py"] = "import tameru.high.engine\n"
    moved_files = dict(files)
    moved_files["low/moved_util.py"] = moved_files.pop("low/util.py")
    baseline = {
        "moved": {"low.util": "low.moved_util"},
        "edges": [{"from": "low.util", "to": "high.engine", "sites": 1}],
    }
    src = write_tree(tmp_path, moved_files)
    assert check_dag.check(src, SPEC, baseline)[0] == []


def test_relocation_to_missing_module_fails(tmp_path):
    baseline = {
        "moved": {"low.util": "low.nowhere"},
        "edges": [{"from": "low.util", "to": "high.engine", "sites": 1}],
    }
    src = write_tree(tmp_path, BASE_FILES)
    failures, _, _ = check_dag.check(src, SPEC, baseline)
    assert any("does not exist" in f for f in failures)


def test_init_outside_subtree_fails(tmp_path):
    files = dict(BASE_FILES)
    files["low/__init__.py"] = "from tameru.high import engine\n"
    failures = run_check(tmp_path, files)
    assert any("outside its subtree" in f for f in failures)


def test_init_own_subtree_and_whitelist_pass(tmp_path):
    files = dict(BASE_FILES)
    files["low/__init__.py"] = "from tameru.low import util\nfrom tameru.high import engine\n"
    spec = dict(SPEC, init_import_whitelist={"low": ["high.engine"]})
    assert run_check(tmp_path, files, spec=spec) == []


def test_package_missing_init_fails(tmp_path):
    root_files = dict(BASE_FILES)
    del root_files["low/__init__.py"]
    failures = run_check(tmp_path, root_files)
    assert any("__init__.py" in f for f in failures)


def test_real_tree_matches_baseline():
    spec = json.loads((ROOT / "scripts" / "dag_module_map.json").read_text(encoding="utf-8"))
    baseline = json.loads((ROOT / "scripts" / "dag_baseline.json").read_text(encoding="utf-8"))
    failures, notes, _ = check_dag.check(ROOT / "src" / "tameru", spec, baseline)
    assert failures == []
    assert any("baselined edge" in n for n in notes)


@pytest.mark.parametrize("name,comp", [
    ("compress_context", "C03"),
    ("markers", "C04"),
    ("cli", "C14"),
    ("error_lines", "C01b"),
    ("semantic", "C17"),
])
def test_module_map_assignments(name, comp):
    spec = json.loads((ROOT / "scripts" / "dag_module_map.json").read_text(encoding="utf-8"))
    assert check_dag.component_of(name, spec) == comp
