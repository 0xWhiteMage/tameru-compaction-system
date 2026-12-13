"""Import-surface identity contract for the strangler decomposition.

Every S-series move PR must be behaviour-neutral: the same names stay
importable from the same dotted paths. The frozen baseline in
import_surface.json was generated before the first move; the assertion
compares public/private name sets exactly. Owner-module changes are the
expected signal of a relocation and are reported by the tool as diagnostics,
but with correct shims in place the *surface* itself cannot change.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / "tests" / "contract" / "import_surface.json"
TOOL = ROOT / "tools" / "snapshot_import_surface.py"


def test_import_surface_matches_baseline():
    assert BASELINE.is_file(), "run tools/snapshot_import_surface.py --out tests/contract/import_surface.json"
    proc = subprocess.run(
        [sys.executable, str(TOOL), "--assert-identical", str(BASELINE)],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert proc.returncode == 0, f"import surface drifted:\n{proc.stderr[-3000:]}"


def test_baseline_is_sorted_deterministic_json():
    text = BASELINE.read_text(encoding="utf-8")
    assert text == json.dumps(json.loads(text), indent=2, sort_keys=True) + "\n"


def test_assert_identical_fails_on_layered_root_drift(tmp_path):
    """Negative harness check: a layered root that existed in the flat
    baseline keeps its name-set contract — dropping a recorded name from
    tameru.transcript's baseline entry must fail the comparison, proving
    the root is not skipped as layered growth."""
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    public = baseline["modules"]["tameru.transcript"]["public"]
    victim = public[0]
    baseline["modules"]["tameru.transcript"]["public"] = [n for n in public if n != victim]
    doctored = tmp_path / "baseline.json"
    doctored.write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(TOOL), "--assert-identical", str(doctored)],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "tameru.transcript" in proc.stderr and victim in proc.stderr
