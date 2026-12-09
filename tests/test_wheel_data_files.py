"""The context_planner data files must ship inside built wheels, not only the source tree."""
from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_FILES = ("presets.json", "prices.json", "loss_profiles.json", "calibration.json")


def test_wheel_contains_context_planner_data_files(tmp_path):
    wheel_dir = tmp_path / "dist"
    result = subprocess.run(
        [
            sys.executable, "-m", "pip", "wheel",
            "--no-deps", "--no-build-isolation", "--no-cache-dir",
            "-w", str(wheel_dir), str(ROOT),
        ],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    wheels = list(wheel_dir.glob("*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as zf:
        names = set(zf.namelist())
        for name in DATA_FILES:
            arcname = f"tameru/context_planner/v1/{name}"
            assert arcname in names, f"{arcname} missing from wheel"
            json.loads(zf.read(arcname).decode("utf-8"))
