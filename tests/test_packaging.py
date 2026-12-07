"""Clean wheel build and install test: discovery + package data + import."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_JSON = sorted(p.name for p in (ROOT / "src" / "tameru").glob("*.json"))


def _build_wheel(dest: Path) -> Path | None:
    for flags in (["--no-build-isolation"], []):
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "wheel", str(ROOT), "--no-deps",
             "-w", str(dest), *flags],
            capture_output=True, text=True, timeout=300,
        )
        wheels = list(dest.glob("*.whl"))
        if proc.returncode == 0 and wheels:
            return wheels[0]
    return None


class WheelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.wheel_dir = Path(cls._tmp.name) / "dist"
        cls.wheel_dir.mkdir()
        cls.wheel = _build_wheel(cls.wheel_dir)
        if cls.wheel is None:
            raise unittest.SkipTest(
                "cannot build a wheel in this environment "
                "(no setuptools for --no-build-isolation and pip isolation failed)"
            )

    def test_wheel_carries_every_package_data_file(self):
        names = zipfile.ZipFile(self.wheel).namelist()
        shipped = sorted(Path(n).name for n in names if n.endswith(".json")
                         and n.startswith("tameru/"))
        self.assertEqual(shipped, SRC_JSON)

    def test_wheel_modules_cover_source_tree(self):
        names = {Path(n).name for n in zipfile.ZipFile(self.wheel).namelist()
                 if n.startswith("tameru/") and n.endswith(".py")}
        source = {p.name for p in (ROOT / "src" / "tameru").glob("*.py")}
        self.assertEqual(names, source)

    def test_install_and_import_smoke(self):
        target = Path(self._tmp.name) / "site"
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", "--quiet",
             "--target", str(target), str(self.wheel)],
            capture_output=True, text=True, timeout=300,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        env = dict(os.environ, PYTHONPATH=str(target))
        # Run from a neutral cwd so the repo's src/ cannot shadow the wheel.
        code = (
            "import tameru, json, pathlib, sys\n"
            "pkg = pathlib.Path(tameru.__file__).parent\n"
            "missing = [n for n in " + json.dumps(SRC_JSON) + " if not (pkg / n).is_file()]\n"
            "assert not missing, missing\n"
            "assert tameru.__version__ == " + json.dumps(
                (ROOT / 'src/tameru/__init__.py').read_text(encoding='utf-8')
                .split('__version__ = "')[1].split('"')[0]) + "\n"
            "print('ok', tameru.__version__)\n"
        )
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True,
                              text=True, env=env, cwd=target)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
