"""`scripts/sync_to_harness.py --check`: read-only drift detection."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "sync_to_harness.py"
SRC = ROOT / "src" / "tameru"

_spec = importlib.util.spec_from_file_location("sync_to_harness", SCRIPT)
sync = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sync)


def _run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = sync.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def _snapshot(root: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


class SyncCheckTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        # Layout mirrors the plugin repo: <plugin>/plugin.yaml + <plugin>/tameru/
        self.plugin = Path(self._tmp.name) / "plugin"
        self.target = self.plugin / "tameru"
        self.target.mkdir(parents=True)
        (self.target / "__init__.py").write_text("# harness-owned glue\n", encoding="utf-8")
        self.manifest = self.plugin / "plugin.yaml"
        self.manifest.write_text(
            "name: tameru\nversion: 0.0.1\ndescription: Tameru 0.0.1 context engine\n",
            encoding="utf-8",
        )
        # Vendor for real (the normal, writing mode), including the manifest stamp.
        code, _out, _err = _run(str(self.target), "--manifest", "../plugin.yaml")
        self.assertEqual(code, 0)

    def _check(self, *extra: str) -> tuple[int, str]:
        code, out, _err = _run(str(self.target), "--manifest", "../plugin.yaml", "--check", *extra)
        return code, out

    def test_clean_vendored_copy_passes(self):
        code, out = self._check()
        self.assertEqual(code, 0, out)
        self.assertIn("in sync", out)

    def test_mutated_module_fails_and_is_named(self):
        victim = min(p for p in self.target.glob("*.py") if p.name != "__init__.py")
        victim.write_text(victim.read_text(encoding="utf-8") + "\n# local edit\n", encoding="utf-8")
        code, out = self._check()
        self.assertEqual(code, 1)
        self.assertRegex(out, rf"differs:\s+{re.escape(victim.name)}")

    def test_crlf_only_difference_is_not_drift(self):
        victim = min(p for p in self.target.glob("*.py") if p.name != "__init__.py")
        victim.write_bytes(victim.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(self._check()[0], 0)

    def test_missing_upstream_module_fails(self):
        victim = min(p for p in self.target.glob("*.py") if p.name != "__init__.py")
        victim.unlink()
        code, out = self._check()
        self.assertEqual(code, 1)
        self.assertRegex(out, rf"missing:\s+{re.escape(victim.name)}")

    def test_package_data_is_copied_and_checked(self):
        data = self.target / "presets.json"
        self.assertTrue(data.is_file(), "presets.json must be vendored with the modules")
        self.assertEqual(data.read_bytes(), (SRC / "presets.json").read_bytes().replace(b"\r\n", b"\n"))
        prices = self.target / "prices.json"
        self.assertTrue(prices.is_file(), "prices.json must be vendored with the modules")
        self.assertEqual(prices.read_bytes(), (SRC / "prices.json").read_bytes().replace(b"\r\n", b"\n"))
        data.write_text("{}\n", encoding="utf-8")
        code, out = self._check()
        self.assertEqual(code, 1)
        self.assertRegex(out, r"differs:\s+presets\.json")
        data.unlink()
        code, out = self._check()
        self.assertEqual(code, 1)
        self.assertRegex(out, r"missing:\s+presets\.json")
        self.assertEqual(_run(str(self.target), "--manifest", "../plugin.yaml")[0], 0)
        self.assertEqual(self._check()[0], 0)

    def test_harness_owned_json_is_not_removed(self):
        mine = self.target / "package.json"
        mine.write_text("{}\n", encoding="utf-8")
        self.assertEqual(self._check()[0], 0)
        _run(str(self.target), "--manifest", "../plugin.yaml")
        self.assertTrue(mine.is_file())

    def test_stale_vendored_module_fails(self):
        (self.target / "removed_upstream.py").write_text("x = 1\n", encoding="utf-8")
        code, out = self._check()
        self.assertEqual(code, 1)
        self.assertRegex(out, r"stale:\s+removed_upstream\.py")

    def test_manifest_version_is_harness_owned(self):
        # The harness's own `version:` is never re-stamped, whatever it says.
        code, out = self._check()
        self.assertEqual(code, 0, out)
        self.assertIn("version: 0.0.1", self.manifest.read_text(encoding="utf-8"))

    def test_stale_manifest_engine_reference_fails(self):
        # Only the `Tameru X.Y.Z` in `description:` tracks upstream.
        self.manifest.write_text(
            self.manifest.read_text(encoding="utf-8").replace(
                f"Tameru {sync._upstream_version()}", "Tameru 0.0.1"
            ),
            encoding="utf-8",
        )
        code, out = self._check()
        self.assertEqual(code, 1)
        self.assertIn("plugin.yaml", out)
        self.assertIn(sync._upstream_version(), out)

    def test_manifest_is_resolved_relative_to_target(self):
        # "plugin.yaml" would be <target>/plugin.yaml, which does not exist: that
        # must be reported, not silently treated as "nothing to stamp".
        code, out, _err = _run(str(self.target), "--manifest", "plugin.yaml", "--check")
        self.assertEqual(code, 1)
        self.assertIn("not found", out)
        self.assertIn("relative to the target", out)

    def test_check_never_writes(self):
        # Make the target drift in every way at once, then check.
        mods = sorted(p for p in self.target.glob("*.py") if p.name != "__init__.py")
        mods[0].write_text("# changed\n", encoding="utf-8")
        mods[1].unlink()
        (self.target / "removed_upstream.py").write_text("x = 1\n", encoding="utf-8")
        self.manifest.write_text("name: tameru\nversion: 0.0.1\n", encoding="utf-8")
        before = _snapshot(self.plugin)
        code, _out = self._check()
        self.assertEqual(code, 1)
        self.assertEqual(_snapshot(self.plugin), before)

    def test_sync_fixes_what_check_reported(self):
        mods = sorted(p for p in self.target.glob("*.py") if p.name != "__init__.py")
        mods[0].write_text("# changed\n", encoding="utf-8")
        (self.target / "removed_upstream.py").write_text("x = 1\n", encoding="utf-8")
        self.manifest.write_text("name: tameru\nversion: 0.0.1\n", encoding="utf-8")
        self.assertEqual(self._check()[0], 1)
        code, _out, _err = _run(str(self.target), "--manifest", "../plugin.yaml")
        self.assertEqual(code, 0)
        self.assertEqual(self._check()[0], 0)

    def test_stamp_only_check_ignores_modules(self):
        glue = Path(self._tmp.name) / "glue"
        glue.mkdir()
        (glue / "plugin.yaml").write_text(
            "version: 0.0.1\ndescription: Tameru 0.0.1 context engine\n", encoding="utf-8"
        )
        args = (str(glue), "--manifest", "plugin.yaml", "--stamp-only", "--check")
        self.assertEqual(_run(*args)[0], 1)  # stale stamp
        self.assertEqual(_run(str(glue), "--manifest", "plugin.yaml", "--stamp-only")[0], 0)
        self.assertEqual(_run(*args)[0], 0)  # no modules expected, none required

    def test_missing_target_is_an_error_not_drift(self):
        code, _out, err = _run(str(Path(self._tmp.name) / "nope"), "--check")
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

    def test_exit_status_via_subprocess(self):
        cmd = [sys.executable, str(SCRIPT), str(self.target), "--manifest", "../plugin.yaml", "--check"]
        ok = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        victim = min(p for p in self.target.glob("*.py") if p.name != "__init__.py")
        victim.write_text("# drift\n", encoding="utf-8")
        bad = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertIn(victim.name, bad.stdout)

    def test_help_documents_check_and_manifest_resolution(self):
        text = subprocess.run(
            [sys.executable, str(SCRIPT), "--help"], capture_output=True, text=True
        ).stdout
        self.assertIn("--check", text)
        self.assertRegex(text, r"relative\s+to\s+the\s+TARGET")


if __name__ == "__main__":
    unittest.main()


class RecursiveSyncTests(unittest.TestCase):
    """Recursive, profile-aware sync plus the VENDORED.json provenance record."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.plugin = Path(self._tmp.name) / "plugin"
        self.target = self.plugin / "tameru"
        self.target.mkdir(parents=True)
        (self.target / "__init__.py").write_text("# glue\n", encoding="utf-8")
        code, _out, _err = _run(str(self.target))
        self.assertEqual(code, 0)

    def test_vendored_json_written_and_verifies(self):
        sidecar = self.target / "VENDORED.json"
        self.assertTrue(sidecar.is_file())
        manifest = json.loads(sidecar.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "tameru.vendor-manifest/1")
        # The strict engine-side verifier accepts the synced tree byte for byte.
        self.assertEqual(sync.vm.verify_tree(self.target, manifest), [])

    def test_sync_is_deterministic(self):
        first = (self.target / "VENDORED.json").read_bytes()
        self.assertEqual(_run(str(self.target))[0], 0)
        self.assertEqual((self.target / "VENDORED.json").read_bytes(), first)

    def test_check_reports_missing_or_drifted_vendored_json(self):
        (self.target / "VENDORED.json").unlink()
        code, out = _run(str(self.target), "--check")[:2]
        self.assertEqual(code, 1)
        self.assertIn("vendored-json", out)
        _run(str(self.target))
        (self.target / "VENDORED.json").write_text("{}\n", encoding="utf-8")
        code, out = _run(str(self.target), "--check")[:2]
        self.assertEqual(code, 1)
        self.assertIn("vendored-json", out)

    def test_nested_files_sync_and_go_stale_recursively(self):
        fake = Path(self._tmp.name) / "fake_src"
        (fake / "sub" / "deep").mkdir(parents=True)
        (fake / "__init__.py").write_text("ROOT = 1\n")
        (fake / "mod.py").write_text("a = 1\n")
        (fake / "sub" / "__init__.py").write_text("SUB = 1\n")
        (fake / "sub" / "deep" / "leaf.py").write_text("b = 1\n")
        (fake / "sub" / "deep" / "data.json").write_text("{}\n")
        old_src = sync.SRC
        sync.SRC = fake
        try:
            self.assertEqual(_run(str(self.target))[0], 0)
        finally:
            sync.SRC = old_src
        for rel in ("mod.py", "sub/__init__.py", "sub/deep/leaf.py", "sub/deep/data.json"):
            self.assertTrue((self.target / rel).is_file(), rel)
        # The real export set is gone: nested files go stale recursively, but
        # the harness-owned root __init__.py survives.
        self.assertEqual(_run(str(self.target))[0], 0)
        for rel in ("mod.py", "sub/__init__.py", "sub/deep/leaf.py", "sub/deep/data.json"):
            self.assertFalse((self.target / rel).exists(), rel)
        self.assertFalse((self.target / "sub").exists(), "empty stale dirs are removed")
        self.assertTrue((self.target / "__init__.py").is_file())

    def test_stale_previously_vendored_json_is_removed(self):
        stale = self.target / "retired_data.json"
        stale.write_text("{}\n")
        manifest = json.loads((self.target / "VENDORED.json").read_text(encoding="utf-8"))
        manifest["files"].append({"path": "retired_data.json", "owner": "engine",
                                  "sha256": "0" * 64, "size": 3})
        (self.target / "VENDORED.json").write_text(json.dumps(manifest), encoding="utf-8")
        code, out = _run(str(self.target), "--check")[:2]
        self.assertEqual(code, 1)
        self.assertIn("stale:", out)
        self.assertIn("retired_data.json", out)
        self.assertEqual(_run(str(self.target))[0], 0)
        self.assertFalse(stale.exists())

    def test_never_vendored_json_is_harness_owned(self):
        mine = self.target / "own_data.json"
        mine.write_text("{}\n")
        self.assertEqual(_run(str(self.target), "--check")[0], 0)
        self.assertEqual(_run(str(self.target))[0], 0)
        self.assertTrue(mine.is_file())

    def test_host_embedded_profile_delists_semantic(self):
        self.assertTrue((self.target / "semantic.py").is_file())
        self.assertEqual(_run(str(self.target), "--profile", "host-embedded")[0], 0)
        self.assertFalse((self.target / "semantic.py").exists())
        manifest = json.loads((self.target / "VENDORED.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["engine"]["export_profile"], "host-embedded")
        self.assertEqual(sync.vm.verify_tree(self.target, manifest), [])
        self.assertEqual(_run(str(self.target), "--profile", "host-embedded", "--check")[0], 0)

    def test_denylisted_engine_refuses_to_sync(self):
        import unittest.mock as mock
        deny = [{"kind": "version", "value": sync._upstream_version(), "reason": "recalled"}]
        (self.target / "markers.py").write_text("# drift\n")
        with mock.patch.object(sync.vm, "load_denylist", return_value=deny):
            code, _out, err = _run(str(self.target))
        self.assertEqual(code, 2)
        self.assertIn("denylisted", err)
        self.assertIn("# drift", (self.target / "markers.py").read_text(encoding="utf-8"))


class DryRunTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.plugin = Path(self._tmp.name) / "plugin"
        self.target = self.plugin / "tameru"
        self.target.mkdir(parents=True)
        (self.target / "__init__.py").write_text("# glue\n", encoding="utf-8")
        self.manifest = self.plugin / "plugin.yaml"
        self.manifest.write_text(
            f"description: Tameru {sync._upstream_version()} engine\n",
            encoding="utf-8",
        )

    def test_dry_run_reports_only_manifests_that_would_change(self):
        # An already-stamped manifest must not list under "manifests stamped".
        code, out, _ = _run(str(self.target), "--manifest", "../plugin.yaml", "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("manifests stamped: none", out)
        self.manifest.write_text("description: Tameru 0.0.1 engine\n", encoding="utf-8")
        code, out, _ = _run(str(self.target), "--manifest", "../plugin.yaml", "--dry-run")
        self.assertIn("manifests stamped: ['plugin.yaml']", out)
        # A dry run writes nothing.
        self.assertIn("Tameru 0.0.1", self.manifest.read_text(encoding="utf-8"))


class StampOnlyProtectionTests(unittest.TestCase):
    """--stamp-only means glue-only: no module copying, no pruning, ever."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.target = Path(self._tmp.name) / "glue"
        self.target.mkdir()
        (self.target / "__init__.py").write_text("# glue\n", encoding="utf-8")
        (self.target / "engine_hook.py").write_text("# harness glue module\n", encoding="utf-8")
        (self.target / "plugin.yaml").write_text(
            "description: uses Tameru 0.0.1 engine\n", encoding="utf-8")
        # a pre-existing VENDORED.json recording files that are not in the glue dir
        (self.target / "VENDORED.json").write_text(json.dumps({
            "schema": "tameru.vendor-manifest/1",
            "files": [{"path": "old_module.py", "owner": "engine",
                       "sha256": "0" * 64, "size": 1}],
        }), encoding="utf-8")

    def test_stamp_only_write_keeps_glue_and_sidecar(self):
        code, out, _ = _run(str(self.target), "--manifest", "plugin.yaml", "--stamp-only")
        self.assertEqual(code, 0)
        self.assertTrue((self.target / "engine_hook.py").is_file())
        self.assertTrue((self.target / "__init__.py").is_file())

    def test_stamp_only_check_reports_no_stale(self):
        code, out = self._check("--manifest", "plugin.yaml")
        self.assertNotIn("stale", out)

    def _check(self, *extra: str) -> tuple[int, str]:
        code, out, _ = _run(str(self.target), "--stamp-only", "--check", *extra)
        return code, out


class MainPyOwnershipTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.target = Path(self._tmp.name) / "tameru"
        self.target.mkdir()

    def _synced_target(self) -> None:
        code, _, err = _run(str(self.target))
        assert code == 0, err

    def test_root_main_py_is_never_removed(self):
        self._synced_target()
        (self.target / "__main__.py").write_text("# harness entry\n", encoding="utf-8")
        code, out, _ = _run(str(self.target), "--check")
        self.assertNotIn("__main__.py", out.replace("src/tameru", ""))
        code2, _, _ = _run(str(self.target))
        self.assertTrue((self.target / "__main__.py").is_file())

    def test_nested_main_py_is_stale_upstream_owned(self):
        self._synced_target()
        sub = self.target / "sub"
        sub.mkdir()
        (sub / "__main__.py").write_text("# not harness-owned\n", encoding="utf-8")
        code, out, _ = _run(str(self.target), "--check")
        self.assertEqual(code, 1)
        self.assertTrue(any("stale" in line and "__main__.py" in line for line in out.splitlines()))


class DirtyTreeRefusalTests(unittest.TestCase):
    def test_unclean_export_tree_refuses_sync(self):
        # Only meaningful inside a real checkout; skipped in exported trees.
        if not (sync.REPO_ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        dirty = sync.vm.export_dirty_lines(sync.REPO_ROOT)
        if not dirty:
            self.skipTest("export tree is clean; refusal path covered by vendor-manifest tests")
        target = Path(tempfile.mkdtemp())
        (target / "__init__.py").write_text("# glue\n", encoding="utf-8")
        code, _, err = _run(str(target))
        self.assertEqual(code, 2)
        self.assertIn("unclean export tree", err)


class AttributionRefusalUnitTests(unittest.TestCase):
    """The refusal path itself, independent of the checkout's state."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.target = Path(self._tmp.name) / "tameru"
        self.target.mkdir()
        (self.target / "__init__.py").write_text("# glue\n", encoding="utf-8")

    def _with_dirty(self, lines):
        original = sync.vm.export_dirty_lines
        sync.vm.export_dirty_lines = lambda root: lines
        self.addCleanup(setattr, sync.vm, "export_dirty_lines", original)

    def test_dirty_lines_refuse_write_sync(self):
        if not (sync.REPO_ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        self._with_dirty([" M src/tameru/compress_context.py"])
        code, _, err = _run(str(self.target))
        self.assertEqual(code, 2)
        self.assertIn("unclean export tree", err)

    def test_dirty_lines_refuse_check(self):
        if not (sync.REPO_ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        self._with_dirty(["?? src/tameru/newmodule.py"])
        code, _, err = _run(str(self.target), "--check")
        self.assertEqual(code, 2)
        self.assertIn("unclean export tree", err)

    def test_git_failure_refuses_sync(self):
        if not (sync.REPO_ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        self._with_dirty(None)
        code, _, err = _run(str(self.target))
        self.assertEqual(code, 2)
        self.assertIn("git status failed", err)
