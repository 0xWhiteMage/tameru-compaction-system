"""`scripts/vendor_manifest.py`: manifest generation, verification, version authority."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "vendor_manifest.py"
SRC = ROOT / "src" / "tameru"
SCHEMA_FILE = ROOT / "schemas" / "tameru.vendor-manifest" / "1.json"

_spec = importlib.util.spec_from_file_location("vendor_manifest", SCRIPT)
vm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vm)

COMMIT = "0" * 39 + "1"


def _manifest(**kw) -> dict:
    kw.setdefault("commit", COMMIT)
    kw.setdefault("version", "1.10.0")
    kw.setdefault("protocol_version", "3")
    kw.setdefault("provenance_label", "1.10.0+1.g0000000")
    return vm.build_manifest(SRC, ROOT, **kw)


def _vendor(manifest: dict, target: Path) -> None:
    """Materialise the manifest's engine-owned files into `target` (LF bytes)."""
    target.mkdir(parents=True, exist_ok=True)
    sources = vm.upstream_files(SRC, ROOT, manifest["engine"]["export_profile"])
    for entry in manifest["files"]:
        rel = entry["path"]
        if rel == "VENDORED.json":
            (target / rel).write_text(vm.manifest_text(manifest), encoding="utf-8", newline="\n")
        elif entry["owner"] == "host":
            (target / rel).write_text("# harness glue\n", encoding="utf-8", newline="\n")
        else:
            dest = target / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(vm._lf_bytes(sources[rel]))


def _run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = vm.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class GenerationTests(unittest.TestCase):
    def test_manifest_shape_and_digests(self):
        m = _manifest()
        self.assertEqual(m["schema"], "tameru.vendor-manifest/1")
        self.assertEqual(m["engine"]["protocol_version"], "3")
        paths = [f["path"] for f in m["files"]]
        self.assertEqual(paths, sorted(paths, key=str.casefold))
        engine_files = {f["path"]: f for f in m["files"] if f["owner"] == "engine"}
        # Every engine-owned file under src/tameru except the root init, plus repo notices.
        upstream = {p.name for p in SRC.glob("*.py")} - {"__init__.py"}
        for name in upstream | {"context_planner/v1/calibration.json",
                                "context_planner/v1/loss_profiles.json",
                                "context_planner/v1/presets.json",
                                "context_planner/v1/prices.json", "LICENSE", "NOTICE"}:
            self.assertIn(name, engine_files, name)
        sources = vm.upstream_files(SRC, ROOT, "full")
        for rel, entry in engine_files.items():
            payload = sources[rel].read_bytes().replace(b"\r\n", b"\n")
            self.assertEqual(entry["sha256"], hashlib.sha256(payload).hexdigest(), rel)
            self.assertEqual(entry["size"], len(payload), rel)
        for name in ("__init__.py", "VENDORED.json"):
            entry = next(f for f in m["files"] if f["path"] == name)
            self.assertEqual(entry["owner"], "host")
            self.assertNotIn("sha256", entry)
        self.assertEqual(m["engine"]["manifest_digest"], vm.canonical_digest(m["files"]))

    def test_regeneration_is_byte_identical(self):
        m = _manifest()
        self.assertEqual(vm.manifest_text(m), vm.manifest_text(_manifest()))
        self.assertTrue(vm.manifest_text(m).endswith("\n"))
        self.assertNotIn("\r", vm.manifest_text(m))

    def test_profiles(self):
        full = _manifest(profile="full")
        embedded = _manifest(profile="host-embedded")
        full_paths = {f["path"] for f in full["files"]}
        emb_paths = {f["path"] for f in embedded["files"]}
        self.assertIn("semantic.py", full_paths)
        self.assertNotIn("semantic.py", emb_paths)
        self.assertEqual(full_paths - emb_paths, {"semantic.py"})
        self.assertEqual(embedded["engine"]["export_profile"], "host-embedded")
        with self.assertRaises(ValueError):
            vm.upstream_files(SRC, ROOT, "bogus")

    def test_nested_sources_and_denylist_embedding(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "tameru"
            (src / "sub").mkdir(parents=True)
            (src / "__init__.py").write_text("x=1\n")
            (src / "mod.py").write_bytes(b"a=1\r\n")
            (src / "sub" / "__init__.py").write_text("b=1\n")
            (src / "sub" / "deep.py").write_text("c=1\n")
            (src / "sub" / "data.json").write_text("{}\n")
            (src / "__pycache__").mkdir()
            (src / "__pycache__" / "mod.cpython-313.pyc").write_bytes(b"pk")
            files = vm.upstream_files(src, Path(td), "full")
            # root __init__ skipped; nested init and nested data included; pycache ignored
            self.assertEqual(sorted(files), ["mod.py", "sub/__init__.py",
                                             "sub/data.json", "sub/deep.py"])
            entry = vm.file_entry(src / "mod.py", "mod.py")
            self.assertEqual(entry["size"], len(b"a=1\n"))  # LF-normalised
            deny = [{"kind": "version", "value": "1.10.0", "reason": "test recall"}]
            m = vm.build_manifest(src, Path(td), profile="full", commit=COMMIT,
                                  version="1.10.0", protocol_version="3",
                                  denylist=deny)
            self.assertEqual(m["denylisted"], deny)
            paths = {f["path"] for f in m["files"]}
            self.assertIn("sub/deep.py", paths)
            self.assertIn("__init__.py", {f["path"] for f in m["files"]
                                          if f["owner"] == "host"})

    def test_case_collision_in_source_is_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "tameru"
            (src / "a").mkdir(parents=True)
            (src / "b").mkdir()
            (src / "a" / "Foo.py").write_text("a=1\n")
            (src / "b" / "foo.py").write_text("b=1\n")
            # Distinct directories: these are different vendored paths, legal.
            self.assertEqual(sorted(vm.upstream_files(src, Path(td), "full")),
                             ["a/Foo.py", "b/foo.py"])
            # The same folded path inside one directory is the real collision;
            # verify_tree's manifest validation rejects it (see below).

    def test_manifest_matches_schema_required_shape(self):
        schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
        m = _manifest()
        for key in schema["required"]:
            self.assertIn(key, m)
        self.assertEqual(m["schema"], schema["properties"]["schema"]["const"])
        for key in schema["properties"]["engine"]["required"]:
            self.assertIn(key, m["engine"])
        self.assertRegex(m["engine"]["commit"], schema["properties"]["engine"]["properties"]["commit"]["pattern"])
        for f in m["files"]:
            if f["owner"] == "engine":
                self.assertRegex(f["sha256"], r"^[0-9a-f]{64}$")
                self.assertIsInstance(f["size"], int)


class VerifyTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.target = Path(self._tmp.name) / "vendored"
        self.manifest = _manifest()
        _vendor(self.manifest, self.target)

    def test_clean_tree_verifies(self):
        self.assertEqual(vm.verify_tree(self.target, self.manifest), [])

    def test_missing_file(self):
        (self.target / "context_planner" / "v1" / "presets.json").unlink()
        problems = vm.verify_tree(self.target, self.manifest)
        self.assertTrue(any("missing:" in p and "presets.json" in p for p in problems), problems)

    def test_missing_host_owned_file(self):
        # Recorded host-owned files are part of the vendored-directory contract:
        # they must exist as regular files even though contents stay out of parity.
        (self.target / "__init__.py").unlink()
        problems = vm.verify_tree(self.target, self.manifest)
        self.assertTrue(any("missing:" in p and "__init__.py" in p for p in problems), problems)
        (self.target / "__init__.py").write_text("# harness glue\n", encoding="utf-8")
        (self.target / "VENDORED.json").unlink()
        problems = vm.verify_tree(self.target, self.manifest)
        self.assertTrue(any("missing:" in p and "VENDORED.json" in p for p in problems), problems)

    def test_drifted_file(self):
        p = self.target / "markers.py"
        p.write_bytes(p.read_bytes() + b"\n# edited\n")
        problems = vm.verify_tree(self.target, self.manifest)
        self.assertTrue(any("differs:" in p and "markers.py" in p for p in problems), problems)

    def test_extra_file(self):
        (self.target / "smuggled.py").write_text("x=1\n")
        (self.target / "odd.json").write_text("{}\n")
        problems = vm.verify_tree(self.target, self.manifest)
        self.assertTrue(any("extra:" in p and "smuggled.py" in p for p in problems), problems)
        self.assertTrue(any("extra:" in p and "odd.json" in p for p in problems), problems)

    def test_exceptions_allow_host_extras(self):
        (self.target / "smuggled.py").write_text("x=1\n")
        problems = vm.verify_tree(self.target, self.manifest)
        self.assertTrue(any("smuggled.py" in p for p in problems))
        self.manifest["exceptions"] = [{"path": "smuggled.py", "reason": "host glue",
                                        "approved_by": "test"}]
        problems = vm.verify_tree(self.target, self.manifest)
        self.assertFalse(any("smuggled.py" in p for p in problems), problems)

    def test_crlf_only_is_not_drift_but_lost_newlines_are(self):
        p = self.target / "markers.py"
        p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(vm.verify_tree(self.target, self.manifest), [])
        p.write_bytes(p.read_bytes().replace(b"\r\n", b"\r"))
        problems = vm.verify_tree(self.target, self.manifest)
        self.assertTrue(any("differs:" in p and "markers.py" in p for p in problems), problems)

    def test_symlink_rejected(self):
        link = self.target / "linked.py"
        try:
            os.symlink(self.target / "markers.py", link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks need privileges on this host")
        problems = vm.verify_tree(self.target, self.manifest)
        self.assertTrue(any("symlink:" in p and "linked.py" in p for p in problems), problems)

    def test_traversal_and_case_collision_in_manifest(self):
        bad = json.loads(vm.manifest_text(self.manifest))
        bad["files"].append({"path": "../escape.py", "sha256": "0" * 64,
                             "size": 1, "owner": "engine"})
        problems = vm.verify_tree(self.target, bad)
        self.assertTrue(any("unsafe" in p for p in problems), problems)

        colliding = json.loads(vm.manifest_text(self.manifest))
        colliding["files"].append({"path": "MARKERS.py", "sha256": "0" * 64,
                                   "size": 1, "owner": "engine"})
        problems = vm.verify_tree(self.target, colliding)
        self.assertTrue(any("case-colliding" in p for p in problems), problems)

        dup = json.loads(vm.manifest_text(self.manifest))
        dup["files"].append(dict(dup["files"][0]))
        problems = vm.verify_tree(self.target, dup)
        self.assertTrue(any("duplicate path" in p for p in problems), problems)

    def test_doctored_manifest_detected(self):
        # A recorded hash changed without updating the digest -> digest mismatch.
        bad = json.loads(vm.manifest_text(self.manifest))
        entry = next(f for f in bad["files"] if f["path"] == "markers.py")
        entry["sha256"] = "0" * 64
        problems = vm.verify_tree(self.target, bad)
        self.assertTrue(any("manifest_digest" in p for p in problems), problems)
        # Even with the digest recomputed to match, the file content check bites.
        bad["engine"]["manifest_digest"] = vm.canonical_digest(bad["files"])
        problems = vm.verify_tree(self.target, bad)
        self.assertTrue(any("markers.py" in p for p in problems), problems)

    def test_denylisted_version_fails(self):
        deny = [{"kind": "version", "value": "1.10.0", "reason": "recalled"}]
        problems = vm.verify_tree(self.target, self.manifest, denylist=deny)
        self.assertTrue(any("denylisted" in p for p in problems), problems)
        self.assertEqual(vm.verify_tree(self.target, self.manifest,
                                        denylist=[{"kind": "commit", "value": "f" * 40}]), [])


class VersionAuthorityTests(unittest.TestCase):
    def test_sources_agree_on_this_checkout(self):
        self.assertEqual(vm.check_version_authority(ROOT), [])
        self.assertEqual(len(set(vm.version_sources(ROOT).values())), 1)

    def test_tag_round_trip(self):
        pairs = [
            ("1.10.0", "v1.10.0"),
            ("2.0.0a1", "v2.0.0-alpha.1"),
            ("2.0.0b2", "v2.0.0-beta.2"),
            ("2.0.0rc1", "v2.0.0-rc.1"),
            ("1.10.0.post1", "v1.10.0-post.1"),
            ("1.10.0.dev1", "v1.10.0-dev.1"),
        ]
        for version, tag in pairs:
            self.assertEqual(vm.version_to_tag(version), tag)
            self.assertEqual(vm.tag_to_version(tag), version)
        for bad in ("1.10", "x.y.z", "v1.2", "1.2.3.4"):
            with self.assertRaises(ValueError):
                vm.version_to_tag(bad)
            with self.assertRaises(ValueError):
                vm.tag_to_version(bad)

    def test_provenance_parseable(self):
        label = vm.describe_provenance(ROOT)
        if label is None:
            self.skipTest("no git describe available in this clone")
        self.assertRegex(label, r"^\d+\.\d+\.\d+([a-z]+\d*)?\+\d+\.g[0-9a-f]{7,}$")


class CliTests(unittest.TestCase):
    def test_generate_stdout_and_verify(self):
        import tempfile
        code, out, _ = _run("generate", "--commit", COMMIT, "--provenance", "1.10.0+1.g0", "--src", str(ROOT / "src" / "tameru"))
        self.assertEqual(code, 0)
        manifest = json.loads(out)
        self.assertEqual(manifest["schema"], "tameru.vendor-manifest/1")
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "vendored"
            _vendor(manifest, target)
            mp = Path(td) / "m.json"
            mp.write_text(out, encoding="utf-8")
            code, sout, _ = _run("verify", str(target), "--manifest", str(mp))
            self.assertEqual(code, 0, sout)
            (target / "stray.py").write_text("x=1\n")
            code, sout, _ = _run("verify", str(target), "--manifest", str(mp))
            self.assertEqual(code, 1)
            self.assertIn("stray.py", sout)
            code, _, err = _run("verify", str(target), "--manifest", str(Path(td) / "nope.json"))
            self.assertEqual(code, 2)

    def test_check_version_cli(self):
        code, out, _ = _run("check-version")
        self.assertEqual(code, 0, out)
        code, out, _ = _run("check-version", "--tag", "v2.0.0-rc.1")
        self.assertEqual(code, 0, out)
        code, out, _ = _run("check-version", "--tag", "v9.9.9")
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()


def _git_repo(root: Path) -> str:
    """A minimal committed checkout with an exportable tree; returns HEAD sha."""
    import subprocess
    (root / "src" / "tameru").mkdir(parents=True)
    (root / "src" / "tameru" / "mod.py").write_text("X = 1\n", encoding="utf-8")
    (root / "pyproject.toml").write_text('[project]\nversion = "1.10.0"\n', encoding="utf-8")
    env = dict(os.environ)
    for args in (["init", "-q"], ["add", "-A"]):
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, env=env)
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t",
         "commit", "-qm", "init"], check=True, capture_output=True, env=env)
    out = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                         check=True, capture_output=True, text=True)
    return out.stdout.strip()


class GenerateAttributionTests(unittest.TestCase):
    def test_dirty_tree_refuses_generation(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git_repo(repo)
            (repo / "src" / "tameru" / "mod.py").write_text("X = 2\n", encoding="utf-8")
            code, _, err = _run("generate", "--repo-root", str(repo))
            self.assertEqual(code, 2)
            self.assertIn("uncommitted or untracked", err)

    def test_untracked_exportable_file_refuses_generation(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git_repo(repo)
            (repo / "src" / "tameru" / "new.py").write_text("Y = 1\n", encoding="utf-8")
            code, _, err = _run("generate", "--repo-root", str(repo))
            self.assertEqual(code, 2)
            self.assertIn("uncommitted or untracked", err)

    def test_ignored_exportable_file_refuses_generation(self):
        # git status never reports ignored paths, but rglob would still hash an
        # ignored exportable file: the manifest could not be reproduced from
        # the recorded commit. Generation must fail closed instead.
        import tempfile
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git_repo(repo)
            (repo / ".gitignore").write_text("ignored_data.json\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                            "commit", "-qm", "ignore"], check=True, capture_output=True)
            (repo / "src" / "tameru" / "ignored_data.json").write_text("{}\n", encoding="utf-8")
            code, _, err = _run("generate", "--repo-root", str(repo))
            self.assertEqual(code, 2)
            self.assertIn("ignored", err)
            self.assertIn("ignored_data.json", err)

    def test_ignored_non_exportable_file_does_not_block(self):
        # __pycache__/*.pyc are ignored by definition and never exported, so a
        # normal developer checkout must still generate.
        import tempfile
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git_repo(repo)
            (repo / "src" / "tameru" / "__init__.py").write_text('__version__ = "1.10.0"\n', encoding="utf-8")
            (repo / "src" / "tameru" / "protocol.py").write_text("PROTOCOL_VERSION = 3\n", encoding="utf-8")
            (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                            "commit", "-qm", "meta"], check=True, capture_output=True)
            (repo / "src" / "tameru" / "__pycache__").mkdir()
            (repo / "src" / "tameru" / "__pycache__" / "mod.cpython-312.pyc").write_bytes(b"pk")
            code, out, err = _run("generate", "--repo-root", str(repo))
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["schema"], "tameru.vendor-manifest/1")

    def test_ignored_unicode_cache_path_does_not_block(self):
        # core.quotePath quotes non-ASCII paths in ls-files output; the
        # ignored-input scan must read raw -z paths so a unicode __pycache__
        # entry is still recognised as non-exportable.
        import tempfile
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git_repo(repo)
            (repo / "src" / "tameru" / "__init__.py").write_text('__version__ = "1.10.0"\n', encoding="utf-8")
            (repo / "src" / "tameru" / "protocol.py").write_text("PROTOCOL_VERSION = 3\n", encoding="utf-8")
            (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                            "commit", "-qm", "meta"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "core.quotePath", "true"],
                           check=True, capture_output=True)
            (repo / "src" / "tameru" / "__pycache__").mkdir()
            (repo / "src" / "tameru" / "__pycache__" / "café.cpython-312.pyc").write_bytes(b"pk")
            code, out, err = _run("generate", "--repo-root", str(repo))
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["schema"], "tameru.vendor-manifest/1")

    def test_explicit_module_map_ignored_path_refuses_generation(self):
        # An explicitly passed --module-map is a declared generation input:
        # even when it sits in a dot-directory the suffix rules ignore, its
        # ignored bytes must refuse generation rather than slip through.
        import tempfile
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git_repo(repo)
            (repo / "src" / "tameru" / "__init__.py").write_text('__version__ = "1.10.0"\n', encoding="utf-8")
            (repo / "src" / "tameru" / "protocol.py").write_text("PROTOCOL_VERSION = 3\n", encoding="utf-8")
            (repo / ".gitignore").write_text(".local/\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                            "commit", "-qm", "meta"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "core.quotePath", "true"],
                           check=True, capture_output=True)
            local = repo / "src" / "tameru" / ".local"
            local.mkdir()
            (local / "café.json").write_text("{}\n", encoding="utf-8")
            code, _, err = _run("generate", "--repo-root", str(repo),
                                "--module-map", str(local / "café.json"))
            self.assertEqual(code, 2)
            self.assertIn("ignored", err)
            self.assertIn("café.json", err)

    def test_dirty_denylist_refuses_generation(self):
        # The recall list is stamped into the manifest, so a dirty in-repo
        # denylist is a generation-affecting input and must be clean too.
        import tempfile
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git_repo(repo)
            scripts = repo / "scripts"
            scripts.mkdir()
            deny = scripts / "vendor_denylist.json"
            deny.write_text('{"entries": []}\n', encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                            "commit", "-qm", "denylist"], check=True, capture_output=True)
            deny.write_text('{"entries": [{"kind": "version", "value": "9.9.9"}]}\n',
                            encoding="utf-8")
            code, _, err = _run("generate", "--repo-root", str(repo), "--denylist", str(deny))
            self.assertEqual(code, 2)
            self.assertIn("uncommitted or untracked", err)
            self.assertIn("vendor_denylist.json", err)

    def test_head_mismatch_refuses_generation(self):
        import tempfile
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            first = _git_repo(repo)
            (repo / "src" / "tameru" / "mod.py").write_text("X = 2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                            "commit", "-qm", "second"], check=True, capture_output=True)
            code, _, err = _run("generate", "--repo-root", str(repo), "--commit", first)
            self.assertEqual(code, 2)
            self.assertIn("HEAD", err)

    def test_clean_tree_generates(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git_repo(repo)
            # version metadata files are absent here; pass the fields explicitly
            # through --provenance and accept the version-read error path instead
            (repo / "src" / "tameru" / "__init__.py").write_text('__version__ = "1.10.0"\n', encoding="utf-8")
            (repo / "src" / "tameru" / "protocol.py").write_text("PROTOCOL_VERSION = 3\n", encoding="utf-8")
            import subprocess
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                            "commit", "-qm", "meta"], check=True, capture_output=True)
            head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                                  check=True, capture_output=True, text=True).stdout.strip()
            code, out, err = _run("generate", "--repo-root", str(repo))
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["engine"]["commit"], head)

    def test_short_sha_resolves_to_full(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git_repo(repo)
            (repo / "src" / "tameru" / "__init__.py").write_text('__version__ = "1.10.0"\n', encoding="utf-8")
            (repo / "src" / "tameru" / "protocol.py").write_text("PROTOCOL_VERSION = 3\n", encoding="utf-8")
            import subprocess
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t",
                            "commit", "-qm", "meta"], check=True, capture_output=True)
            full = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                                  check=True, capture_output=True, text=True).stdout.strip()
            code, out, err = _run("generate", "--repo-root", str(repo), "--commit", full[:8])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["engine"]["commit"], full)

    def test_bad_commit_shape_rejected(self):
        code, _, err = _run("generate", "--src", str(SRC), "--commit", "not-a-sha")
        self.assertEqual(code, 2)
        self.assertIn("40-char", err)


class MalformedManifestTests(unittest.TestCase):
    def test_missing_sha256_reports_not_crashes(self):
        import tempfile
        manifest = _manifest()
        for entry in manifest["files"]:
            if entry.get("owner", "engine") == "engine":
                del entry["sha256"]
                break
        with tempfile.TemporaryDirectory() as td:
            target = Path(td)
            problems = vm.verify_tree(target, manifest)
            self.assertTrue(problems)
            self.assertTrue(any("sha256" in p for p in problems))

    def test_exceptions_container_must_be_list(self):
        manifest = _manifest()
        manifest["exceptions"] = {"path": "x.py"}
        problems = vm.validate_manifest(manifest)
        self.assertTrue(any("not an array" in p for p in problems))

    def test_exception_entries_need_reason_and_approver(self):
        manifest = _manifest()
        manifest["exceptions"] = [{"path": "extra.py"}]
        problems = vm.validate_manifest(manifest)
        self.assertTrue(any("reason" in p for p in problems))
        self.assertTrue(any("approved_by" in p for p in problems))

    def test_exception_entries_with_reason_and_approver_pass(self):
        manifest = _manifest()
        manifest["exceptions"] = [{"path": "extra.py", "reason": "host glue", "approved_by": "WP-X"}]
        problems = vm.validate_manifest(manifest)
        self.assertFalse(any("exceptions" in p for p in problems))


class PyprojectVersionTests(unittest.TestCase):
    def _version(self, text: str) -> str | None:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "pyproject.toml").write_text(text, encoding="utf-8")
            return vm._pyproject_version(Path(td))

    def test_single_quoted_version(self):
        self.assertEqual(self._version("[project]\nversion = '1.10.0'\n"), "1.10.0")

    def test_double_quoted_version(self):
        self.assertEqual(self._version('[project]\nversion = "1.10.0"\n'), "1.10.0")

    def test_later_table_version_not_misread(self):
        text = '[project]\nname = "x"\n\n[tool.other]\nversion = "9.9.9"\n'
        self.assertIsNone(self._version(text))

    def test_own_version_wins_over_later_table(self):
        text = '[project]\nversion = "1.10.0"\n\n[tool.other]\nversion = "9.9.9"\n'
        self.assertEqual(self._version(text), "1.10.0")
