import importlib.util
import subprocess
from pathlib import Path


def _load_comma_scan():
    path = Path(__file__).parents[1] / "benchmarks" / "comma_scan.py"
    spec = importlib.util.spec_from_file_location("comma_scan", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=True,
        text=True,
    )


def test_checkout_revision_rejects_tracked_changes(tmp_path, monkeypatch):
    subprocess.run(
        ["git", "init", str(tmp_path)],
        capture_output=True,
        check=True,
        text=True,
    )
    _git(tmp_path, "config", "user.name", "Test User")
    _git(tmp_path, "config", "user.email", "test@example.com")
    tracked = tmp_path / "tracked.txt"
    tracked.write_text("clean\n", encoding="utf-8")
    _git(tmp_path, "add", "tracked.txt")
    _git(tmp_path, "commit", "-m", "initial")

    module = _load_comma_scan()
    monkeypatch.setattr(module, "ROOT", tmp_path)
    artifact = tmp_path / "benchmarks" / "*.json"
    artifact.parent.mkdir()
    artifact.write_text("{}\n", encoding="utf-8")

    assert module.checkout_revision([artifact])[1]

    unrelated = tmp_path / "benchmarks" / "unrelated.json"
    unrelated.write_text("{}\n", encoding="utf-8")
    assert not module.checkout_revision([artifact])[1]

    unrelated.unlink()
    tracked.write_text("dirty\n", encoding="utf-8")
    assert not module.checkout_revision([artifact])[1]
