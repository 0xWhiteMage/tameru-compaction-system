import json
import threading
import time
from pathlib import Path

from tameru import compress_context as cc
import tameru.core.legacy_ccr as ccr


def _write_record(path: Path, *, stored_at: float, ttl: int) -> None:
    path.write_text(
        json.dumps({"stored_at": stored_at, "ttl": ttl, "original": "record"}),
        encoding="utf-8",
    )


def test_sweep_cursor_is_per_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(ccr, "_CCR_SWEEP_CURSOR", {})  # owner module

    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()

    now = time.time()
    for index in range(4):
        _write_record(dir_a / f"{index:024x}.json", stored_at=now, ttl=3600)
        if index == 0:
            _write_record(dir_b / f"{index:024x}.json", stored_at=0, ttl=1)
        else:
            _write_record(dir_b / f"{index:024x}.json", stored_at=now, ttl=3600)

    cc.sweep_ccr_cache(dir_a, now=now, max_records=2)
    target = dir_b / "000000000000000000000000.json"
    assert target.exists()

    removed = cc.sweep_ccr_cache(dir_b, now=now, max_records=2)
    assert removed == 1
    assert not target.exists()


def test_sweep_cursor_accepts_legacy_int_reset(tmp_path, monkeypatch):
    monkeypatch.setattr(ccr, "_CCR_SWEEP_CURSOR", 0)  # owner module

    root = tmp_path / "root"
    root.mkdir()
    now = time.time()
    for index in range(4):
        _write_record(root / f"{index:024x}.json", stored_at=0, ttl=1)

    removed = cc.sweep_ccr_cache(root, now=now, max_records=2)
    assert removed == 2
    assert isinstance(ccr._CCR_SWEEP_CURSOR, dict)


def test_sweep_zero_limit_noop(tmp_path, monkeypatch):
    monkeypatch.setattr(ccr, "_CCR_SWEEP_CURSOR", {})  # owner module

    root = tmp_path / "root"
    root.mkdir()
    now = time.time()
    for index in range(3):
        _write_record(root / f"{index:024x}.json", stored_at=0, ttl=1)

    removed = cc.sweep_ccr_cache(root, now=now, max_records=0)
    assert removed == 0
    assert all((root / f"{index:024x}.json").exists() for index in range(3))


def test_sweep_concurrent_same_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(ccr, "_CCR_SWEEP_CURSOR", {})  # owner module

    root = tmp_path / "root"
    root.mkdir()
    now = time.time()
    for index in range(40):
        _write_record(root / f"{index:024x}.json", stored_at=0, ttl=1)

    errors = []

    def worker() -> None:
        try:
            cc.sweep_ccr_cache(root, now=now, max_records=5)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors
    cc.sweep_ccr_cache(root, now=now, max_records=None)
    assert list(root.glob("*.json")) == []


def test_sweep_cursor_key_resolves_path(tmp_path, monkeypatch):
    monkeypatch.setattr(ccr, "_CCR_SWEEP_CURSOR", {})  # owner module

    directory = tmp_path / "d"
    directory.mkdir()
    now = time.time()
    for index in range(4):
        _write_record(directory / f"{index:024x}.json", stored_at=now, ttl=3600)

    (tmp_path / "x").mkdir()
    cc.sweep_ccr_cache(tmp_path / "d", now=now, max_records=2)
    cc.sweep_ccr_cache(tmp_path / "x" / ".." / "d", now=now, max_records=2)
    assert len(ccr._CCR_SWEEP_CURSOR) == 1
