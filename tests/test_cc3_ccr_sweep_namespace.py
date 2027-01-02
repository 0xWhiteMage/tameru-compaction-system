import hashlib
import importlib
import json
import os
import time

c = importlib.import_module("tameru.compress_context")
ccr = importlib.import_module("tameru.core.legacy_ccr")


def _name(index: int) -> str:
    return f"{index:024x}"


def _write_record(directory, index: int, *, stored_at: float, ttl: float,
                  original: str = "payload", mtime: float | None = None) -> str:
    fp = directory / f"{_name(index)}.json"
    fp.write_text(json.dumps({
        "hash": hashlib.sha256(original.encode()).hexdigest()[:24],
        "stored_at": stored_at, "ttl": ttl, "original": original,
    }), encoding="utf-8")
    if mtime is not None:
        os.utime(fp, (mtime, mtime))
    return _name(index)


def _counting_reads(monkeypatch):
    real = ccr._read_ccr_record
    calls = []

    def counting(fp, *args, **kwargs):
        calls.append(fp)
        return real(fp, *args, **kwargs)

    monkeypatch.setattr(ccr, "_read_ccr_record", counting)
    return calls


def test_store_skips_reading_recent_records(tmp_path, monkeypatch):
    now = time.time()
    for i in range(300):
        _write_record(tmp_path, i, stored_at=now, ttl=ccr.CCR_TTL_SECONDS)
    # Windows' clock can lag a file's own timestamp by a tick.
    os.utime(tmp_path / f"{_name(0)}.json", (now + 1, now + 1))
    calls = _counting_reads(monkeypatch)

    info = ccr._ccr_store("a fresh original", tmp_path)

    assert info is not None and info["hash"]
    assert calls == []
    assert len(list(tmp_path.glob("*.json"))) == 301


def test_store_still_removes_old_records_among_recent(tmp_path, monkeypatch):
    now = time.time()
    old_at = now - ccr.CCR_TTL_SECONDS - 60
    for i in range(300):
        _write_record(tmp_path, i, stored_at=now, ttl=ccr.CCR_TTL_SECONDS)
    for i in range(300, 400):
        _write_record(tmp_path, i, stored_at=old_at, ttl=ccr.CCR_TTL_SECONDS,
                      mtime=old_at)
    calls = _counting_reads(monkeypatch)

    ccr._ccr_store("a fresh original", tmp_path)

    remaining = {fp.stem for fp in tmp_path.glob("*.json")}
    assert not any(_name(i) in remaining for i in range(300, 400))
    assert all(_name(i) in remaining for i in range(300))
    assert len(calls) == 100  # only the old records were read


def test_store_sweeps_more_than_one_window_of_old_records(tmp_path):
    now = time.time()
    old_at = now - ccr.CCR_TTL_SECONDS - 60
    for i in range(600):
        _write_record(tmp_path, i, stored_at=old_at, ttl=ccr.CCR_TTL_SECONDS,
                      mtime=old_at)

    for i in range(4):
        ccr._ccr_store(f"fresh original {i}", tmp_path)

    remaining = {fp.stem for fp in tmp_path.glob("*.json")}
    assert not any(_name(i) in remaining for i in range(600))
    assert len(remaining) == 4  # only the four fresh writes survive


def test_future_mtime_and_garbage_old_files_behave_as_before(tmp_path, monkeypatch):
    now = time.time()
    old_at = now - ccr.CCR_TTL_SECONDS - 60
    future = now + 3600
    # Expired stored_at but a future mtime: not "recent", still a candidate.
    _write_record(tmp_path, 0, stored_at=old_at, ttl=ccr.CCR_TTL_SECONDS,
                  mtime=future)
    # Old garbage that fails to parse: read, then left untouched.
    garbage = tmp_path / f"{_name(1)}.json"
    garbage.write_bytes(b"\xff\xfe not json")
    os.utime(garbage, (old_at, old_at))
    calls = _counting_reads(monkeypatch)

    ccr._ccr_store("a fresh original", tmp_path)

    assert not (tmp_path / f"{_name(0)}.json").exists()
    assert garbage.exists()
    read_names = {fp.name for fp in calls}
    assert f"{_name(0)}.json" in read_names
    assert f"{_name(1)}.json" in read_names


def test_expired_record_with_fresh_mtime_survives_store_but_not_reads(tmp_path):
    now = time.time()
    old_at = now - ccr.CCR_TTL_SECONDS - 60
    records = []
    for payload in ("payload a", "payload b"):
        digest = hashlib.sha256(payload.encode()).hexdigest()[:24]
        fp = tmp_path / f"{digest}.json"
        fp.write_text(json.dumps({
            "hash": digest, "stored_at": old_at, "ttl": 1, "original": payload,
        }), encoding="utf-8")
        records.append((digest, fp))
    # Fresh mtime: the store sweep must not even read them.
    ccr._ccr_store("a fresh original", tmp_path)
    for _, fp in records:
        assert fp.exists()
    # Reads still enforce expiry on stored_at alone; retrieve also unlinks
    # what it refuses, so only the first digest is consumed here.
    digest_a, fp_a = records[0]
    digest_b, fp_b = records[1]
    assert c.retrieve(digest_a, tmp_path) is None
    assert not fp_a.exists()
    assert fp_b.exists()
    listed = {row["hash"] for row in c.list_ccr(tmp_path)}
    assert digest_a not in listed and digest_b not in listed
    # A direct sweep with no skip_recent removes what is left.
    assert c.sweep_ccr_cache(tmp_path) == 1
    assert not fp_b.exists()


def test_direct_sweep_still_reads_recent_mtime_records(tmp_path):
    now = time.time()
    old_at = now - ccr.CCR_TTL_SECONDS - 60
    # Fresh mtime but expired stored_at: only reachable when the sweep reads.
    for i in range(10):
        _write_record(tmp_path, i, stored_at=old_at, ttl=ccr.CCR_TTL_SECONDS)
    _write_record(tmp_path, 100, stored_at=now, ttl=ccr.CCR_TTL_SECONDS)

    assert c.sweep_ccr_cache(tmp_path) == 10
    remaining = {fp.stem for fp in tmp_path.glob("*.json")}
    assert remaining == {_name(100)}

def test_sweep_leaves_unrelated_json_untouched(tmp_path):
    unrelated = tmp_path / "settings.json"
    unrelated.write_text("{}", encoding="utf-8")
    invalid = tmp_path / ("a" * 24 + ".json")
    invalid.write_text("{}", encoding="utf-8")
    assert c.sweep_ccr_cache(tmp_path) == 1
    assert unrelated.exists()
    assert not invalid.exists()
    assert c.sweep_ccr_cache(tmp_path) == 0
