"""WP-P1-02 conformance runner: replays the language-neutral storage vectors.

``src/tameru/storage/conformance/vectors.json`` is the single source of truth
other harnesses (Hermes host route, DSH TypeScript, tameru-store Rust) replay
through their own runners. This file interprets the versioned step notation:

* ``principals`` mint ``AuthContext``s via ``tests/support/auth.py`` (or an
  inline ``auth`` object per step);
* ``"$name"`` / ``"$name.field"`` references previously saved step results;
* ``"sha256:<text>"`` expands to the hex SHA-256 of ``<text>`` (UTF-8) so
  digests stay compact and deterministic in every language;
* ``expect`` asserts the closed outcome vocabulary — ``rejected`` with a
  ``reason`` (plus optional ``detail``/``missing_right``), ``committed``,
  ``blob``, ``bytes``, ``lease``, ``checkpoint``, ``heads``, ``journal_page``,
  ``snapshot_handle``, ``export_id``, ``export_page``, ``usage``,
  ``gc_report``, ``retention``, ``dead_refs``, ``bool``, ``int`` or
  ``ok``.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import tameru.storage
from support.auth import mint_auth
from support.durable_store import InjectedCrash, SimulatedDurableStore
from tameru.foundation.canonical_json import canonical_bytes
from tameru.foundation.digest import sha256_bytes, sha256_canonical, sha256_text
from tameru.model.records import Checkpoint
from tameru.storage import (
    BlobPolicy,
    BlobRef,
    Committed,
    JournalPage,
    Lease,
    Rejected,
    RetentionPolicy,
    ScopeKey,
    SnapshotHandle,
    StoreCommitRequest,
)
from tameru.storage.memory import MemoryStore

VECTORS_PATH = (
    Path(tameru.storage.__file__).with_name("conformance") / "vectors.json"
)

_FULL_RIGHTS = [
    "read", "write", "commit", "blob_write", "lease", "delete",
    "journal_compact", "retention_apply", "gc", "export", "import",
    "restore", "journal", "admin",
]


def _vectors() -> list[dict[str, Any]]:
    doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert doc["schema"] == "tameru.storage-conformance/1"
    return list(doc["vectors"])


def _resolve(value: Any, vars_: dict[str, Any]) -> Any:
    if isinstance(value, str):
        if value.startswith("$"):
            parts = value[1:].split(".")
            obj: Any = vars_[parts[0]]
            for part in parts[1:]:
                obj = obj[int(part)] if part.isdigit() else getattr(obj, part)
            return obj
        if value.startswith("sha256:"):
            return sha256_text(value[len("sha256:"):])
        return value
    if isinstance(value, dict):
        return {k: _resolve(v, vars_) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve(v, vars_) for v in value]
    return value


def _scope(d: dict[str, Any]) -> ScopeKey:
    return ScopeKey(
        tenant=d.get("tenant"), branch=d["branch"],
        session=d.get("session", "default"),
    )


def _auth(step: dict[str, Any], principals: dict[str, Any]) -> Any:
    spec = step.get("auth", "full")
    if isinstance(spec, str):
        spec = principals.get(spec, {"principal": spec, "rights": _FULL_RIGHTS,
                                     "branch": "main"})
    return mint_auth(
        principal=spec["principal"], rights=spec.get("rights", _FULL_RIGHTS),
        branch=spec.get("branch", "main"), tenant=spec.get("tenant"),
        epoch=spec.get("epoch", 1),
    )


def _bytes_of(value: Any) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, dict):
        if "hex" in value:
            return bytes.fromhex(value["hex"])
        if "b64" in value:
            return base64.b64decode(value["b64"])
    raise AssertionError(f"bad bytes literal: {value!r}")


def _commit_request(d: dict[str, Any]) -> StoreCommitRequest:
    cp_d = dict(d["checkpoint"])
    cp_d.setdefault("schema", "tameru.checkpoint/1")
    cp = Checkpoint.from_dict(cp_d)
    payload = d.get("payload_digest_override")
    if payload is None:
        payload = sha256_canonical(cp.to_dict())
    return StoreCommitRequest(
        commit_id=d["commit_id"], idempotency_key=d["idempotency_key"],
        scope=_scope(d["scope"]), branch=d["branch"],
        parent_revision=d.get("parent_revision"),
        parent_digest=d.get("parent_digest"), checkpoint=cp,
        payload_digest=payload, lease_epoch=d["lease_epoch"],
        policy_epoch=d["policy_epoch"],
        referenced_blobs=tuple(d.get("referenced_blobs", ())),
        is_fork=d.get("is_fork", False),
        fork_parent_branch=d.get("fork_parent_branch"),
        merged_branches=tuple(d.get("merged_branches", ())),
        dead_refs=frozenset(d.get("dead_refs", ())),
        live_refs=frozenset(d.get("live_refs", ())),
    )


def _expect(result: Any, expect: dict[str, Any]) -> None:
    kind = expect["type"]
    if kind == "rejected":
        assert isinstance(result, Rejected), f"expected Rejected, got {result!r}"
        assert result.reason == expect["reason"], (
            f"reason {result.reason!r} != {expect['reason']!r} ({result.detail})")
        if "detail" in expect:
            assert result.detail == expect["detail"], (
                f"detail {result.detail!r} != {expect['detail']!r}")
        if "missing_right" in expect:
            assert result.missing_right == expect["missing_right"]
        return
    assert not isinstance(result, Rejected), f"unexpected Rejected: {result!r}"
    if kind == "committed":
        assert isinstance(result, Committed)
        if "revision" in expect:
            assert result.revision == expect["revision"]
        if "deduplicated" in expect:
            assert result.deduplicated is expect["deduplicated"]
        if "journal_seq" in expect:
            assert result.journal_seq == expect["journal_seq"]
    elif kind == "blob":
        from tameru.storage import BlobRef

        assert isinstance(result, BlobRef)
        if "size_bytes" in expect:
            assert result.size_bytes == expect["size_bytes"]
        if "ref_id" in expect:
            assert result.ref_id == expect["ref_id"]
    elif kind == "bytes":
        assert isinstance(result, bytes)
        assert result == _bytes_of(expect["data"])
    elif kind == "lease":
        assert isinstance(result, Lease)
        if "epoch" in expect:
            assert result.epoch == expect["epoch"]
        if "holder" in expect:
            assert result.holder == expect["holder"]
    elif kind == "checkpoint":
        assert isinstance(result, Checkpoint)
        if "state_digest" in expect:
            assert result.state_digest == expect["state_digest"]
        if "checkpoint_id" in expect:
            assert result.checkpoint_id == expect["checkpoint_id"]
    elif kind == "heads":
        assert isinstance(result, dict)
        assert sorted(result) == expect["branches"]
        for branch, digest in expect.get("state_digests", {}).items():
            assert result[branch].state_digest == digest
    elif kind == "journal_page":
        assert isinstance(result, JournalPage)
        assert len(result.entries) == expect["count"]
        if "next_since" in expect:
            assert result.next_since == expect["next_since"]
    elif kind == "snapshot_handle":
        assert isinstance(result, SnapshotHandle)
    elif kind == "export_id":
        assert isinstance(result, str) and result
    elif kind == "export_page":
        from tameru.storage import ExportPage

        assert isinstance(result, ExportPage)
        if "count" in expect:
            assert len(result.checkpoints) == expect["count"]
        if "done" in expect:
            assert result.done is expect["done"]
        if "next_cursor" in expect:
            assert result.next_cursor == expect["next_cursor"]
    elif kind == "usage":
        from tameru.storage import Usage

        assert isinstance(result, Usage)
        for field_name in ("bytes_used", "bytes_quota", "blob_count",
                           "checkpoint_count", "open_snapshots",
                           "open_exports"):
            if field_name in expect:
                assert getattr(result, field_name) == expect[field_name]
    elif kind == "gc_report":
        from tameru.storage import GCReport

        assert isinstance(result, GCReport)
        for field_name in ("reclaimed_blobs", "reclaimed_bytes",
                           "retained_roots"):
            if field_name in expect:
                assert getattr(result, field_name) == expect[field_name]
    elif kind == "retention":
        assert isinstance(result, RetentionPolicy)
        if "policy_epoch" in expect:
            assert result.policy_epoch == expect["policy_epoch"]
    elif kind == "dead_refs":
        assert isinstance(result, frozenset), f"expected frozenset, got {result!r}"
        assert result == frozenset(expect["refs"]), (
            f"dead refs {sorted(result)!r} != {expect['refs']!r}")
    elif kind == "bool":
        assert result is expect["value"]
    elif kind == "int":
        assert result == expect["value"]
    elif kind == "ok":
        pass
    else:
        raise AssertionError(f"unknown expect type: {kind!r}")


def _run_step(store: Any, step: dict[str, Any], ctx: dict[str, Any]) -> None:
    resolved = _resolve(step, ctx["vars"])
    op = resolved["op"]
    auth = _auth(resolved, ctx["principals"])
    expect = resolved.get("expect", {"type": "ok"})

    def call() -> Any:
        if op == "put_blob":
            policy = resolved.get("policy")
            return store.put_blob(
                auth, _scope(resolved["scope"]), _bytes_of(resolved["data"]),
                BlobPolicy(**policy) if policy else None)
        if op == "read_range":
            return store.read_range(
                auth, resolved["ref"], resolved.get("start", 0),
                resolved.get("end"),
                pin_parent_digest=resolved.get("pin_parent_digest"))
        if op == "commit":
            return store.commit(auth, _commit_request(resolved["request"]))
        if op == "record_dead_refs":
            return store.record_dead_refs(
                auth, _scope(resolved["scope"]),
                frozenset(resolved.get("dead_refs", ())),
                live_refs=frozenset(resolved.get("live_refs", ())),
                revision=resolved.get("revision"))
        if op == "scope_dead_refs":
            return store.scope_dead_refs(auth, _scope(resolved["scope"]))
        if op == "get_checkpoint":
            return store.get_checkpoint(
                auth, _scope(resolved["scope"]), resolved.get("rev"),
                pin_parent_digest=resolved.get("pin_parent_digest"))
        if op == "journal":
            return store.journal(
                auth, _scope(resolved["scope"]), resolved.get("since", 0),
                resolved.get("page_limit", 50))
        if op == "journal_compact":
            return store.journal_compact(
                auth, _scope(resolved["scope"]),
                resolved["through_revision"])
        if op == "acquire_lease":
            return store.acquire_lease(
                auth, _scope(resolved["scope"]),
                resolved.get("ttl_seconds", 30.0))
        if op == "renew_lease":
            return store.renew_lease(
                auth, _scope(resolved["scope"]), resolved["epoch"],
                resolved.get("ttl_seconds", 30.0))
        if op == "release_lease":
            return store.release_lease(
                auth, _scope(resolved["scope"]), resolved["epoch"])
        if op == "delete":
            return store.delete(auth, resolved["ref"])
        if op == "gc":
            return store.gc(
                auth, _scope(resolved["scope"]),
                frozenset(resolved.get("live_refs", ())))
        if op == "snapshot":
            return store.snapshot(auth, _scope(resolved["scope"]))
        if op == "close_snapshot":
            return store.close_snapshot(auth, resolved["snapshot_id"])
        if op == "heads":
            return store.heads(auth, _scope(resolved["scope"]))
        if op == "usage":
            return store.usage(auth, _scope(resolved["scope"]))
        if op == "begin_export":
            return store.begin_export(auth, _scope(resolved["scope"]))
        if op == "read_export_page":
            return store.read_export_page(
                auth, resolved["export_id"], resolved.get("cursor", 0),
                resolved.get("page_limit", 50))
        if op == "close_export":
            return store.close_export(auth, resolved["export_id"])
        if op == "apply_retention":
            return store.apply_retention(
                auth, _scope(resolved["scope"]),
                RetentionPolicy(**resolved["policy"]))
        if op == "advance_clock":
            ctx["clock"][0] += resolved["seconds"]
            return True
        if op == "revoke_principal":
            store.revoke_principal(resolved["principal"])
            return True
        if op == "inject_fault":
            store.fail_next_at = resolved["at"]
            return True
        if op == "restart":
            ctx["store"] = store.restart()
            return True
        if op == "corrupt_blob":
            blob = store._blobs[resolved["ref"]]
            data = bytearray(blob.data)
            data[0] ^= 0xFF
            blob.data = bytes(data)
            return True
        raise AssertionError(f"unknown op: {op!r}")

    if expect.get("type") == "crash":
        with pytest.raises(InjectedCrash):
            call()
    else:
        result = call()
        _expect(result, expect)
        if "save" in resolved:
            ctx["vars"][resolved["save"]] = result


def _make_store(profile: str, clock: list[float],
                cfg: dict[str, Any]) -> Any:
    kwargs = dict(cfg.get("store", {}))
    if profile == "volatile":
        return MemoryStore(clock=lambda: clock[0], **kwargs)
    if profile == "durable_fenced":
        return SimulatedDurableStore(
            bytearray(), clock=lambda: clock[0], **kwargs)
    raise AssertionError(f"no runner for profile {profile!r}")


_CASES = [
    (v, p)
    for v in _vectors()
    for p in v["profiles"]
]


@pytest.mark.parametrize(
    "vector,profile", _CASES,
    ids=[f"{v['id']}[{p}]" for v, p in _CASES],
)
def test_storage_conformance_vector(vector: dict[str, Any],
                                    profile: str) -> None:
    clock = [0.0]
    ctx: dict[str, Any] = {
        "clock": clock,
        "store": _make_store(profile, clock, vector),
        "vars": {},
        "principals": vector.get("principals", {}),
    }
    for step in vector["steps"]:
        _run_step(ctx["store"], step, ctx)


def test_atomic_dead_refs_adapters_declare_and_apply_the_contract() -> None:
    """``atomic_dead_refs = True`` is a promise, not a label: an adapter
    exposing it must apply commit-carried ``dead_refs``/``live_refs`` at
    the commit's own revision with the same max-ordered dead-wins-tie
    semantics ``record_dead_refs`` uses. The conformance vectors replay
    this behaviour against every registered profile, so an adapter
    cannot claim the contract without honouring it."""
    clock = [0.0]
    for make in (
        lambda: MemoryStore(clock=lambda: clock[0]),
        lambda: SimulatedDurableStore(bytearray(), clock=lambda: clock[0]),
    ):
        store = make()
        assert store.atomic_dead_refs is True
        auth = mint_auth("writer", _FULL_RIGHTS)
        scope = ScopeKey(tenant=None, branch="main", session="s1")
        lease = store.acquire_lease(auth, scope)
        assert isinstance(lease, Lease)

        def commit(cid: str, key: str, parent_rev: int | None,
                   parent_digest: str | None, cp_id: str, seq: int,
                   **tombstones: Any) -> Committed:
            cp = Checkpoint(
                checkpoint_id=cp_id, branch="main",
                state_digest=sha256_text(cp_id), created_seq=seq,
                record_count=seq)
            res = store.commit(auth, StoreCommitRequest(
                commit_id=cid, idempotency_key=key, scope=scope,
                branch="main", parent_revision=parent_rev,
                parent_digest=parent_digest, checkpoint=cp,
                payload_digest=sha256_canonical(cp.to_dict()),
                lease_epoch=lease.epoch, policy_epoch=1, **tombstones))
            assert isinstance(res, Committed), res
            return res

        commit("c1", "k1", None, None, "cp1", 1,
               dead_refs=frozenset({"ref-a"}), live_refs=frozenset({"ref-b"}))
        dead = store.scope_dead_refs(auth, scope)
        assert dead == frozenset({"ref-a"})
        # A later commit's live epoch clears the dead marker; a stale
        # record_dead_refs revision cannot move either epoch backwards.
        commit("c2", "k2", 1, sha256_text("cp1"), "cp2", 2,
               live_refs=frozenset({"ref-a"}))
        assert store.scope_dead_refs(auth, scope) == frozenset()
        assert store.record_dead_refs(
            auth, scope, frozenset({"ref-a"}),
            live_refs=frozenset({"ref-b"}), revision=1) is True
        assert store.scope_dead_refs(auth, scope) == frozenset()


def _pre_tombstone_fingerprint(req: StoreCommitRequest) -> str:
    """The fingerprint payload ``memory.py`` used before commit-carried
    tombstones: the eight-field canonical array with no tombstone lists."""
    return sha256_bytes(canonical_bytes([
        req.commit_id, req.parent_revision, req.parent_digest,
        req.payload_digest, list(req.referenced_blobs),
        req.is_fork, req.fork_parent_branch,
        list(req.merged_branches),
    ]))


def _tombstone_fingerprint(req: StoreCommitRequest) -> str:
    """The tombstone-aware fingerprint payload when deltas are present."""
    return sha256_bytes(canonical_bytes([
        req.commit_id, req.parent_revision, req.parent_digest,
        req.payload_digest, list(req.referenced_blobs),
        req.is_fork, req.fork_parent_branch,
        list(req.merged_branches),
        sorted(set(req.dead_refs)), sorted(set(req.live_refs)),
    ]))


def _wal_without_commit_fingerprint(wal: bytearray) -> bytearray:
    """Rewrite commit frames as a pre-migration build wrote them: the
    dedup payload carries no ``fingerprint`` key."""
    frames = bytearray()
    pos = 0
    while pos + 41 <= len(wal):
        if bytes(wal[pos:pos + 4]) != b"TMR1":
            break
        kind = bytes(wal[pos + 4:pos + 5])
        length = int.from_bytes(wal[pos + 5:pos + 9], "big")
        end = pos + 9 + length
        if end + 32 > len(wal):
            break
        payload = bytes(wal[pos + 9:end])
        if kind == b"C":
            doc = json.loads(payload.decode("utf-8"))
            doc["dedup"].pop("fingerprint", None)
            payload = json.dumps(
                doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        head = b"TMR1" + kind + len(payload).to_bytes(4, "big")
        frames += head + payload + hashlib.sha256(head + payload).digest()
        pos = end + 32
    return frames


def test_empty_tombstone_commit_keeps_pre_tombstone_fingerprint() -> None:
    """Upgrade contract: with both tombstone lists empty the idempotency
    fingerprint stays byte-identical to the pre-tombstone payload, so a
    dedup row an older build wrote still replays the original commit
    after restart instead of answering ``idempotency_conflict`` — while a
    genuinely different request under the same key, including one that
    only adds tombstone deltas, still conflicts. The first legacy replay
    carrying deltas binds that request: an identical retry stays
    deduplicated, while changed dead_refs/live_refs conflict before and
    after restart."""
    clock = [0.0]
    for make_store, durable in (
        (lambda: MemoryStore(clock=lambda: clock[0]), False),
        (lambda: SimulatedDurableStore(
            bytearray(), clock=lambda: clock[0]), True),
    ):
        store = make_store()
        auth = mint_auth("writer", _FULL_RIGHTS)
        scope = ScopeKey(tenant=None, branch="main", session="s1")
        lease = store.acquire_lease(auth, scope)
        assert isinstance(lease, Lease)

        cp = Checkpoint(
            checkpoint_id="cp1", branch="main",
            state_digest=sha256_text("cp1"), created_seq=1, record_count=1)
        req = StoreCommitRequest(
            commit_id="c1", idempotency_key="k1", scope=scope,
            branch="main", parent_revision=None, parent_digest=None,
            checkpoint=cp, payload_digest=sha256_canonical(cp.to_dict()),
            lease_epoch=lease.epoch, policy_epoch=1)
        first = store.commit(auth, req)
        assert isinstance(first, Committed) and not first.deduplicated

        # The stored fingerprint IS the pre-tombstone payload — exactly
        # what an older build wrote for this same request.
        st = store._scope_state(scope)
        dk = (st.scope_id, scope.session, "main", "k1")
        prior = st.dedup[dk]
        assert prior.fingerprint == _pre_tombstone_fingerprint(req)

        if durable:
            store = store.restart()
        again = store.commit(auth, req)
        assert isinstance(again, Committed)
        assert again.deduplicated and again.revision == first.revision

        # Normal USER/USER_PIN ingests now always carry non-empty live_refs;
        # replaying such a request against a pre-tombstone eight-field row
        # must still dedup and apply the carried deltas at the stored revision.
        normal_replay = replace(
            req,
            dead_refs=frozenset({"ref-dead"}),
            live_refs=frozenset({"ref-live"}),
        )
        replayed = store.commit(auth, normal_replay)
        assert isinstance(replayed, Committed)
        assert replayed.deduplicated and replayed.revision == first.revision
        st = store._scope_state(scope)
        assert st.dead_ref_epoch.get("ref-dead") == first.revision
        assert st.live_ref_epoch.get("ref-live") == first.revision
        assert "ref-dead" in store.scope_dead_refs(auth, scope)
        bound = st.dedup[dk].fingerprint
        assert bound == _tombstone_fingerprint(normal_replay)
        assert bound != _pre_tombstone_fingerprint(req)

        def check_binding(current: Any) -> None:
            same = current.commit(auth, normal_replay)
            assert isinstance(same, Committed)
            assert same.deduplicated and same.revision == first.revision
            for changed in (
                replace(normal_replay,
                        dead_refs=frozenset({"ref-other"})),
                replace(normal_replay,
                        live_refs=frozenset({"ref-other"})),
                req,
            ):
                res = current.commit(auth, changed)
                assert isinstance(res, Rejected)
                assert (res.reason, res.detail) == (
                    "malformed", "idempotency_conflict")
            state = current._scope_state(scope)
            assert state.dedup[dk].fingerprint == bound
            assert state.dead_ref_epoch.get("ref-dead") == first.revision
            assert state.live_ref_epoch.get("ref-live") == first.revision
            assert "ref-other" not in state.dead_ref_epoch
            assert "ref-other" not in state.live_ref_epoch
            assert current.scope_dead_refs(auth, scope) == frozenset(
                {"ref-dead"})

        check_binding(store)
        if durable:
            store = store.restart()
            st = store._scope_state(scope)
            assert st.dedup[dk].fingerprint == bound
            assert st.dead_ref_epoch.get("ref-dead") == first.revision
            assert st.live_ref_epoch.get("ref-live") == first.revision
            assert "ref-dead" in store.scope_dead_refs(auth, scope)
            check_binding(store)

        for bad in (replace(req, commit_id="c2"),):
            res = store.commit(auth, bad)
            assert isinstance(res, Rejected)
            assert res.reason == "malformed"
            assert res.detail == "idempotency_conflict"


def test_null_fingerprint_row_empty_replay_and_delta_rejection_parity() -> None:
    """Pre-migration NULL-fingerprint rows replay an empty-delta request
    (fail-open on legacy data only) but reject tombstone deltas instead of
    silently dropping them — the same contract as Rust ``SqliteStore``."""
    clock = [0.0]
    for make_store, durable in (
        (lambda: MemoryStore(clock=lambda: clock[0]), False),
        (lambda: SimulatedDurableStore(
            bytearray(), clock=lambda: clock[0]), True),
    ):
        store = make_store()
        auth = mint_auth("writer", _FULL_RIGHTS)
        scope = ScopeKey(tenant=None, branch="main", session="s1")
        lease = store.acquire_lease(auth, scope)
        assert isinstance(lease, Lease)
        cp = Checkpoint(
            checkpoint_id="cp1", branch="main",
            state_digest=sha256_text("cp1"), created_seq=1, record_count=1)
        req = StoreCommitRequest(
            commit_id="c1", idempotency_key="k1", scope=scope,
            branch="main", parent_revision=None, parent_digest=None,
            checkpoint=cp, payload_digest=sha256_canonical(cp.to_dict()),
            lease_epoch=lease.epoch, policy_epoch=1)
        first = store.commit(auth, req)
        assert isinstance(first, Committed)
        st = store._scope_state(scope)
        dk = (st.scope_id, scope.session, "main", "k1")
        if durable:
            # Simulate a pre-migration WAL whose commit frame predates the
            # dedup fingerprint field.
            patched = _wal_without_commit_fingerprint(store._wal)
            store = SimulatedDurableStore.recover(
                patched, clock=lambda: clock[0])
        else:
            st.dedup[dk].fingerprint = None
        assert store._scope_state(scope).dedup[dk].fingerprint is None

        empty = store.commit(auth, req)
        assert isinstance(empty, Committed)
        assert empty.deduplicated and empty.revision == first.revision
        for changed in (
            replace(req, dead_refs=frozenset({"ref-dead"})),
            replace(req, live_refs=frozenset({"ref-live"})),
        ):
            res = store.commit(auth, changed)
            assert isinstance(res, Rejected)
            assert (res.reason, res.detail) == (
                "malformed", "idempotency_conflict")
        assert store.scope_dead_refs(auth, scope) == frozenset()
        assert not store._scope_state(scope).dead_ref_epoch
        assert not store._scope_state(scope).live_ref_epoch


def test_tombstone_aware_fingerprint_binds_exact_deltas() -> None:
    clock = [0.0]
    for make_store, durable in (
        (lambda: MemoryStore(clock=lambda: clock[0]), False),
        (lambda: SimulatedDurableStore(
            bytearray(), clock=lambda: clock[0]), True),
    ):
        store = make_store()
        auth = mint_auth("writer", _FULL_RIGHTS)
        scope = ScopeKey(tenant=None, branch="main", session="s1")
        lease = store.acquire_lease(auth, scope)
        assert isinstance(lease, Lease)
        cp = Checkpoint(
            checkpoint_id="cp1", branch="main",
            state_digest=sha256_text("cp1"), created_seq=1, record_count=1)
        req = StoreCommitRequest(
            commit_id="c1", idempotency_key="k1", scope=scope,
            branch="main", parent_revision=None, parent_digest=None,
            checkpoint=cp, payload_digest=sha256_canonical(cp.to_dict()),
            lease_epoch=lease.epoch, policy_epoch=1,
            dead_refs=frozenset({"ref-a"}), live_refs=frozenset({"ref-b"}))
        first = store.commit(auth, req)
        assert isinstance(first, Committed) and not first.deduplicated
        st = store._scope_state(scope)
        prior = st.dedup[(st.scope_id, scope.session, "main", "k1")]
        assert prior.fingerprint != _pre_tombstone_fingerprint(req)
        if durable:
            store = store.restart()
        same = store.commit(auth, req)
        assert isinstance(same, Committed) and same.deduplicated
        for changed in (
            replace(req, dead_refs=frozenset({"ref-c"})),
            replace(req, live_refs=frozenset({"ref-c"})),
        ):
            res = store.commit(auth, changed)
            assert isinstance(res, Rejected)
            assert (res.reason, res.detail) == ("malformed", "idempotency_conflict")
        assert store.scope_dead_refs(auth, scope) == frozenset({"ref-a"})


def test_closed_handles_release_payload_references() -> None:
    """Closing a snapshot/export must drop its payload references while a
    repeated close still returns ``False`` — bounded resource use, not just
    an open-handle flag."""
    clock = [0.0]
    store = MemoryStore(clock=lambda: clock[0])
    auth = mint_auth("writer", _FULL_RIGHTS)
    scope = ScopeKey(tenant=None, branch="main", session="s1")
    blob = store.put_blob(auth, scope, b"export-me")
    assert isinstance(blob, BlobRef)
    lease = store.acquire_lease(auth, scope)
    assert isinstance(lease, Lease)
    cp = Checkpoint(
        checkpoint_id="cp1", branch="main", state_digest=sha256_text("cp1"),
        created_seq=1, record_count=1)
    committed = store.commit(auth, StoreCommitRequest(
        commit_id="c1", idempotency_key="k1", scope=scope, branch="main",
        parent_revision=None, parent_digest=None, checkpoint=cp,
        payload_digest=sha256_canonical(cp.to_dict()),
        lease_epoch=lease.epoch, policy_epoch=1,
        referenced_blobs=(blob.ref_id,)))
    assert isinstance(committed, Committed)

    snap = store.snapshot(auth, scope)
    assert isinstance(snap, SnapshotHandle)
    assert snap.pinned_refs
    sid = snap.snapshot_id
    assert store._snapshots[sid].pinned_refs == snap.pinned_refs
    assert store.close_snapshot(auth, sid) is True
    assert store._snapshots[sid].pinned_refs == frozenset()
    assert store.close_snapshot(auth, sid) is False

    exp_id = store.begin_export(auth, scope)
    assert isinstance(exp_id, str)
    erec = store._exports[exp_id]
    assert erec.entries and erec.pinned_refs
    assert store.close_export(auth, exp_id) is True
    assert erec.entries == [] and erec.pinned_refs == frozenset()
    assert store.close_export(auth, exp_id) is False
    assert store.read_export_page(auth, exp_id) == Rejected(
        "malformed", detail="export_closed")
