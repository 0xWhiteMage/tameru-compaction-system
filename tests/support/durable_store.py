"""``SimulatedDurableStore`` — durable-profile test double for C12.

A full ``StoragePort`` implementation backed by an injected append-only WAL
``bytearray``. Every mutation is framed (magic + kind + length + payload +
SHA-256) so ``recover``/``restart`` replays exactly the durable prefix:
complete frames restore state, a torn or corrupt trailing frame is
discarded, and crash points between journal-append, checkpoint-write and
commit-acknowledgement are simulated deterministically.

Test-only: never exported by ``tameru.api``.
"""
from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from typing import Any, Literal

from tameru.model.records import Checkpoint
from tameru.storage.memory import (
    MemoryStore,
    _apply_ref_epochs,
    _BlobRec,
    _CommitRec,
    _DedupRec,
    _ScopeState,
)
from tameru.storage.port import (
    BlobPolicy,
    Committed,
    JournalEntry,
    RetentionPolicy,
)

_MAGIC = b"TMR1"
_FRAME_OVERHEAD = 4 + 1 + 4 + 32

_KIND_CODES = {
    "journal": "J", "commit": "C", "blob": "B", "tombstone": "D",
    "gc": "G", "compact": "M", "retention": "R", "ref_epochs": "E",
}
_KIND_NAMES = {v: k for k, v in _KIND_CODES.items()}

FailPoint = Literal[
    "before_journal", "torn_journal", "after_journal_before_checkpoint",
    "after_verify_before_commit", "corrupt_blob",
]


class InjectedCrash(Exception):
    """Raised when a configured fault point fires mid-operation."""


def _scope_id_parts(scope_id: str) -> tuple[str | None, str]:
    """``scope_id`` is canonical JSON ``[tenant, branch]`` — decode it."""
    tenant, branch = json.loads(scope_id)
    return tenant, branch


class SimulatedDurableStore(MemoryStore):
    """``durable_fenced`` profile: WAL-backed, crash-injectable."""

    capability_profile = "durable_fenced"

    def __init__(
        self,
        wal: bytearray | bytes | None = None,
        *,
        clock: Callable[[], float] | None = None,
        bytes_quota: int = 16 * 1024 * 1024,
        max_open_snapshots: int = 8,
        max_open_exports: int = 4,
        revoked_principals: set[str] | None = None,
    ) -> None:
        super().__init__(
            clock=clock, bytes_quota=bytes_quota,
            max_open_snapshots=max_open_snapshots,
            max_open_exports=max_open_exports,
            revoked_principals=revoked_principals,
        )
        self._wal: bytearray = bytearray(wal) if wal is not None else bytearray()
        self.fail_next_at: FailPoint | None = None
        if wal:
            self._replay()

    # --------------------------------------------------------- durability

    def _frame(self, kind: str, payload: bytes) -> bytes:
        head = (_MAGIC + _KIND_CODES[kind].encode("ascii")
                + len(payload).to_bytes(4, "big"))
        return head + payload + hashlib.sha256(head + payload).digest()

    def _durable_write(self, kind: str, payload: bytes) -> None:
        fault = self.fail_next_at
        hit = (
            (fault == "before_journal" and kind == "journal")
            or (fault == "torn_journal" and kind == "journal")
            or (fault in ("after_journal_before_checkpoint",
                          "after_verify_before_commit")
                and kind == "commit")
            or (fault == "corrupt_blob" and kind == "blob")
        )
        if not hit:
            self._wal += self._frame(kind, payload)
            return
        self.fail_next_at = None
        if fault == "before_journal":
            raise InjectedCrash("before_journal")
        if fault == "torn_journal":
            frame = self._frame(kind, payload)
            self._wal += frame[: max(1, len(frame) // 2)]
            raise InjectedCrash("torn_journal")
        if fault == "corrupt_blob":
            self._wal += self._frame(kind, self._corrupt_blob_payload(payload))
            return  # silent corruption: discovered on read or replay
        raise InjectedCrash(str(fault))

    @staticmethod
    def _corrupt_blob_payload(payload: bytes) -> bytes:
        doc = json.loads(payload.decode("utf-8"))
        data = doc.get("data")
        if isinstance(data, str) and data:
            flip = "A" if data[0] != "A" else "B"
            doc["data"] = flip + data[1:]
        return json.dumps(doc, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")

    def restart(self) -> "SimulatedDurableStore":
        """Recover a fresh store from the durable WAL prefix only."""
        clone = SimulatedDurableStore(
            wal=self._wal, clock=self._clock,
            bytes_quota=self._bytes_quota,
            max_open_snapshots=self._max_open_snapshots,
            max_open_exports=self._max_open_exports,
        )
        clone._revoked_principals = set(self._revoked_principals)
        clone._min_auth_epoch = dict(self._min_auth_epoch)
        clone._handle_seq = self._handle_seq
        # Lease epochs are fencing tokens: keep the counter monotonic across
        # restart so a pre-crash epoch can never collide with a fresh one.
        for sid, old in self._scopes.items():
            new = clone._scopes.get(sid)
            if new is None:
                new = clone._scope_state_for_id(sid, old.tenant, old.branch)
            new.lease_epoch_counter = max(
                new.lease_epoch_counter, old.lease_epoch_counter)
        return clone

    @classmethod
    def recover(
        cls,
        wal: bytearray | bytes,
        *,
        clock: Callable[[], float] | None = None,
        **kwargs: Any,
    ) -> "SimulatedDurableStore":
        return cls(wal=wal, clock=clock, **kwargs)

    # ------------------------------------------------------------ replay

    def _replay(self) -> None:
        wal = bytes(self._wal)
        pos = 0
        compacts: list[tuple[_ScopeState, int]] = []
        while pos + _FRAME_OVERHEAD <= len(wal):
            if wal[pos:pos + 4] != _MAGIC:
                break
            code = chr(wal[pos + 4])
            kind = _KIND_NAMES.get(code)
            if kind is None:
                break
            length = int.from_bytes(wal[pos + 5:pos + 9], "big")
            end = pos + 9 + length
            if end + 32 > len(wal):
                break  # torn trailing frame
            payload = wal[pos + 9:end]
            digest = wal[end:end + 32]
            if hashlib.sha256(wal[pos:end]).digest() != digest:
                break  # corrupt frame: everything after is untrusted
            self._apply_frame(kind, payload, compacts)
            pos = end + 32
        for scope, through in compacts:
            scope.journal = [
                e for e in scope.journal
                if not (e.branch == scope.branch and e.revision <= through)
            ]

    def _apply_frame(
        self, kind: str, payload: bytes,
        compacts: list[tuple[_ScopeState, int]],
    ) -> None:
        doc = json.loads(payload.decode("utf-8"))
        if kind == "journal":
            return  # ordering proof only; commit frames are self-contained
        if kind == "commit":
            self._restore_commit(doc)
        elif kind == "blob":
            self._restore_blob(doc)
        elif kind == "tombstone":
            blob = self._blobs.get(doc["ref_id"])
            if blob is not None:
                blob.tombstoned = True
        elif kind == "gc":
            for ref in doc["ref_ids"]:
                self._blobs.pop(ref, None)
        elif kind == "compact":
            tenant, branch = _scope_id_parts(doc["scope_id"])
            scope = self._scope_state_for_id(doc["scope_id"], tenant, branch)
            compacts.append((scope, int(doc["through_revision"])))
        elif kind == "retention":
            tenant, branch = _scope_id_parts(doc["scope_id"])
            scope = self._scope_state_for_id(doc["scope_id"], tenant, branch)
            scope.policy = RetentionPolicy(
                default_ttl_seconds=doc["default_ttl_seconds"],
                dedup_window_seconds=doc["dedup_window_seconds"],
                dedup_window_revisions=doc["dedup_window_revisions"],
                grace_window_seconds=doc["grace_window_seconds"],
                policy_epoch=doc["policy_epoch"],
            )
        elif kind == "ref_epochs":
            tenant, branch = _scope_id_parts(doc["scope_id"])
            scope = self._scope_state_for_id(doc["scope_id"], tenant, branch)
            _apply_ref_epochs(
                scope, int(doc["revision"]),
                doc.get("dead_refs") or (), doc.get("live_refs") or ())
            binding = doc.get("dedup")
            if binding:
                dk = (doc["scope_id"], binding["session"],
                      binding["branch"], binding["idempotency_key"])
                prior = scope.dedup.get(dk)
                if prior is not None:
                    prior.fingerprint = binding["fingerprint"]

    def _restore_blob(self, doc: dict[str, Any]) -> None:
        pol = doc["policy"]
        bound_keys = set(doc.get("source_keys") or ())
        legacy_key = doc.get("source_key")
        if legacy_key:
            bound_keys.add(legacy_key)
        rec = _BlobRec(
            ref_id=doc["ref_id"], scope_id=doc["scope_id"],
            tenant=doc["tenant"], branch=doc["branch"], digest=doc["digest"],
            size_bytes=doc["size_bytes"],
            data=base64.b64decode(doc["data"]),
            block_digests=tuple(doc["block_digests"]),
            policy=BlobPolicy(
                ttl_seconds=pol["ttl_seconds"], pinned=pol["pinned"],
                legal_hold=pol["legal_hold"],
                retention_class=pol["retention_class"],
                source_key=pol["source_key"],
            ),
            created_at=doc["created_at"], grace_until=doc["grace_until"],
            expires_at=doc["expires_at"], source_keys=bound_keys,
        )
        prior = self._blobs.get(rec.ref_id)
        if prior is not None:
            # a rewritten blob frame (e.g. a pin upgrade) must not undo
            # a tombstone an earlier frame established — commit
            # back-references live on the scope and are rebuilt from
            # commit frames, so there is nothing to carry over here
            rec.tombstoned = prior.tombstoned
        self._blobs[rec.ref_id] = rec
        if bound_keys:
            scope = self._scope_state_for_id(
                rec.scope_id, rec.tenant, rec.branch)
            for key in bound_keys:
                scope.source_keys[key] = (rec.digest, rec.ref_id)

    def _restore_commit(self, doc: dict[str, Any]) -> None:
        c, j, d = doc["commit"], doc["journal"], doc["dedup"]
        scope = self._scope_state_for_id(
            doc["scope_id"], doc["tenant"], doc["branch"])
        checkpoint = Checkpoint.from_dict(c["checkpoint"])
        entry = JournalEntry(
            seq=j["seq"], commit_id=j["commit_id"],
            idempotency_key=j["idempotency_key"], branch=j["branch"],
            revision=j["revision"],
            checkpoint_digest=j["checkpoint_digest"],
            principal=j["principal"], timestamp=j["timestamp"],
        )
        rec = _CommitRec(
            commit_id=c["commit_id"], branch=c["branch"],
            revision=c["revision"], parent_revision=c["parent_revision"],
            parent_digest=c["parent_digest"], checkpoint=checkpoint,
            referenced_blobs=tuple(c["referenced_blobs"]),
            merged_branches=tuple(c["merged_branches"]),
            fork_parent_branch=c["fork_parent_branch"],
            is_fork=c["is_fork"], journal_seq=c["journal_seq"],
            timestamp=c["timestamp"],
        )
        scope.journal_seq = max(scope.journal_seq, entry.seq)
        scope.journal.append(entry)
        scope.commits[(c["branch"], c["revision"])] = rec
        scope.branch_heads[c["branch"]] = rec
        # Backrefs live on the scope, so they attach even when the blob
        # frame has not replayed yet (GC-then-restore ordering). They are
        # keyed by commit identity ``(branch, revision)`` — the same
        # identity ``commit`` records — so replay rebuilds exactly what
        # the live path wrote.
        for ref in rec.referenced_blobs:
            scope.blob_backrefs.setdefault(ref, set()).add(
                (c["branch"], c["revision"]))
        committed = Committed(
            commit_id=c["commit_id"], branch=c["branch"],
            revision=c["revision"], checkpoint=checkpoint,
            journal_seq=entry.seq, deduplicated=False,
        )
        dk = (doc["scope_id"], d["session"], c["branch"],
              d["idempotency_key"])
        scope.dedup[dk] = _DedupRec(
            committed=committed, fingerprint=d.get("fingerprint"),
            created_at=d["created_at"], journal_seq=d["journal_seq"])
        # Commit-carried tombstone epochs replay at the commit's own
        # revision — absent keys mean a pre-tombstone frame.
        _apply_ref_epochs(
            scope, c["revision"],
            doc.get("dead_refs") or (), doc.get("live_refs") or ())
