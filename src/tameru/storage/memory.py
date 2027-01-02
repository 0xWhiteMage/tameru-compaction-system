"""``MemoryStore`` — the volatile-profile ``StoragePort`` implementation.

Self-enforcing: every call validates the ``AuthContext`` rights vocabulary,
revocation/epoch fencing and scope membership before any dedup lookup or
state access. Blobs are content-addressed *within* a scope, stored as
4 KiB blocks with per-block SHA-256 digests verified on every read range.
Bounded by ``bytes_quota``: eviction under pressure reclaims only
unprotected blobs and reports ``quota_exceeded`` observably when only
pinned/GC-root refs remain.
"""
from __future__ import annotations

import base64
import json
import math
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

from ..foundation.canonical_json import canonical_bytes
from ..foundation.digest import sha256_bytes
from ..model.records import AuthContext, Checkpoint
from .port import (
    STORAGE_RIGHTS,
    BlobPolicy,
    BlobRef,
    Committed,
    ExportPage,
    GCReport,
    JournalEntry,
    JournalPage,
    Lease,
    Rejected,
    RetentionPolicy,
    ScopeKey,
    SnapshotHandle,
    StoreCommitRequest,
    Usage,
)

_BLOCK = 4096
_PAGE_CAP = 500
_HEX64 = frozenset("0123456789abcdef")


def _scope_id(key: ScopeKey) -> str:
    """Canonical opaque scope id for ``(tenant, branch)`` — session excluded:
    it binds commit idempotency, not the data partition."""
    return canonical_bytes([key.tenant, key.branch]).decode("utf-8")


def _is_hex64(value: str | None) -> bool:
    return value is not None and len(value) == 64 and set(value) <= _HEX64


def _bad_finite(value: object) -> bool:
    """True when ``value`` is not a finite real number. ``bool`` counts as
    bad — ``True`` is an int in Python but never a duration or a size."""
    return (isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value))


def _bad_int(value: object) -> bool:
    """True when ``value`` is not a plain ``int`` — ``bool`` and ``float``
    must not slip through ``<``/``==`` comparisons as integers."""
    return isinstance(value, bool) or not isinstance(value, int)


def _retention_pinned(policy: BlobPolicy) -> bool:
    """Any non-default retention class is a retention pin: delete refuses
    ``pinned`` and GC never reclaims the object."""
    return policy.retention_class not in ("", "default")


def _merge_dedup_policy(
    stored: BlobPolicy, requested: BlobPolicy
) -> BlobPolicy | None:
    """Strongest-wins reconciliation for dedup reuse: ``pinned`` and
    ``legal_hold`` OR together, a non-default ``retention_class``
    upgrades a default one, and ``ttl_seconds`` keeps the longer
    retention — ``None`` (never expires) beats any finite value. Two
    different non-default classes cannot be ordered, so the reuse is
    rejected (``None``) rather than acknowledge a weaker request
    silently."""
    stored_class = _retention_pinned(stored)
    requested_class = _retention_pinned(requested)
    if (stored_class and requested_class
            and stored.retention_class != requested.retention_class):
        return None
    ttl = (None if stored.ttl_seconds is None
           or requested.ttl_seconds is None
           else max(stored.ttl_seconds, requested.ttl_seconds))
    return replace(
        stored,
        pinned=stored.pinned or requested.pinned,
        legal_hold=stored.legal_hold or requested.legal_hold,
        retention_class=(stored.retention_class if stored_class
                         else requested.retention_class),
        ttl_seconds=ttl,
    )


def _block_digests(data: bytes) -> tuple[str, ...]:
    return tuple(
        sha256_bytes(data[i:i + _BLOCK])
        for i in range(0, len(data), _BLOCK)
    ) or (sha256_bytes(b""),)


def _apply_ref_epochs(
    scope: "_ScopeState",
    epoch: int,
    dead_refs: Iterable[str],
    live_refs: Iterable[str],
) -> None:
    """Max-ordered scope tombstone epochs shared by ``record_dead_refs``,
    commit-carried tombstones and WAL replay: dead wins ties and any
    ref present in both sets; ``tombstone_epoch`` tracks the highest
    epoch seen so ``revision=None`` calls stay monotonic."""
    if not dead_refs and not live_refs:
        return
    scope.tombstone_epoch = max(scope.tombstone_epoch, epoch)
    dead_set = set(dead_refs)
    for ref_id in dead_set:
        if epoch >= scope.dead_ref_epoch.get(ref_id, -1):
            scope.dead_ref_epoch[ref_id] = epoch
    for ref_id in live_refs:
        if (ref_id not in dead_set
                and epoch >= scope.live_ref_epoch.get(ref_id, -1)):
            scope.live_ref_epoch[ref_id] = epoch


@dataclass
class _BlobRec:
    ref_id: str
    scope_id: str
    tenant: str | None
    branch: str
    digest: str
    size_bytes: int
    data: bytes
    block_digests: tuple[str, ...]
    policy: BlobPolicy
    created_at: float
    grace_until: float
    expires_at: float | None
    source_keys: set[str] = field(default_factory=set)
    tombstoned: bool = False


@dataclass
class _CommitRec:
    commit_id: str
    branch: str
    revision: int
    parent_revision: int | None
    parent_digest: str | None
    checkpoint: Checkpoint
    referenced_blobs: tuple[str, ...]
    merged_branches: tuple[str, ...]
    fork_parent_branch: str | None
    is_fork: bool
    journal_seq: int
    timestamp: float


@dataclass
class _DedupRec:
    committed: Committed
    fingerprint: str | None
    created_at: float
    journal_seq: int


@dataclass
class _LeaseRec:
    holder: str
    epoch: int
    expires_at: float


@dataclass
class _SnapshotRec:
    snapshot_id: str
    scope_id: str
    tenant: str | None
    branch: str
    opener: str
    revision: int
    pinned_refs: frozenset[str]
    closed: bool = False


@dataclass
class _ExportRec:
    export_id: str
    scope_id: str
    tenant: str | None
    branch: str
    revision: int
    entries: list[tuple[Checkpoint, tuple[str, ...]]]
    pinned_refs: frozenset[str]
    closed: bool = False


@dataclass
class _ScopeState:
    scope_id: str
    tenant: str | None
    branch: str
    policy: RetentionPolicy = field(default_factory=RetentionPolicy)
    journal: list[JournalEntry] = field(default_factory=list)
    journal_seq: int = 0
    branch_heads: dict[str, _CommitRec] = field(default_factory=dict)
    commits: dict[tuple[str, int], _CommitRec] = field(default_factory=dict)
    dedup: dict[tuple[str, str, str, str], _DedupRec] = field(default_factory=dict)
    source_keys: dict[str, tuple[str, str]] = field(default_factory=dict)
    # Commit-reference back index, keyed by blob ref_id and valued by
    # commit identity ``(branch, revision)`` — unique per commit, unlike
    # ``state_digest`` which can recur across revisions. Kept on the
    # scope, not on the blob record, so GC collecting a blob cannot lose
    # the links a retained commit still holds; a later write of the same
    # content (same deterministic ref_id) inherits the protection
    # immediately.
    blob_backrefs: dict[str, set[tuple[str, int]]] = field(
        default_factory=dict)
    lease: _LeaseRec | None = None
    lease_epoch_counter: int = 0
    # Scope-wide model-facing tombstone epochs so a later trusted reauthorization
    # supersedes an earlier withdrawal (including across handoff), while stale
    # sibling reads or untrusted imports never clear a tombstone.
    tombstone_epoch: int = 0
    dead_ref_epoch: dict[str, int] = field(default_factory=dict)
    live_ref_epoch: dict[str, int] = field(default_factory=dict)


class MemoryStore:
    """Volatile-capability ``StoragePort`` — full self-enforcing semantics."""

    capability_profile = "volatile"
    # ``commit`` applies ``StoreCommitRequest.dead_refs``/``live_refs``
    # atomically at the commit's revision.
    atomic_dead_refs = True

    def __init__(
        self,
        *,
        clock: Callable[[], float] | None = None,
        bytes_quota: int = 16 * 1024 * 1024,
        max_open_snapshots: int = 8,
        max_open_exports: int = 4,
        revoked_principals: set[str] | None = None,
    ) -> None:
        self._clock = clock if clock is not None else time.monotonic
        self._bytes_quota = bytes_quota
        self._max_open_snapshots = max_open_snapshots
        self._max_open_exports = max_open_exports
        self._revoked_principals = (
            set(revoked_principals) if revoked_principals is not None else set()
        )
        self._min_auth_epoch: dict[str, int] = {}
        self._scopes: dict[str, _ScopeState] = {}
        self._blobs: dict[str, _BlobRec] = {}
        self._snapshots: dict[str, _SnapshotRec] = {}
        self._exports: dict[str, _ExportRec] = {}
        self._handle_seq = 0

    # ---------------------------------------------------------- test hooks

    def revoke_principal(self, principal: str) -> None:
        """Host-side revocation hook: every later call by ``principal`` on any
        scope is ``unauthorised`` — authorisation precedes dedup."""
        self._revoked_principals.add(principal)

    def revoke_epoch(self, scope_id: str, min_epoch: int) -> None:
        """Fencing hook: auth contexts below ``min_epoch`` fail on ``scope_id``."""
        self._min_auth_epoch[scope_id] = max(
            min_epoch, self._min_auth_epoch.get(scope_id, 0)
        )

    def record_dead_refs(
        self,
        auth_context: AuthContext,
        scope: ScopeKey,
        dead_refs: frozenset[str],
        *,
        live_refs: frozenset[str] = frozenset(),
        revision: int | None = None,
    ) -> bool | Rejected:
        """Record newly dead or explicitly reauthorized payload refs in scope.

        When ``revision`` is supplied, updates use ``max(existing, revision)``
        so a stale retry from an older session can never overwrite a newer
        withdrawal or reauthorization. Ties stay blocked (fail closed).
        """
        err = self._check_caller(auth_context)
        if err is not None:
            return err
        sid = _scope_id(scope)
        err = self._check_auth(
            auth_context, sid, scope.tenant, scope.branch, "commit")
        if err is not None:
            return err
        if not dead_refs and not live_refs:
            return True
        st = self._scope_state(scope)
        if revision is None:
            st.tombstone_epoch += 1
            epoch = st.tombstone_epoch
        else:
            epoch = revision
        _apply_ref_epochs(st, epoch, dead_refs, live_refs)
        return True

    def scope_dead_refs(
        self,
        auth_context: AuthContext,
        scope: ScopeKey,
    ) -> frozenset[str] | Rejected:
        """Payload refs whose latest scope tombstone is not superseded by a
        later trusted reauthorization."""
        err = self._check_caller(auth_context)
        if err is not None:
            return err
        sid = _scope_id(scope)
        err = self._check_auth(
            auth_context, sid, scope.tenant, scope.branch, "restore")
        if err is not None:
            return err
        st = self._scopes.get(sid)
        if st is None or not st.dead_ref_epoch:
            return frozenset()
        return frozenset(
            ref_id
            for ref_id, dead_epoch in st.dead_ref_epoch.items()
            if dead_epoch >= st.live_ref_epoch.get(ref_id, 0)
        )

    # ----------------------------------------------------------- internals

    def _scope_state(self, key: ScopeKey) -> _ScopeState:
        sid = _scope_id(key)
        st = self._scopes.get(sid)
        if st is None:
            st = _ScopeState(scope_id=sid, tenant=key.tenant, branch=key.branch)
            self._scopes[sid] = st
        return st

    def _scope_state_for_id(
        self, scope_id: str, tenant: str | None, branch: str
    ) -> _ScopeState:
        st = self._scopes.get(scope_id)
        if st is None:
            st = _ScopeState(scope_id=scope_id, tenant=tenant, branch=branch)
            self._scopes[scope_id] = st
        return st

    def _check_caller(self, auth_context: AuthContext) -> Rejected | None:
        """Caller-only auth — vocabulary, principal shape, revocation.
        Runs before any existence lookup so a revoked or malformed caller
        cannot probe whether a ref/handle exists."""
        unknown = auth_context.rights - STORAGE_RIGHTS
        if unknown:
            return Rejected("malformed", detail=f"unknown_right:{sorted(unknown)[0]}")
        if not auth_context.principal:
            return Rejected("malformed", detail="empty_principal")
        if auth_context.principal in self._revoked_principals:
            return Rejected("unauthorised")
        return None

    def _check_auth(
        self,
        auth_context: AuthContext,
        scope_id: str,
        tenant: str | None,
        branch: str,
        right: str,
    ) -> Rejected | None:
        """Authorisation — always before dedup, reads or mutation. Every
        method names its required right; membership alone grants none."""
        err = self._check_caller(auth_context)
        if err is not None:
            return err
        if auth_context.epoch < self._min_auth_epoch.get(scope_id, 0):
            return Rejected("unauthorised")
        if auth_context.tenant != tenant or auth_context.branch != branch:
            return Rejected("unauthorised")
        if right not in auth_context.rights:
            return Rejected("unauthorised", missing_right=right)
        return None

    def _scope_blobs(self, scope: _ScopeState) -> list[_BlobRec]:
        return [r for r in self._blobs.values() if r.scope_id == scope.scope_id]

    def _handle_pinned(self, scope: _ScopeState, ref_id: str) -> bool:
        for snap in self._snapshots.values():
            if (not snap.closed and snap.scope_id == scope.scope_id
                    and ref_id in snap.pinned_refs):
                return True
        for exp in self._exports.values():
            if (not exp.closed and exp.scope_id == scope.scope_id
                    and ref_id in exp.pinned_refs):
                return True
        return False

    def _referenced_in_retention(
        self, scope: _ScopeState, rec: _BlobRec, now: float
    ) -> bool:
        ttl = scope.policy.default_ttl_seconds
        for branch, revision in scope.blob_backrefs.get(rec.ref_id, ()):
            commit = scope.commits.get((branch, revision))
            if commit is None:
                continue
            if ttl is None or now - commit.timestamp <= ttl:
                return True
        return False

    def _blob_collectable(
        self,
        scope: _ScopeState,
        rec: _BlobRec,
        now: float,
        live_refs: frozenset[str],
    ) -> bool:
        """GC/eviction rule: hard pins never yield; grace, live refs,
        open-handle pins and in-retention commit references protect; TTL
        expiry overrides commit-reference protection only."""
        if rec.policy.legal_hold or rec.policy.pinned:
            return False
        if _retention_pinned(rec.policy):
            return False
        if rec.ref_id in live_refs:
            return False
        if self._handle_pinned(scope, rec.ref_id):
            return False
        if rec.tombstoned:
            return True
        if self._referenced_in_retention(scope, rec, now):
            if rec.expires_at is not None and now >= rec.expires_at:
                return True
            return False
        if now < rec.grace_until:
            return False
        return True

    def _durable_write(self, kind: str, payload: bytes) -> None:
        """Durability hook — ``MemoryStore`` is volatile (no-op). The durable
        test double overrides this to append framed WAL records."""

    def _clock_now(self) -> float | Rejected:
        """Clock read behind the same finite-number fence as every other
        numeric input — an injected clock returning NaN/Inf/bool must not
        poison expiry arithmetic."""
        now = self._clock()
        if _bad_finite(now):
            return Rejected("malformed", detail="bad_clock")
        return now

    # ------------------------------------------------------------- commit

    @staticmethod
    def _validate_commit(req: StoreCommitRequest) -> Rejected | None:
        """Pure request validation — runs before any state is read."""
        if not req.commit_id or len(req.commit_id) > 128:
            return Rejected("malformed", detail="bad_commit_id")
        if not req.idempotency_key or len(req.idempotency_key) > 256:
            return Rejected("malformed", detail="bad_idempotency_key")
        if not req.branch or len(req.branch) > 128:
            return Rejected("malformed", detail="bad_branch")
        if not req.scope.branch or not req.scope.session:
            return Rejected("malformed", detail="bad_scope")
        if req.parent_revision is not None and (
                _bad_int(req.parent_revision) or req.parent_revision < 0):
            return Rejected("malformed", detail="bad_parent_revision")
        if req.parent_digest is not None and not _is_hex64(req.parent_digest):
            return Rejected("malformed", detail="bad_parent_digest")
        if not _is_hex64(req.payload_digest):
            return Rejected("malformed", detail="bad_payload_digest")
        if (_bad_int(req.lease_epoch) or _bad_int(req.policy_epoch)
                or req.lease_epoch < 0 or req.policy_epoch < 0):
            return Rejected("malformed", detail="bad_epoch")
        if req.is_fork:
            if not req.fork_parent_branch:
                return Rejected("malformed", detail="fork_parent_required")
            if req.merged_branches:
                return Rejected("malformed", detail="fork_cannot_merge")
        elif req.fork_parent_branch is not None:
            return Rejected("malformed", detail="fork_parent_without_fork")
        if (not all(isinstance(r, str) and r for r in req.dead_refs)
                or not all(isinstance(r, str) and r for r in req.live_refs)):
            return Rejected("malformed", detail="bad_tombstone_refs")
        try:
            canonical = canonical_bytes(req.checkpoint.to_dict())
            Checkpoint.from_dict(req.checkpoint.to_dict())
        except (AttributeError, TypeError, ValueError) as exc:
            return Rejected("malformed", detail=f"bad_checkpoint:{exc}")
        if sha256_bytes(canonical) != req.payload_digest:
            return Rejected("malformed", detail="payload_digest_mismatch")
        if req.checkpoint.branch != req.branch:
            return Rejected("malformed", detail="checkpoint_branch_mismatch")
        return None

    def _check_parent(
        self, scope: _ScopeState, req: StoreCommitRequest
    ) -> Rejected | None:
        if req.is_fork:
            fork_parent = req.fork_parent_branch
            if fork_parent is None:
                return Rejected("malformed", detail="fork_parent_required")
            parent_head = scope.branch_heads.get(fork_parent)
            if parent_head is None:
                return Rejected("stale_parent", detail="fork_parent_missing")
            if req.branch in scope.branch_heads:
                return Rejected("stale_parent", detail="fork_target_exists")
            if (req.parent_revision != parent_head.revision
                    or req.parent_digest != parent_head.checkpoint.state_digest):
                return Rejected("stale_parent")
            return None
        head = scope.branch_heads.get(req.branch)
        if head is None:
            if req.branch != scope.branch:
                return Rejected("stale_parent", detail="unknown_branch")
            if req.parent_revision is not None or req.parent_digest is not None:
                return Rejected("stale_parent")
            return None
        if (req.parent_revision != head.revision
                or req.parent_digest != head.checkpoint.state_digest):
            return Rejected("stale_parent")
        return None

    def commit(
        self, auth_context: AuthContext, req: StoreCommitRequest
    ) -> Committed | Rejected:
        scope = self._scope_state(req.scope)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch, "commit"
        )
        if err is not None:
            return err
        bad = self._validate_commit(req)
        if bad is not None:
            return bad
        now = self._clock_now()
        if isinstance(now, Rejected):
            return now
        fingerprint_payload = [
            req.commit_id, req.parent_revision, req.parent_digest,
            req.payload_digest, list(req.referenced_blobs),
            req.is_fork, req.fork_parent_branch,
            list(req.merged_branches),
        ]
        # Tombstone deltas join the fingerprint only when present: an
        # empty pair keeps the pre-tombstone payload byte-identical, so a
        # dedup row written before these fields existed still replays the
        # original commit after upgrade instead of conflicting.
        legacy_fingerprint = sha256_bytes(canonical_bytes(fingerprint_payload))
        if req.dead_refs or req.live_refs:
            fingerprint_payload += [
                sorted(set(req.dead_refs)), sorted(set(req.live_refs))]
        fingerprint = sha256_bytes(canonical_bytes(fingerprint_payload))
        # Idempotency lookup runs before parent/lease/policy checks: a seen
        # key replays its original Committed even after the parent moved —
        # but only for the identical request fingerprint (or an explicit
        # pre-tombstone eight-field projection).
        dk = (scope.scope_id, req.scope.session, req.branch, req.idempotency_key)
        prior = scope.dedup.get(dk)
        if prior is not None and not self._dedup_expired(prior, scope, now):
            if prior.fingerprint == fingerprint:
                return replace(prior.committed, deduplicated=True)
            if prior.fingerprint is None:
                # NULL fingerprint = pre-migration row: the request cannot
                # be verified, so empty-delta replay stays available
                # (fail-open on legacy data only) while tombstone deltas
                # fail closed instead of being silently dropped (Rust
                # `store.rs` parity).
                if req.dead_refs or req.live_refs:
                    return Rejected("malformed", detail="idempotency_conflict")
                return replace(prior.committed, deduplicated=True)
            if prior.fingerprint == legacy_fingerprint:
                # Pre-tombstone row: normal USER/USER_PIN ingests now always
                # carry non-empty live_refs, so verify the eight-field core
                # request and apply its carried deltas at the stored commit's
                # revision idempotently instead of rejecting the upgrade replay.
                # The same frame binds the row to the full tombstone-aware
                # fingerprint so a later retry with different deltas conflicts
                # like any tombstone-aware row, before and after replay.
                if req.dead_refs or req.live_refs:
                    self._durable_write(
                        "ref_epochs",
                        _ref_epochs_frame(
                            scope.scope_id, prior.committed.revision,
                            sorted(set(req.dead_refs)),
                            sorted(set(req.live_refs)),
                            dedup={
                                "session": req.scope.session,
                                "branch": req.branch,
                                "idempotency_key": req.idempotency_key,
                                "fingerprint": fingerprint,
                            },
                        ),
                    )
                    _apply_ref_epochs(
                        scope, prior.committed.revision,
                        req.dead_refs, req.live_refs)
                    prior.fingerprint = fingerprint
                return replace(prior.committed, deduplicated=True)
            return Rejected("malformed", detail="idempotency_conflict")
        lease = scope.lease
        if (lease is None or lease.expires_at <= now
                or lease.epoch != req.lease_epoch):
            return Rejected("stale_lease_epoch")
        if req.policy_epoch != scope.policy.policy_epoch:
            return Rejected("stale_policy")
        perr = self._check_parent(scope, req)
        if perr is not None:
            return perr
        for ref in req.referenced_blobs:
            rec = self._blobs.get(ref)
            if (rec is None or rec.scope_id != scope.scope_id
                    or rec.tombstoned):
                return Rejected("malformed", detail="unknown_blob_ref")

        head = scope.branch_heads.get(req.branch)
        revision = head.revision + 1 if head is not None else 1
        seq = scope.journal_seq + 1
        entry = JournalEntry(
            seq=seq, commit_id=req.commit_id,
            idempotency_key=req.idempotency_key, branch=req.branch,
            revision=revision,
            checkpoint_digest=req.checkpoint.state_digest,
            principal=auth_context.principal, timestamp=now,
        )
        crec = _CommitRec(
            commit_id=req.commit_id, branch=req.branch, revision=revision,
            parent_revision=req.parent_revision, parent_digest=req.parent_digest,
            checkpoint=req.checkpoint, referenced_blobs=req.referenced_blobs,
            merged_branches=req.merged_branches,
            fork_parent_branch=req.fork_parent_branch, is_fork=req.is_fork,
            journal_seq=seq, timestamp=now,
        )
        committed = Committed(
            commit_id=req.commit_id, branch=req.branch, revision=revision,
            checkpoint=req.checkpoint, journal_seq=seq, deduplicated=False,
        )
        # Durability order: journal frame is durable before the commit is
        # acknowledged; the checkpoint/commit frame follows.
        self._durable_write("journal", _journal_frame(entry))
        self._durable_write(
            "commit", _commit_frame(scope, req, entry, crec, fingerprint))
        scope.journal_seq = seq
        scope.journal.append(entry)
        scope.commits[(req.branch, revision)] = crec
        scope.branch_heads[req.branch] = crec
        # Tombstone markers land in the same mutation block as the
        # commit they belong to, tagged at this commit's revision —
        # a failed commit leaves no partial publication behind.
        _apply_ref_epochs(scope, revision, req.dead_refs, req.live_refs)
        for ref in req.referenced_blobs:
            scope.blob_backrefs.setdefault(ref, set()).add(
                (req.branch, revision))
        scope.dedup[dk] = _DedupRec(committed=committed,
                                    fingerprint=fingerprint, created_at=now,
                                    journal_seq=seq)
        return committed

    @staticmethod
    def _dedup_expired(prior: _DedupRec, scope: _ScopeState, now: float) -> bool:
        """Revision-and-time window: the key lives until BOTH the time and
        the journal-revision windows have passed — never less than either."""
        if now - prior.created_at <= scope.policy.dedup_window_seconds:
            return False
        return (scope.journal_seq - prior.journal_seq
                > scope.policy.dedup_window_revisions)

    # --------------------------------------------------------------- blobs

    def put_blob(
        self,
        auth_context: AuthContext,
        scope_key: ScopeKey,
        data: bytes,
        policy: BlobPolicy | None = None,
    ) -> BlobRef | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "blob_write",
        )
        if err is not None:
            return err
        if not isinstance(data, (bytes, bytearray, memoryview)):
            return Rejected("malformed", detail="bad_blob_data")
        raw = bytes(data)
        pol = policy if policy is not None else BlobPolicy()
        if pol.ttl_seconds is not None and (
                _bad_finite(pol.ttl_seconds) or pol.ttl_seconds < 0):
            return Rejected("malformed", detail="bad_ttl")
        if not pol.retention_class:
            return Rejected("malformed", detail="bad_retention_class")
        if pol.source_key is not None and not pol.source_key:
            return Rejected("malformed", detail="bad_source_key")
        now = self._clock_now()
        if isinstance(now, Rejected):
            return now
        digest = sha256_bytes(raw)
        ref_id = sha256_bytes(
            b"tameru-blob-v1:" + canonical_bytes(
                [scope.scope_id, digest]))
        existing = self._blobs.get(ref_id)
        if pol.source_key is not None:
            seen = scope.source_keys.get(pol.source_key)
            if seen is not None:
                seen_digest, _seen_ref = seen
                if seen_digest != digest:
                    return Rejected(
                        "malformed", detail="source_key_conflict")
                if existing is not None and existing.tombstoned:
                    # a deletion tombstone is not upgraded away: retries
                    # against deleted content refuse until GC collects it
                    return Rejected("malformed", detail="tombstoned")
                if existing is not None:
                    return self._reuse_dedup_hit(scope, existing, pol)
                # the index entry outlived its blob (GC) — fall through
                # and let the fresh write below re-bind the source key
        if existing is not None and existing.tombstoned:
            return Rejected("malformed", detail="tombstoned")
        if existing is not None:
            return self._reuse_dedup_hit(scope, existing, pol)
        # Quota: evict only unprotected blobs; pinned/GC roots never yield.
        # Candidates are simulated first and deleted only once the incoming
        # write is known to fit — a rejected write changes nothing. The
        # incoming ref_id is excluded so a tombstoned rewrite is never
        # double-counted against itself.
        projected = (self._scope_bytes(scope) + len(raw)
                     - (existing.size_bytes if existing is not None else 0))
        evicted: list[str] = []
        excluded = frozenset({ref_id})
        while projected > self._bytes_quota:
            candidate = self._eviction_candidate(
                scope, now, excluded | frozenset(evicted))
            if candidate is None:
                break
            evicted.append(candidate.ref_id)
            projected -= candidate.size_bytes
        if projected > self._bytes_quota:
            return Rejected("quota_exceeded")
        if evicted:
            self._durable_write("gc", _gc_frame(evicted))
            for ref in evicted:
                self._blobs.pop(ref, None)
        expires_at = (now + pol.ttl_seconds
                      if pol.ttl_seconds is not None else None)
        source_keys = (
            set(existing.source_keys) if existing is not None else set())
        if pol.source_key is not None:
            source_keys.add(pol.source_key)
        rec = _BlobRec(
            ref_id=ref_id, scope_id=scope.scope_id, tenant=scope.tenant,
            branch=scope.branch, digest=digest, size_bytes=len(raw),
            data=raw, block_digests=_block_digests(raw), policy=pol,
            created_at=now,
            grace_until=now + scope.policy.grace_window_seconds,
            expires_at=expires_at, source_keys=source_keys,
        )
        self._blobs[ref_id] = rec
        if pol.source_key is not None:
            scope.source_keys[pol.source_key] = (digest, ref_id)
        self._durable_write("blob", _blob_frame(rec))
        return BlobRef(ref_id, scope.scope_id, digest, len(raw))

    def _reuse_dedup_hit(
        self, scope: _ScopeState, rec: _BlobRec, pol: BlobPolicy
    ) -> BlobRef | Rejected:
        """Dedup hit on live content: reconcile protection strongest-wins,
        bind any newly accepted source key, and acknowledge the existing
        usable ref. ``rec`` must be present and not tombstoned."""
        merged = _merge_dedup_policy(rec.policy, pol)
        if merged is None:
            return Rejected("malformed", detail="retention_class_conflict")
        changed = merged != rec.policy
        if pol.source_key is not None and pol.source_key not in rec.source_keys:
            rec.source_keys.add(pol.source_key)
            scope.source_keys[pol.source_key] = (rec.digest, rec.ref_id)
            changed = True
        # Strongest-wins TTL: expiry is re-derived from creation so an
        # acknowledged longer or absent TTL extends protection and a
        # weaker request never shortens it.
        new_expiry = (rec.created_at + merged.ttl_seconds
                      if merged.ttl_seconds is not None else None)
        if new_expiry != rec.expires_at:
            rec.expires_at = new_expiry
            changed = True
        if changed:
            rec.policy = merged
            self._durable_write("blob", _blob_frame(rec))
        return BlobRef(rec.ref_id, rec.scope_id, rec.digest, rec.size_bytes)

    def _scope_bytes(self, scope: _ScopeState) -> int:
        return sum(r.size_bytes for r in self._scope_blobs(scope))

    def _eviction_candidate(
        self, scope: _ScopeState, now: float,
        exclude: frozenset[str],
    ) -> _BlobRec | None:
        """Oldest collectable blob — pinned/GC-root/live refs are never
        eviction candidates."""
        candidates = [
            r for r in self._scope_blobs(scope)
            if r.ref_id not in exclude
            and self._blob_collectable(scope, r, now, frozenset())
        ]
        if not candidates:
            return None
        return min(candidates, key=lambda r: (r.grace_until, r.created_at))

    def read_range(
        self,
        auth_context: AuthContext,
        ref: str,
        start: int = 0,
        end: int | None = None,
        *,
        pin_parent_digest: str | None = None,
    ) -> bytes | Rejected:
        err = self._check_caller(auth_context)
        if err is not None:
            return err
        rec = self._blobs.get(ref)
        if rec is None:
            return Rejected("malformed", detail="unknown_ref")
        err = self._check_auth(
            auth_context, rec.scope_id, rec.tenant, rec.branch, "read")
        if err is not None:
            return err
        if rec.tombstoned:
            return Rejected("malformed", detail="tombstoned")
        if (_bad_int(start) or start < 0 or start > rec.size_bytes):
            return Rejected("malformed", detail="bad_range")
        if end is not None and (
                _bad_int(end) or end <= start or end > rec.size_bytes):
            return Rejected("malformed", detail="bad_range")
        if pin_parent_digest is not None:
            st = self._scopes.get(rec.scope_id)
            head = st.branch_heads.get(rec.branch) if st is not None else None
            if (head is None
                    or head.checkpoint.state_digest != pin_parent_digest):
                return Rejected("stale_parent")
        # Per-block digest verification over the overlapping range.
        stop = end if end is not None else rec.size_bytes
        if stop > start:
            first = start // _BLOCK
            last = (stop - 1) // _BLOCK
            for i in range(first, last + 1):
                lo = i * _BLOCK
                hi = min(lo + _BLOCK, rec.size_bytes)
                if sha256_bytes(rec.data[lo:hi]) != rec.block_digests[i]:
                    return Rejected("malformed", detail="corrupted_blob")
        return rec.data[start:stop]

    def delete(self, auth_context: AuthContext, ref: str) -> bool | Rejected:
        err = self._check_caller(auth_context)
        if err is not None:
            return err
        rec = self._blobs.get(ref)
        if rec is None:
            return Rejected("malformed", detail="unknown_ref")
        scope = self._scope_state_for_id(rec.scope_id, rec.tenant, rec.branch)
        err = self._check_auth(
            auth_context, rec.scope_id, rec.tenant, rec.branch, "delete")
        if err is not None:
            return err
        if rec.tombstoned:
            return True
        now = self._clock_now()
        if isinstance(now, Rejected):
            return now
        pinned = (
            rec.policy.pinned or rec.policy.legal_hold
            or _retention_pinned(rec.policy)
            or self._referenced_in_retention(scope, rec, now)
            or self._handle_pinned(scope, rec.ref_id)
        )
        if pinned:
            return Rejected("pinned")
        rec.tombstoned = True
        self._durable_write("tombstone", _tombstone_frame(rec.ref_id))
        return True

    # ------------------------------------------------------------ journal

    def journal(
        self,
        auth_context: AuthContext,
        scope_key: ScopeKey,
        since: int = 0,
        page_limit: int = 50,
    ) -> JournalPage | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "journal")
        if err is not None:
            return err
        if (_bad_int(since) or since < 0
                or _bad_int(page_limit) or page_limit <= 0):
            return Rejected("malformed", detail="bad_page")
        limit = min(page_limit, _PAGE_CAP)
        candidates = [e for e in scope.journal if e.seq > since]
        page = candidates[:limit]
        next_since = (page[-1].seq
                      if len(candidates) > limit and page else None)
        return JournalPage(entries=tuple(page), next_since=next_since)

    def journal_compact(
        self,
        auth_context: AuthContext,
        scope_key: ScopeKey,
        through_revision: int,
    ) -> int | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "journal_compact")
        if err is not None:
            return err
        if _bad_int(through_revision) or through_revision < 0:
            return Rejected("malformed", detail="bad_revision")
        now = self._clock_now()
        if isinstance(now, Rejected):
            return now
        before = len(scope.journal)
        scope.journal = [
            e for e in scope.journal
            if not (e.branch == scope.branch
                    and e.revision <= through_revision)
        ]
        removed = before - len(scope.journal)
        self._purge_expired_dedup(scope, now)
        self._durable_write("compact", _compact_frame(scope.scope_id, through_revision))
        return removed

    def _purge_expired_dedup(self, scope: _ScopeState, now: float) -> None:
        for key in [
            k for k, rec in scope.dedup.items()
            if self._dedup_expired(rec, scope, now)
        ]:
            del scope.dedup[key]

    # --------------------------------------------------------- coordination

    def acquire_lease(
        self,
        auth_context: AuthContext,
        scope_key: ScopeKey,
        ttl_seconds: float = 30.0,
    ) -> Lease | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "lease")
        if err is not None:
            return err
        if _bad_finite(ttl_seconds) or ttl_seconds <= 0:
            return Rejected("malformed", detail="bad_ttl")
        now = self._clock_now()
        if isinstance(now, Rejected):
            return now
        epoch = scope.lease_epoch_counter + 1
        scope.lease_epoch_counter = epoch
        expires = now + ttl_seconds
        scope.lease = _LeaseRec(
            holder=auth_context.principal, epoch=epoch, expires_at=expires)
        return Lease(scope_id=scope.scope_id,
                     holder=auth_context.principal, epoch=epoch,
                     expires_at=expires)

    def renew_lease(
        self,
        auth_context: AuthContext,
        scope_key: ScopeKey,
        epoch: int,
        ttl_seconds: float = 30.0,
    ) -> Lease | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "lease")
        if err is not None:
            return err
        if _bad_int(epoch):
            return Rejected("malformed", detail="bad_epoch")
        if _bad_finite(ttl_seconds) or ttl_seconds <= 0:
            return Rejected("malformed", detail="bad_ttl")
        lease = scope.lease
        now = self._clock_now()
        if isinstance(now, Rejected):
            return now
        if lease is None or lease.epoch != epoch:
            return Rejected("stale_lease_epoch")
        if now >= lease.expires_at:
            # Renewal after expiry issues a NEW monotonic epoch — the old
            # fencing value is dead and can never be reused.
            new_epoch = scope.lease_epoch_counter + 1
            scope.lease_epoch_counter = new_epoch
            expires = now + ttl_seconds
            scope.lease = _LeaseRec(
                holder=auth_context.principal, epoch=new_epoch,
                expires_at=expires)
            return Lease(scope_id=scope.scope_id,
                         holder=auth_context.principal, epoch=new_epoch,
                         expires_at=expires)
        lease.expires_at = now + ttl_seconds
        lease.holder = auth_context.principal
        return Lease(scope_id=scope.scope_id, holder=lease.holder,
                     epoch=epoch, expires_at=lease.expires_at)

    def release_lease(
        self,
        auth_context: AuthContext,
        scope_key: ScopeKey,
        epoch: int,
    ) -> bool | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "lease")
        if err is not None:
            return err
        if _bad_int(epoch):
            return Rejected("malformed", detail="bad_epoch")
        lease = scope.lease
        if lease is None or lease.epoch != epoch:
            return Rejected("stale_lease_epoch")
        scope.lease = None
        return True

    # ---------------------------------------------------------- snapshots

    def _open_count(self, kind: str, scope: _ScopeState) -> int:
        table = self._snapshots if kind == "snapshot" else self._exports
        return sum(
            1 for r in table.values()
            if r.scope_id == scope.scope_id and not r.closed
        )

    def _live_blob_refs(self, scope: _ScopeState, now: float) -> frozenset[str]:
        return frozenset(
            r.ref_id for r in self._scope_blobs(scope)
            if self._referenced_in_retention(scope, r, now)
            and not r.tombstoned
        )

    def snapshot(
        self, auth_context: AuthContext, scope_key: ScopeKey
    ) -> SnapshotHandle | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "read")
        if err is not None:
            return err
        if self._open_count("snapshot", scope) >= self._max_open_snapshots:
            return Rejected("quota_exceeded")
        now = self._clock_now()
        if isinstance(now, Rejected):
            return now
        pinned = self._live_blob_refs(scope, now)
        self._handle_seq += 1
        snap_id = f"snap:{scope.scope_id}:{self._handle_seq}"
        rec = _SnapshotRec(
            snapshot_id=snap_id, scope_id=scope.scope_id,
            tenant=scope.tenant, branch=scope.branch,
            opener=auth_context.principal,
            revision=scope.journal_seq, pinned_refs=pinned)
        self._snapshots[snap_id] = rec
        return SnapshotHandle(
            snapshot_id=snap_id, scope_id=scope.scope_id,
            revision=scope.journal_seq, pinned_refs=pinned, closed=False)

    def close_snapshot(
        self, auth_context: AuthContext, snapshot_id: str
    ) -> bool | Rejected:
        err = self._check_caller(auth_context)
        if err is not None:
            return err
        rec = self._snapshots.get(snapshot_id)
        if rec is None:
            return Rejected("malformed", detail="unknown_snapshot")
        # Closing unpins evidence — a mutation. ``write`` closes any
        # handle; the opener's ``read`` right closes only its own
        # snapshot, so an abandoned read snapshot cannot pin scope
        # quota and blob refs forever.
        can_write = "write" in auth_context.rights
        owner_read = ("read" in auth_context.rights
                      and auth_context.principal == rec.opener)
        if not can_write and not owner_read:
            return Rejected("unauthorised", missing_right="write")
        err = self._check_auth(
            auth_context, rec.scope_id, rec.tenant, rec.branch,
            "write" if can_write else "read")
        if err is not None:
            return err
        if rec.closed:
            return False
        rec.closed = True
        rec.pinned_refs = frozenset()
        return True

    # ------------------------------------------------------------- heads

    def heads(
        self, auth_context: AuthContext, scope_key: ScopeKey
    ) -> dict[str, Checkpoint] | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "read")
        if err is not None:
            return err
        return {b: r.checkpoint for b, r in
                sorted(scope.branch_heads.items())}

    def get_checkpoint(
        self,
        auth_context: AuthContext,
        scope: ScopeKey,
        rev: int | None = None,
        *,
        pin_parent_digest: str | None = None,
    ) -> Checkpoint | Rejected:
        st = self._scope_state(scope)
        err = self._check_auth(
            auth_context, st.scope_id, st.tenant, st.branch, "read")
        if err is not None:
            return err
        head = st.branch_heads.get(st.branch)
        if rev is None:
            if head is None:
                return Rejected("malformed", detail="unknown_branch")
            checkpoint = head.checkpoint
        else:
            if _bad_int(rev) or rev < 1:
                return Rejected("malformed", detail="bad_revision")
            rec = st.commits.get((st.branch, rev))
            if rec is None:
                return Rejected("malformed", detail="unknown_revision")
            checkpoint = rec.checkpoint
        if pin_parent_digest is not None:
            head_digest = (head.checkpoint.state_digest
                           if head is not None else None)
            if head_digest != pin_parent_digest:
                return Rejected("stale_parent")
        return checkpoint

    # -------------------------------------------------------------- usage

    def usage(
        self, auth_context: AuthContext, scope_key: ScopeKey
    ) -> Usage | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "read")
        if err is not None:
            return err
        blobs = self._scope_blobs(scope)
        return Usage(
            scope_id=scope.scope_id,
            bytes_used=sum(r.size_bytes for r in blobs),
            bytes_quota=self._bytes_quota,
            blob_count=len(blobs),
            checkpoint_count=len(scope.commits),
            open_snapshots=self._open_count("snapshot", scope),
            open_exports=self._open_count("export", scope),
        )

    # ------------------------------------------------------------- export

    def begin_export(
        self, auth_context: AuthContext, scope_key: ScopeKey
    ) -> str | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "export")
        if err is not None:
            return err
        if self._open_count("export", scope) >= self._max_open_exports:
            return Rejected("quota_exceeded")
        now = self._clock_now()
        if isinstance(now, Rejected):
            return now
        # Snapshot-consistent at the last committed revision: collect every
        # commit reachable from a branch tip within retention, in journal
        # order, with the blob refs each commit references.
        seen: set[tuple[str, int]] = set()
        ordered: list[_CommitRec] = []
        for head in scope.branch_heads.values():
            rev = head.revision
            while rev >= 1:
                key = (head.branch, rev)
                if key in seen:
                    break
                seen.add(key)
                rec = scope.commits.get(key)
                if rec is None:
                    break
                if (scope.policy.default_ttl_seconds is not None
                        and now - rec.timestamp
                        > scope.policy.default_ttl_seconds):
                    break
                ordered.append(rec)
                if rec.parent_revision is None:
                    break
                rev = rec.parent_revision
        ordered.sort(key=lambda r: r.journal_seq)
        entries = [
            (r.checkpoint, tuple(b for b in r.referenced_blobs
                                 if b in self._blobs))
            for r in ordered
        ]
        pinned = frozenset(
            ref for _, refs in entries for ref in refs
        )
        self._handle_seq += 1
        export_id = f"exp:{scope.scope_id}:{self._handle_seq}"
        self._exports[export_id] = _ExportRec(
            export_id=export_id, scope_id=scope.scope_id,
            tenant=scope.tenant, branch=scope.branch,
            revision=scope.journal_seq, entries=entries,
            pinned_refs=pinned)
        return export_id

    def read_export_page(
        self,
        auth_context: AuthContext,
        export_id: str,
        cursor: int = 0,
        page_limit: int = 50,
    ) -> ExportPage | Rejected:
        err = self._check_caller(auth_context)
        if err is not None:
            return err
        rec = self._exports.get(export_id)
        if rec is None:
            return Rejected("malformed", detail="unknown_export")
        err = self._check_auth(
            auth_context, rec.scope_id, rec.tenant, rec.branch, "export")
        if err is not None:
            return err
        if rec.closed:
            return Rejected("malformed", detail="export_closed")
        if (_bad_int(cursor) or cursor < 0
                or _bad_int(page_limit) or page_limit <= 0):
            return Rejected("malformed", detail="bad_page")
        limit = min(page_limit, _PAGE_CAP)
        page = rec.entries[cursor:cursor + limit]
        blob_refs: list[BlobRef] = []
        for _, refs in page:
            for ref in refs:
                blob = self._blobs.get(ref)
                if blob is not None:
                    blob_refs.append(BlobRef(
                        blob.ref_id, blob.scope_id, blob.digest,
                        blob.size_bytes))
        next_cursor = (cursor + len(page)
                       if cursor + len(page) < len(rec.entries) else None)
        return ExportPage(
            export_id=export_id, revision=rec.revision,
            checkpoints=tuple(cp for cp, _ in page),
            blob_refs=tuple(blob_refs), next_cursor=next_cursor,
            done=next_cursor is None)

    def close_export(
        self, auth_context: AuthContext, export_id: str
    ) -> bool | Rejected:
        err = self._check_caller(auth_context)
        if err is not None:
            return err
        rec = self._exports.get(export_id)
        if rec is None:
            return Rejected("malformed", detail="unknown_export")
        err = self._check_auth(
            auth_context, rec.scope_id, rec.tenant, rec.branch, "export")
        if err is not None:
            return err
        if rec.closed:
            return False
        rec.closed = True
        rec.entries = []
        rec.pinned_refs = frozenset()
        return True

    # -------------------------------------------------------- retention/gc

    def retention_policy(
        self,
        auth_context: AuthContext,
        scope_key: ScopeKey,
    ) -> RetentionPolicy | Rejected:
        """Current retention policy for the scope — the live
        ``policy_epoch`` fence commits must track."""
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "read")
        if err is not None:
            return err
        return scope.policy

    def apply_retention(
        self,
        auth_context: AuthContext,
        scope_key: ScopeKey,
        policy: RetentionPolicy,
    ) -> RetentionPolicy | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch,
            "retention_apply")
        if err is not None:
            return err
        if (policy.default_ttl_seconds is not None
                and (_bad_finite(policy.default_ttl_seconds)
                     or policy.default_ttl_seconds < 0)):
            return Rejected("malformed", detail="bad_ttl")
        if (_bad_finite(policy.dedup_window_seconds)
                or _bad_finite(policy.grace_window_seconds)
                or policy.dedup_window_seconds < 0
                or policy.grace_window_seconds < 0
                or _bad_int(policy.dedup_window_revisions)
                or policy.dedup_window_revisions < 0
                or _bad_int(policy.policy_epoch)
                or policy.policy_epoch < 1):
            return Rejected("malformed", detail="bad_policy")
        if policy.policy_epoch <= scope.policy.policy_epoch:
            return Rejected("stale_policy")
        scope.policy = policy
        self._durable_write("retention", _retention_frame(scope.scope_id, policy))
        return policy

    def gc(
        self,
        auth_context: AuthContext,
        scope_key: ScopeKey,
        live_refs: frozenset[str] = frozenset(),
    ) -> GCReport | Rejected:
        scope = self._scope_state(scope_key)
        err = self._check_auth(
            auth_context, scope.scope_id, scope.tenant, scope.branch, "gc")
        if err is not None:
            return err
        now = self._clock_now()
        if isinstance(now, Rejected):
            return now
        reclaimed: list[_BlobRec] = []
        retained = 0
        for rec in self._scope_blobs(scope):
            if self._blob_collectable(scope, rec, now, live_refs):
                reclaimed.append(rec)
            else:
                retained += 1
        if reclaimed:
            self._durable_write(
                "gc", _gc_frame([r.ref_id for r in reclaimed]))
            for rec in reclaimed:
                self._blobs.pop(rec.ref_id, None)
        return GCReport(
            reclaimed_blobs=len(reclaimed),
            reclaimed_bytes=sum(r.size_bytes for r in reclaimed),
            retained_roots=retained)


# ------------------------------------------------------------ frame codecs
# Durable framing lives in tests/support/durable_store.py; the payload
# builders below are shared so both sides serialise identically.


def _journal_frame(entry: JournalEntry) -> bytes:
    return json.dumps({
        "seq": entry.seq, "commit_id": entry.commit_id,
        "idempotency_key": entry.idempotency_key, "branch": entry.branch,
        "revision": entry.revision,
        "checkpoint_digest": entry.checkpoint_digest,
        "principal": entry.principal, "timestamp": entry.timestamp,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _ref_epochs_frame(
    scope_id: str, revision: int,
    dead_refs: list[str], live_refs: list[str],
    *,
    dedup: dict[str, str] | None = None,
) -> bytes:
    doc: dict[str, object] = {
        "scope_id": scope_id, "revision": revision,
        "dead_refs": dead_refs, "live_refs": live_refs,
    }
    if dedup is not None:
        doc["dedup"] = dedup
    return json.dumps(
        doc, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _commit_frame(
    scope: _ScopeState, req: StoreCommitRequest,
    entry: JournalEntry, rec: _CommitRec, fingerprint: str,
) -> bytes:
    return json.dumps({
        "scope_id": scope.scope_id, "tenant": scope.tenant,
        "branch": scope.branch, "session": req.scope.session,
        "commit": {
            "commit_id": rec.commit_id, "branch": rec.branch,
            "revision": rec.revision,
            "parent_revision": rec.parent_revision,
            "parent_digest": rec.parent_digest,
            "checkpoint": req.checkpoint.to_dict(),
            "referenced_blobs": list(rec.referenced_blobs),
            "merged_branches": list(rec.merged_branches),
            "fork_parent_branch": rec.fork_parent_branch,
            "is_fork": rec.is_fork, "journal_seq": rec.journal_seq,
            "timestamp": rec.timestamp,
        },
        "journal": {
            "seq": entry.seq, "commit_id": entry.commit_id,
            "idempotency_key": entry.idempotency_key, "branch": entry.branch,
            "revision": entry.revision,
            "checkpoint_digest": entry.checkpoint_digest,
            "principal": entry.principal, "timestamp": entry.timestamp,
        },
        "dedup": {
            "session": req.scope.session,
            "idempotency_key": req.idempotency_key,
            "fingerprint": fingerprint,
            "created_at": entry.timestamp, "journal_seq": entry.seq,
            "revision": rec.revision, "branch": rec.branch,
            "commit": {
                "commit_id": rec.commit_id, "branch": rec.branch,
                "revision": rec.revision,
                "checkpoint": req.checkpoint.to_dict(),
                "journal_seq": entry.seq, "deduplicated": False,
            },
        },
        "dead_refs": sorted(req.dead_refs),
        "live_refs": sorted(req.live_refs),
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _blob_frame(rec: _BlobRec) -> bytes:
    pol = rec.policy
    return json.dumps({
        "ref_id": rec.ref_id, "scope_id": rec.scope_id,
        "tenant": rec.tenant, "branch": rec.branch, "digest": rec.digest,
        "size_bytes": rec.size_bytes,
        "data": base64.b64encode(rec.data).decode("ascii"),
        "block_digests": list(rec.block_digests),
        "policy": {
            "ttl_seconds": pol.ttl_seconds, "pinned": pol.pinned,
            "legal_hold": pol.legal_hold,
            "retention_class": pol.retention_class,
            "source_key": pol.source_key,
        },
        "created_at": rec.created_at, "grace_until": rec.grace_until,
        "expires_at": rec.expires_at,
        "source_keys": sorted(rec.source_keys),
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _tombstone_frame(ref_id: str) -> bytes:
    return json.dumps({"ref_id": ref_id},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")


def _gc_frame(ref_ids: list[str]) -> bytes:
    return json.dumps({"ref_ids": ref_ids},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")


def _compact_frame(scope_id: str, through_revision: int) -> bytes:
    return json.dumps({"scope_id": scope_id,
                       "through_revision": through_revision},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")


def _retention_frame(scope_id: str, policy: RetentionPolicy) -> bytes:
    return json.dumps({
        "scope_id": scope_id,
        "default_ttl_seconds": policy.default_ttl_seconds,
        "dedup_window_seconds": policy.dedup_window_seconds,
        "dedup_window_revisions": policy.dedup_window_revisions,
        "grace_window_seconds": policy.grace_window_seconds,
        "policy_epoch": policy.policy_epoch,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
