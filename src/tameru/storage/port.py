"""Storage port domain types and the ``StoragePort`` protocol (C12, WP-P1-02).

Every method on the port takes an ``AuthContext`` first — authorisation is
checked before any dedup lookup, state read or mutation, deny by default.
Reject reasons are one closed vocabulary shared with C09 and receipts.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..model.records import AuthContext, Checkpoint

# Closed rights vocabulary — mirrored by the auth-context/1 schema enum.
# Any unknown right string in ``auth_context.rights`` is ``malformed``.
STORAGE_RIGHTS = frozenset({
    "read", "write", "commit", "blob_write", "lease", "delete",
    "journal_compact", "retention_apply", "gc", "export", "import",
    "restore", "journal", "admin",
})

# Closed reject vocabulary shared with C09 and receipts.
REJECT_REASONS = (
    "stale_parent", "stale_lease_epoch", "stale_policy", "quota_exceeded",
    "unauthorised", "pinned", "malformed",
)

# Declared capability profiles; a profile never implies rights.
CAPABILITY_PROFILES = ("volatile", "single_writer", "durable_fenced")


@dataclass(frozen=True)
class ScopeKey:
    """Normalised access scope: ``(tenant, branch)`` plus a session binding.

    Cross-tenant and foreign-branch access are always refused; ``session``
    binds commit idempotency keys without partitioning stored data.
    """

    tenant: str | None
    branch: str
    session: str = "default"


@dataclass(frozen=True)
class BlobPolicy:
    """Per-blob policy. ``source_key`` gives strict occurrence idempotency
    inside a scope: same key + same bytes returns the same ``BlobRef``;
    same key + different bytes is ``malformed``/``source_key_conflict``."""

    ttl_seconds: float | None = None
    pinned: bool = False
    legal_hold: bool = False
    retention_class: str = "default"
    source_key: str | None = None


@dataclass(frozen=True)
class BlobRef:
    """Opaque content reference scoped to ``(tenant, branch)`` — never a
    global cross-scope hash."""

    ref_id: str
    scope_id: str
    digest: str
    size_bytes: int


@dataclass(frozen=True)
class RetentionPolicy:
    """Per-scope retention knobs. ``policy_epoch`` is a monotonic generation
    counter changed only by fenced ``retention_apply`` writes."""

    default_ttl_seconds: float | None = None
    dedup_window_seconds: float = 3600.0
    dedup_window_revisions: int = 16
    grace_window_seconds: float = 60.0
    policy_epoch: int = 1


@dataclass(frozen=True)
class StoreCommitRequest:
    """One CAS commit bound to ``(scope, session, branch)``.

    ``parent_revision``/``parent_digest`` name the expected branch tip —
    ``None``/``None`` asserts genesis. ``payload_digest`` must equal the
    canonical digest of ``checkpoint`` or the request is ``malformed``.

    ``dead_refs``/``live_refs`` name payload refs whose scope tombstone
    markers move with this commit. An adapter that honours them applies
    the markers at the commit's own revision inside the commit's atomic
    section and persists them with the commit record so a restart
    replays them at that same revision, so a sibling session or a
    recovered store can never observe the state change without its
    tombstones; such adapters expose ``atomic_dead_refs = True`` and
    callers may skip the post-commit ``record_dead_refs`` fallback.
    Adapters that do not honour the fields ignore them — the caller's
    fallback publication then behaves exactly as before.
    """

    commit_id: str
    idempotency_key: str
    scope: ScopeKey
    branch: str
    parent_revision: int | None
    parent_digest: str | None
    checkpoint: Checkpoint
    payload_digest: str
    lease_epoch: int
    policy_epoch: int
    referenced_blobs: tuple[str, ...] = ()
    is_fork: bool = False
    fork_parent_branch: str | None = None
    merged_branches: tuple[str, ...] = ()
    dead_refs: frozenset[str] = frozenset()
    live_refs: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Committed:
    commit_id: str
    branch: str
    revision: int
    checkpoint: Checkpoint
    journal_seq: int
    deduplicated: bool = False


@dataclass(frozen=True)
class Rejected:
    reason: str
    detail: str = ""
    missing_right: str | None = None


@dataclass(frozen=True)
class JournalEntry:
    seq: int
    commit_id: str
    idempotency_key: str
    branch: str
    revision: int
    checkpoint_digest: str
    principal: str
    timestamp: float


@dataclass(frozen=True)
class JournalPage:
    entries: tuple[JournalEntry, ...]
    next_since: int | None


@dataclass(frozen=True)
class Lease:
    scope_id: str
    holder: str
    epoch: int
    expires_at: float


@dataclass(frozen=True)
class SnapshotHandle:
    snapshot_id: str
    scope_id: str
    revision: int
    pinned_refs: frozenset[str]
    closed: bool = False


@dataclass(frozen=True)
class ExportPage:
    export_id: str
    revision: int
    checkpoints: tuple[Checkpoint, ...]
    blob_refs: tuple[BlobRef, ...]
    next_cursor: int | None
    done: bool


@dataclass(frozen=True)
class Usage:
    scope_id: str
    bytes_used: int
    bytes_quota: int
    blob_count: int
    checkpoint_count: int
    open_snapshots: int
    open_exports: int


@dataclass(frozen=True)
class GCReport:
    reclaimed_blobs: int
    reclaimed_bytes: int
    retained_roots: int


class StoragePort(Protocol):
    """The C12 storage contract. ``auth_context`` is always the first
    parameter; stored scope is derived from records, never caller claims.

    Every method requires an explicit right from ``STORAGE_RIGHTS`` —
    scope membership alone never implies one. ``read`` gates
    ``get_checkpoint``, ``heads``, ``usage``, ``snapshot`` and
    ``read_range``; ``close_snapshot`` requires ``write`` to close any
    handle or the recorded opener's ``read`` right to close only its
    own snapshot (closing unpins evidence, a mutation); ``export``
    gates the export lifecycle; ``commit``, ``blob_write``, ``delete``,
    ``journal``, ``journal_compact``, ``lease``, ``retention_apply``
    and ``gc`` gate their namesake operations. A missing right is
    ``unauthorised`` with ``missing_right`` set.
    """

    capability_profile: str

    def get_checkpoint(
        self, auth_context: AuthContext, scope: ScopeKey,
        rev: int | None = None, *,
        pin_parent_digest: str | None = None,
    ) -> Checkpoint | Rejected: ...

    def commit(
        self, auth_context: AuthContext, req: StoreCommitRequest,
    ) -> Committed | Rejected: ...

    def put_blob(
        self, auth_context: AuthContext, scope: ScopeKey, data: bytes,
        policy: BlobPolicy | None = None,
    ) -> BlobRef | Rejected: ...

    def read_range(
        self, auth_context: AuthContext, ref: str, start: int = 0,
        end: int | None = None, *,
        pin_parent_digest: str | None = None,
    ) -> bytes | Rejected: ...

    def journal(
        self, auth_context: AuthContext, scope: ScopeKey, since: int = 0,
        page_limit: int = 50,
    ) -> JournalPage | Rejected: ...

    def snapshot(
        self, auth_context: AuthContext, scope: ScopeKey,
    ) -> SnapshotHandle | Rejected: ...

    def close_snapshot(
        self, auth_context: AuthContext, snapshot_id: str,
    ) -> bool | Rejected: ...

    def heads(
        self, auth_context: AuthContext, scope: ScopeKey,
    ) -> dict[str, Checkpoint] | Rejected: ...

    def acquire_lease(
        self, auth_context: AuthContext, scope: ScopeKey,
        ttl_seconds: float = 30.0,
    ) -> Lease | Rejected: ...

    def renew_lease(
        self, auth_context: AuthContext, scope: ScopeKey, epoch: int,
        ttl_seconds: float = 30.0,
    ) -> Lease | Rejected: ...

    def release_lease(
        self, auth_context: AuthContext, scope: ScopeKey, epoch: int,
    ) -> bool | Rejected: ...

    def delete(self, auth_context: AuthContext, ref: str) -> bool | Rejected: ...

    def journal_compact(
        self, auth_context: AuthContext, scope: ScopeKey,
        through_revision: int,
    ) -> int | Rejected: ...

    def begin_export(
        self, auth_context: AuthContext, scope: ScopeKey,
    ) -> str | Rejected: ...

    def read_export_page(
        self, auth_context: AuthContext, export_id: str, cursor: int = 0,
        page_limit: int = 50,
    ) -> ExportPage | Rejected: ...

    def close_export(
        self, auth_context: AuthContext, export_id: str,
    ) -> bool | Rejected: ...

    def usage(
        self, auth_context: AuthContext, scope: ScopeKey,
    ) -> Usage | Rejected: ...

    def retention_policy(
        self, auth_context: AuthContext, scope: ScopeKey,
    ) -> RetentionPolicy | Rejected: ...

    def apply_retention(
        self, auth_context: AuthContext, scope: ScopeKey,
        policy: RetentionPolicy,
    ) -> RetentionPolicy | Rejected: ...

    def gc(
        self, auth_context: AuthContext, scope: ScopeKey,
        live_refs: frozenset[str] = frozenset(),
    ) -> GCReport | Rejected: ...
