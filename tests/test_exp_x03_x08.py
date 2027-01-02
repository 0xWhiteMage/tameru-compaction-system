"""X03 & X08 validation and regression tests.

Covers:
- X03 (scope-aware deduplication & grouping; TCB-04/13/15/18)
- X08 (retry transparency & fault injection; arXiv:2611.23307; TCB-05/07/10/12/23/25)
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from tameru.api import (
    AuthContext,
    ContextSession,
    EffectReceipt,
    IngestEvent,
    MemoryStore,
    PendingEffect,
    PolicySnapshot,
    TrustedIngestMeta,
    export_handoff_bundle,
    import_handoff_bundle,
    merge_handoff_lineage,
)
from tameru.core.folding import fold_lossless, mask_template
from tameru.core.pipeline import error_fingerprints, preprocess_logs
from tameru.core.supersession import apply_supersession
from tameru.foundation.digest import sha256_canonical
from tameru.intent.reducer import fork as reducer_fork
from tameru.intent.state import IntentRecord, IntentState
from tameru.model.authority import Authority
from tameru.storage.port import STORAGE_RIGHTS, Committed, Rejected
from support.auth import mint_auth


def _auth(
    principal: str = "alice",
    rights: object = STORAGE_RIGHTS,
    branch: str = "main",
    tenant: str | None = None,
    epoch: int = 1,
) -> AuthContext:
    return mint_auth(principal, rights, branch=branch, tenant=tenant, epoch=epoch)  # type: ignore[arg-type]


def _policy(**kw: object) -> PolicySnapshot:
    base: dict[str, object] = {
        "strategy": "extract",
        "budget_tokens": 200_000,
        "pin_count": 0,
    }
    base.update(kw)
    return PolicySnapshot(**base)  # type: ignore[arg-type]


def _meta(
    authority: Authority = Authority.USER,
    branch: str = "main",
    **kw: object,
) -> TrustedIngestMeta:
    base: dict[str, object] = {"source_authority": authority, "branch": branch}
    base.update(kw)
    return TrustedIngestMeta(**base)  # type: ignore[arg-type]


def _ev(event_id: str, text: str, **kw: object) -> IngestEvent:
    base: dict[str, object] = {"event_id": event_id, "role": "user", "text": text}
    base.update(kw)
    return IngestEvent(**base)  # type: ignore[arg-type]


def _redigest_bundle(bundle: dict) -> None:
    bundle["integrity_digest"] = sha256_canonical({
        k: bundle[k]
        for k in (
            "manifest", "records", "refs", "lineage", "parents",
            "workspace_fingerprint", "source_tenant", "source_branch",
        )
    })
    bundle["handoff_digest"] = sha256_canonical({
        "manifest_integrity": bundle["integrity_digest"],
        "pending_effects": bundle["pending_effects"],
        "workspace_refs": bundle["workspace_refs"],
    })


class _FaultStore:
    """Deterministic fault-injecting StoragePort wrapper over MemoryStore."""

    def __init__(self, inner: MemoryStore) -> None:
        self.inner = inner
        self.fail_next_commit_before = False
        self.drop_next_commit_ack = False
        self.capture_next_commit = False
        self.captured_commit: tuple[AuthContext, object] | None = None
        self.commit_attempts = 0
        self.non_dedup_commits = 0
        self.dedup_commits = 0

    def __getattr__(self, name: str) -> object:
        return getattr(self.inner, name)

    def commit(self, auth_context: AuthContext, req: object) -> Committed | Rejected:
        self.commit_attempts += 1
        if self.capture_next_commit:
            self.capture_next_commit = False
            self.captured_commit = (auth_context, req)
            return Rejected("storage_unavailable", detail="delayed")
        if self.fail_next_commit_before:
            self.fail_next_commit_before = False
            raise RuntimeError("injected crash before durable commit")
        res = self.inner.commit(auth_context, req)  # type: ignore[arg-type]
        if isinstance(res, Committed):
            if res.deduplicated:
                self.dedup_commits += 1
            else:
                self.non_dedup_commits += 1
            if self.drop_next_commit_ack:
                self.drop_next_commit_ack = False
                raise TimeoutError("injected ack loss after durable commit")
        return res

    def replay_captured(self) -> Committed | Rejected:
        assert self.captured_commit is not None
        auth_context, req = self.captured_commit
        self.captured_commit = None
        return self.inner.commit(auth_context, req)  # type: ignore[arg-type]


# ======================================================================
# X03 — Scope-aware deduplication & grouping
# ======================================================================


def test_x03_repeated_identical_ci_output_collapses_losslessly() -> None:
    line = "INFO [build] Compiling module alpha_beta_gamma_delta (step 1/10)"
    text = "\n".join([line] * 50)
    folded, stats = fold_lossless(text)
    assert stats["runs_collapsed"] == 1
    assert stats["saved_chars"] > 0
    assert line in folded
    assert "[×49 identical lines]" in folded
    assert fold_lossless(folded)[0] == folded

    pp = preprocess_logs([line] * 50)
    assert pp == [f"[×50] {line}"]
    assert preprocess_logs([line] * 50, structural=True) == [f"[×50] {line}"]


def test_x03_structural_mode_preserves_distinct_error_paths_numbers_units_versions() -> None:
    distinct_pairs = [
        ("ERROR in /repos/repo1/src/auth.py:42: connection refused",
         "ERROR in /repos/repo2/src/auth.py:42: connection refused"),
        ("ERROR in repo1/src/auth.py:42: connection refused",
         "ERROR in repo2/src/auth.py:42: connection refused"),
        ("ERROR assert 409 != 200", "ERROR assert 500 != 200"),
        ("ERROR timeout after 30ms", "ERROR timeout after 30s"),
        ("ERROR drop rate 4.8%", "ERROR drop rate 4.3%"),
        ("ERROR sdk v1.2.3 incompatible", "ERROR sdk v1.2.4 incompatible"),
    ]
    for a, b in distinct_pairs:
        folded, _ = fold_lossless(f"{a}\n{b}")
        assert folded == f"{a}\n{b}"
        out = preprocess_logs([a, b], structural=True)
        assert a in out and b in out


def test_x03_non_digit_repo_paths_and_negations_stay_distinct() -> None:
    a = "ERROR in /repos/repo-a/src/auth.py:42: connection refused"
    b = "ERROR in /repos/repo-b/src/auth.py:42: connection refused"
    assert mask_template(a.lower()) != mask_template(b.lower())
    assert len(error_fingerprints(f"{a}\n{b}")) == 2

    assert mask_template("error action allowed") != mask_template("error action not allowed")
    assert mask_template("info step passed") != mask_template("info step failed")
    assert len(error_fingerprints("ERROR action allowed\nERROR action not allowed")) == 2


def test_x03_multilingual_distinct_lines_preserved_in_fold_and_structural_logs() -> None:
    lines = [
        "ERROR connection failed 409",
        "错误 连接超时 30ms",
        "错误 连接超时 30s",
        "エラー 接続タイムアウト 409",
        "エラー 接続タイムアウト 500",
        "خطأ فشل الاتصال 409",
        "ОШИБКА код 409",
        "오류 연결 실패 409",
        "오류 연결 실패 500",
    ]
    folded, _ = fold_lossless("\n".join(lines))
    assert folded.split("\n") == lines
    out = preprocess_logs(lines, structural=True)
    for ln in lines:
        assert ln in out


def test_x03_cross_section_same_name_assignment_not_evicted_by_marker_value() -> None:
    """Regression: a pure assignment whose value contains a marker word
    (e.g. ``override.internal`` or ``disabled``) in one INI/YAML section
    MUST NOT bypass section scoping and evict a different section."""
    scored = [
        {"text": "[database]\nhost_addr = db.internal"},
        {"text": "[cache]\nhost_addr = cache.internal"},
        {"text": "host_addr = override.internal"},
    ]
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {0, 2}
    assert scored[2].get("emit_prefix") == ["[cache]"]

    # Same regression across two explicit sections sharing >=2 tokens.
    scored2 = [
        {"text": "[service_a]\nauth_mode = enabled\nretry_mode = auto"},
        {"text": "[service_b]\nauth_mode = disabled\nretry_mode = auto"},
    ]
    kept2 = apply_supersession(scored2, {0, 1})
    assert kept2 == {0, 1}


def test_x03_comment_bearing_sections_still_scope_safe() -> None:
    """Regression: comments in either config block must not disable the guard."""
    cases = [
        # Comment-only line in the marker-bearing block (review reproducer).
        [
            "[database]\nhost_addr = db.internal",
            "[cache]\n# override host_addr for local runs\nhost_addr = cache.internal",
        ],
        # Comment-only lines in both blocks.
        [
            "[database]\n# primary database\nhost_addr = db.internal",
            "[cache]\n# local cache\nhost_addr = cache.internal",
        ],
        # Trailing comments in both blocks, including a marker word.
        [
            "[database]\nhost_addr = db.internal # db host",
            "[cache]\nhost_addr = cache.internal # override",
        ],
        # Both forms combined; shares two terms across sections.
        [
            "[service_a]\nauth_mode = enabled\nretry_mode = auto",
            "[service_b]\n# override auth in local runs\nauth_mode = disabled # local\nretry_mode = auto # timeout",
        ],
    ]
    for blocks in cases:
        scored = [{"text": block} for block in blocks]
        kept = apply_supersession(scored, set(range(len(blocks))))
        assert kept == set(range(len(blocks))), blocks


def test_x03_commented_block_is_not_deleted_as_stale() -> None:
    """Deletion safety stays conservative: comments prevent stale-block removal."""
    scored = [
        {"text": "[database]\n# keep this operator note\nhost_addr = db.internal"},
        {"text": "[database]\nhost_addr = new.internal"},
    ]
    kept = apply_supersession(scored, {0, 1})
    assert kept == {0, 1}


def test_x03_x08_benchmark_evidence_is_reproducible() -> None:
    root = Path(__file__).resolve().parents[1]
    harness = root / "benchmarks" / "x03_x08_validation" / "run.py"
    committed = json.loads(
        (harness.parent / "result.json").read_text(encoding="utf-8")
    )
    assert committed["count_method"] == "regex-alnum-and-symbol-v1"
    assert "tokenizers" not in committed
    adversarial = committed["x03"]["adversarial"]
    assert "fold_10k_lines_ms" not in adversarial
    assert "fold_10k_peak_kb" not in adversarial
    assert "mask_2k_pathological_ms" not in adversarial
    proc = subprocess.run(
        [sys.executable, str(harness), "--check"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_x03_adversarial_long_repeated_input_is_bounded() -> None:
    line = "INFO [worker] heartbeat status=ok subsystem=billing_pipeline"
    text = "\n".join([line] * 10_000)
    t0 = time.perf_counter()
    folded, stats = fold_lossless(text)
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0
    assert stats["runs_collapsed"] == 1
    assert len(folded) < len(text)
    assert fold_lossless(folded)[0] == folded

    t1 = time.perf_counter()
    long_line = "a" * 20_000 + "/1/" + "b" * 20_000
    masked = mask_template(long_line[:2000])
    assert time.perf_counter() - t1 < 1.0
    assert len(masked) <= 2000


# ======================================================================
# X08 — Retry transparency & fault injection
# ======================================================================


def test_x08_ack_lost_after_write_retries_without_duplicate_commit() -> None:
    base = MemoryStore()
    fs = _FaultStore(base)
    s = ContextSession(fs, _auth(), _policy(), session_id="s-ack")
    fs.drop_next_commit_ack = True

    first = s.ingest(_ev("e1", "create artifact", kind="task"), _meta(), auth_context=_auth())
    assert first.committed is False
    assert first.reject_reason == "storage_unavailable"
    assert s.state().revision == 0
    assert fs.non_dedup_commits == 1

    retry = s.ingest(_ev("e1", "create artifact", kind="task"), _meta(), auth_context=_auth())
    assert retry.committed is True
    assert s.state().revision == 1
    assert fs.non_dedup_commits == 1
    assert fs.dedup_commits == 1
    assert len(base.journal(_auth(), s._scope).entries) == 1  # type: ignore[union-attr]


def test_x08_handoff_ack_lost_retries_cleanly_on_same_and_fresh_receiver() -> None:
    base = MemoryStore()
    fs = _FaultStore(base)
    src = ContextSession(base, _auth(), _policy(), session_id="src-ack")
    src.ingest(_ev("g1", "goal one", kind="goal"), _meta(), auth_context=_auth())
    bundle = export_handoff_bundle(
        src, _auth(),
        pending_effects=(PendingEffect("eff-1", "write", "unknown"),),
    )
    assert isinstance(bundle, dict)
    receipt = EffectReceipt("eff-1", "completed", "host-1")

    rcv = ContextSession(fs, _auth(), _policy(), session_id="rcv-ack")
    fs.drop_next_commit_ack = True
    attempt1 = import_handoff_bundle(rcv, _auth(), bundle, effect_receipts=(receipt,))
    assert attempt1.accepted is False
    assert attempt1.session_decision is not None
    assert attempt1.session_decision.reject_reason == "storage_unavailable"
    assert len(base.journal(_auth(), src._scope).entries) == 2  # type: ignore[union-attr]

    # Retry on same receiver deduplicates cleanly.
    attempt2 = import_handoff_bundle(rcv, _auth(), bundle, effect_receipts=(receipt,))
    assert attempt2.accepted is True
    assert len(base.journal(_auth(), src._scope).entries) == 2  # type: ignore[union-attr]

    # Fresh receiver with same session_id also deduplicates cleanly.
    rcv_fresh = ContextSession(fs, _auth(), _policy(), session_id="rcv-ack")
    attempt3 = import_handoff_bundle(rcv_fresh, _auth(), bundle, effect_receipts=(receipt,))
    assert attempt3.accepted is True
    assert len(base.journal(_auth(), src._scope).entries) == 2  # type: ignore[union-attr]


def test_x08_delayed_write_and_retry_after_successor_rejected() -> None:
    base = MemoryStore()
    fs = _FaultStore(base)
    s = ContextSession(fs, _auth(), _policy(), session_id="s-delay")
    # Capture a slow attempt's commit request before it lands.
    fs.capture_next_commit = True
    slow = s.ingest(_ev("e1", "slow write", kind="task"), _meta(), auth_context=_auth())
    assert slow.committed is False
    assert slow.reject_reason == "storage_unavailable"

    # Successor commits while the slow write is in flight.
    succ = s.ingest(_ev("e2", "newer successor", kind="task"), _meta(), auth_context=_auth())
    assert succ.committed is True
    assert succ.revision == 1

    # Delayed write arrives after successor -> fenced by lease epoch before parent check.
    delayed_res = fs.replay_captured()
    assert isinstance(delayed_res, Rejected)
    assert delayed_res.reason == "stale_lease_epoch"
    assert len(base.journal(_auth(), s._scope).entries) == 1  # type: ignore[union-attr]

    # Retry of old handoff bundle after successor -> rejected stale_parent.
    bundle = export_handoff_bundle(s, _auth())
    assert isinstance(bundle, dict)
    s.ingest(_ev("e3", "post-export successor", kind="task"), _meta(), auth_context=_auth())
    rcv = ContextSession(base, _auth(), _policy(), session_id="rcv-stale")
    old_imp = import_handoff_bundle(rcv, _auth(), bundle)
    assert old_imp.accepted is False
    assert old_imp.session_decision is not None
    assert old_imp.session_decision.reject_reason == "stale_parent"


def test_x08_crash_before_commit_leaves_no_durable_state() -> None:
    base = MemoryStore()
    fs = _FaultStore(base)
    s = ContextSession(fs, _auth(), _policy(), session_id="s-crash")
    fs.fail_next_commit_before = True
    res = s.ingest(_ev("e1", "write", kind="task"), _meta(), auth_context=_auth())
    assert res.committed is False
    assert res.reject_reason == "storage_unavailable"
    assert s.state().revision == 0
    assert base.journal(_auth(), s._scope).entries == ()  # type: ignore[union-attr]


def test_x08_denied_revoked_and_foreign_scope_blocked() -> None:
    base = MemoryStore()
    src = ContextSession(base, _auth("alice", tenant="t1"), _policy(), session_id="src-sec")
    src.ingest(_ev("g1", "goal", kind="goal"), _meta(tenant="t1"), auth_context=_auth("alice", tenant="t1"))
    perm = IntentRecord(
        record_id="perm-host", kind="permission_ref", status="active",
        authority="system", payload_digest="ab" * 32,
        valid_from_revision=1, branch=src._state.branch, provenance="host",
    )
    src._state = replace(src._state, records=src._state.records + (perm,))  # type: ignore[attr-defined]
    bundle = export_handoff_bundle(src, _auth("alice", tenant="t1"))
    assert isinstance(bundle, dict)
    assert all(r["record_id"] != "perm-host" for r in bundle["records"])

    # Foreign tenant rejected.
    rcv_t2 = ContextSession(base, _auth("alice", tenant="t2"), _policy(), session_id="rcv-t2")
    d_t2 = import_handoff_bundle(rcv_t2, _auth("alice", tenant="t2"), bundle)
    assert d_t2.accepted is False
    assert d_t2.session_decision is not None
    assert d_t2.session_decision.reject_reason == "foreign_scope_import"

    # Revoked principal rejected.
    base.revoke_principal("bob")
    rcv_bob = ContextSession(base, _auth("bob", tenant="t1"), _policy(), session_id="rcv-bob")
    d_bob = import_handoff_bundle(rcv_bob, _auth("bob", tenant="t1"), bundle)
    assert d_bob.accepted is False
    assert d_bob.session_decision is not None
    assert d_bob.session_decision.reject_reason == "unauthorised"


def test_x08_racing_sessions_merge_preserves_conflicts_and_revocation() -> None:
    base = MemoryStore()
    s1 = ContextSession(base, _auth(), _policy(), session_id="race-1")
    s2 = ContextSession(base, _auth(), _policy(), session_id="race-2")
    r1 = s1.ingest(_ev("shared", "session 1 write", kind="task"), _meta(), auth_context=_auth())
    r2 = s2.ingest(_ev("shared", "session 2 write", kind="task"), _meta(), auth_context=_auth())
    assert r1.committed is True
    assert r2.committed is False
    assert r2.reject_reason == "stale_parent"

    # Conflicting lineage merge keeps target & records conflict without auto-resolve.
    forked = reducer_fork(s1.state(), "worker-b")
    assert isinstance(forked, IntentState)
    diverged = replace(
        forked,
        records=tuple(
            replace(r, payload_digest="ff" * 32) if r.record_id == "shared" and r.current else r
            for r in forked.records
        ),
    )
    merged = merge_handoff_lineage(s1.state(), diverged, branch="main")
    assert any(c.record_id == "shared" and c.reason == "merge-conflict" for c in merged.conflicts)

    # Permission revocation conflict fails closed.
    perm_active = IntentRecord(
        record_id="p1", kind="permission_ref", status="active",
        authority="system", payload_digest="aa" * 32,
        valid_from_revision=1, branch="main", provenance="host",
    )
    left = replace(s1.state(), records=s1.state().records + (perm_active,))
    right = replace(forked, revoked_permissions=frozenset({"p1"}))
    with pytest.raises(ValueError, match="permission-revocation-conflict"):
        merge_handoff_lineage(left, right, branch="main")


def test_x08_duplicate_effect_ids_and_conflicting_receipts_fail_closed() -> None:
    base = MemoryStore()
    src = ContextSession(base, _auth(), _policy(), session_id="src-eff")
    src.ingest(_ev("g1", "goal", kind="goal"), _meta(), auth_context=_auth())

    # Duplicate effect_id crafted in bundle with recomputed digests must fail closed.
    b_dup = export_handoff_bundle(src, _auth())
    assert isinstance(b_dup, dict)
    b_dup["pending_effects"] = [
        {"effect_id": "eff-dup", "kind": "file_write", "status": "completed", "target_record_id": None},
        {"effect_id": "eff-dup", "kind": "file_write", "status": "unknown", "target_record_id": None},
    ]
    _redigest_bundle(b_dup)
    rcv1 = ContextSession(base, _auth(), _policy(), session_id="rcv-dup")
    d_dup = import_handoff_bundle(
        rcv1, _auth(), b_dup,
        effect_receipts=(EffectReceipt("eff-dup", "aborted", "host-1"),),
    )
    assert d_dup.accepted is False
    assert d_dup.reason == "handoff_integrity_failed"
    assert rcv1.state().revision == 0

    # Contradicting duplicate EffectReceipts must block & escalate.
    b_unk = export_handoff_bundle(
        src, _auth(),
        pending_effects=(PendingEffect("eff-c", "write", "unknown"),),
    )
    assert isinstance(b_unk, dict)
    rcv2 = ContextSession(base, _auth(), _policy(), session_id="rcv-conf")
    d_conf = import_handoff_bundle(
        rcv2, _auth(), b_unk,
        effect_receipts=(
            EffectReceipt("eff-c", "aborted", "host-a"),
            EffectReceipt("eff-c", "completed", "host-b"),
        ),
    )
    assert d_conf.accepted is False
    assert d_conf.blocked_effects == ("eff-c",)
    assert d_conf.needs_clarification is True
    assert rcv2.state().revision == 0

    # Host receipt contradicting bundle's claimed terminal status must block & escalate.
    b_term = export_handoff_bundle(
        src, _auth(),
        pending_effects=(PendingEffect("eff-t", "write", "completed"),),
    )
    assert isinstance(b_term, dict)
    rcv3 = ContextSession(base, _auth(), _policy(), session_id="rcv-contra")
    d_contra = import_handoff_bundle(
        rcv3, _auth(), b_term,
        effect_receipts=(EffectReceipt("eff-t", "aborted", "host-real"),),
    )
    assert d_contra.accepted is False
    assert d_contra.blocked_effects == ("eff-t",)
    assert d_contra.needs_clarification is True
    assert rcv3.state().revision == 0

    # Identical duplicate EffectReceipts remain idempotent and proceed.
    rcv4 = ContextSession(base, _auth(), _policy(), session_id="rcv-idem")
    d_idem = import_handoff_bundle(
        rcv4, _auth(), b_unk,
        effect_receipts=(
            EffectReceipt("eff-c", "completed", "host-a"),
            EffectReceipt("eff-c", "completed", "host-b"),
        ),
    )
    assert d_idem.accepted is True
    assert d_idem.resolved_effects == (("eff-c", "completed"),)


def test_x08_mismatched_receipt_and_tampered_digest_block_safely() -> None:
    base = MemoryStore()
    src = ContextSession(base, _auth(), _policy(), session_id="src-mis")
    src.ingest(_ev("g1", "goal", kind="goal"), _meta(), auth_context=_auth())
    bundle = export_handoff_bundle(
        src, _auth(),
        pending_effects=(PendingEffect("eff-real", "write", "unknown"),),
    )
    assert isinstance(bundle, dict)

    # Mismatched receipt leaves unknown effect blocked.
    rcv1 = ContextSession(base, _auth(), _policy(), session_id="rcv-mis")
    d_mis = import_handoff_bundle(
        rcv1, _auth(), bundle,
        effect_receipts=(EffectReceipt("eff-forged", "completed", "host-f"),),
    )
    assert d_mis.accepted is False
    assert d_mis.reason == "unknown_pending_effect"
    assert d_mis.blocked_effects == ("eff-real",)
    assert d_mis.needs_clarification is True
    assert rcv1.state().revision == 0

    # Tampered handoff_digest fails integrity before import.
    bad = dict(bundle)
    bad["handoff_digest"] = "0" * 64
    rcv2 = ContextSession(base, _auth(), _policy(), session_id="rcv-tamper")
    d_bad = import_handoff_bundle(rcv2, _auth(), bad)
    assert d_bad.accepted is False
    assert d_bad.reason == "handoff_integrity_failed"
    assert rcv2.state().revision == 0
