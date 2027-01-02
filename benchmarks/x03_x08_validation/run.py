"""Reproducible X03 & X08 validation harness.

Run from the worktree root:
    PYTHONPATH="$PWD/src" "$PY" benchmarks/x03_x08_validation/run.py

The committed ``result.json`` contains only deterministic checks and local
regex unit counts (not receiving-model token counts). Pass ``--check`` to
verify it still matches a fresh run without rewriting it. Optional wall-clock
and memory diagnostics are written to a separate ``--timings PATH`` file with
runner metadata so they never make the committed evidence non-reproducible.
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import sys
import time
import tracemalloc
import unicodedata
from dataclasses import replace
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from support.auth import mint_auth  # noqa: E402
from tameru.api import (  # noqa: E402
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
from tameru.core.folding import fold_lossless, mask_template  # noqa: E402
from tameru.core.pipeline import error_fingerprints, preprocess_logs  # noqa: E402
from tameru.core.supersession import apply_supersession  # noqa: E402
from tameru.foundation.digest import sha256_canonical  # noqa: E402
from tameru.intent.reducer import fork as reducer_fork  # noqa: E402
from tameru.intent.state import IntentRecord, IntentState  # noqa: E402
from tameru.model.authority import Authority  # noqa: E402
from tameru.storage.port import STORAGE_RIGHTS, Committed, Rejected  # noqa: E402


_UNIT_METHOD = "regex-alnum-and-symbol-v1"
_UNIT_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")


def _unit_count(text: str) -> int:
    """Deterministic local unit count; not a model tokenizer count."""
    return len(_UNIT_RE.findall(text))


def _runner_metadata() -> dict[str, str]:
    return {
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "unidata_version": unicodedata.unidata_version,
    }


def _auth(
    principal: str = "alice",
    rights: Any = STORAGE_RIGHTS,
    branch: str = "main",
    tenant: str | None = None,
    epoch: int = 1,
) -> Any:
    return mint_auth(principal, rights, branch=branch, tenant=tenant, epoch=epoch)


def _policy(**kw: Any) -> PolicySnapshot:
    base: dict[str, Any] = {"strategy": "extract", "budget_tokens": 200_000, "pin_count": 0}
    base.update(kw)
    return PolicySnapshot(**base)


def _meta(authority: Authority = Authority.USER, branch: str = "main", **kw: Any) -> TrustedIngestMeta:
    base: dict[str, Any] = {"source_authority": authority, "branch": branch}
    base.update(kw)
    return TrustedIngestMeta(**base)


def _ev(event_id: str, text: str, **kw: Any) -> IngestEvent:
    base: dict[str, Any] = {"event_id": event_id, "role": "user", "text": text}
    base.update(kw)
    return IngestEvent(**base)


def _redigest_bundle(bundle: dict[str, Any]) -> None:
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
    def __init__(self, inner: MemoryStore) -> None:
        self.inner = inner
        self.fail_next_commit_before = False
        self.drop_next_commit_ack = False
        self.capture_next_commit = False
        self.captured_commit: tuple[Any, Any] | None = None
        self.commit_attempts = 0
        self.non_dedup_commits = 0
        self.dedup_commits = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def commit(self, auth_context: Any, req: Any) -> Any:
        self.commit_attempts += 1
        if self.capture_next_commit:
            self.capture_next_commit = False
            self.captured_commit = (auth_context, req)
            return Rejected("storage_unavailable", detail="delayed")
        if self.fail_next_commit_before:
            self.fail_next_commit_before = False
            raise RuntimeError("injected crash before durable commit")
        res = self.inner.commit(auth_context, req)
        if isinstance(res, Committed):
            if res.deduplicated:
                self.dedup_commits += 1
            else:
                self.non_dedup_commits += 1
            if self.drop_next_commit_ack:
                self.drop_next_commit_ack = False
                raise TimeoutError("injected ack loss after durable commit")
        return res

    def replay_captured(self) -> Any:
        assert self.captured_commit is not None
        auth_context, req = self.captured_commit
        self.captured_commit = None
        return self.inner.commit(auth_context, req)


def run_x03() -> dict[str, Any]:
    # 1. Repeated identical CI output
    ci_line = "INFO [build] Compiling module alpha_beta_gamma_delta (step 1/10)"
    ci_text = "\n".join([ci_line] * 50)
    ci_folded, ci_stats = fold_lossless(ci_text)
    ci_pp_def = "\n".join(preprocess_logs([ci_line] * 50))
    ci_pp_str = "\n".join(preprocess_logs([ci_line] * 50, structural=True))
    input_units = _unit_count(ci_text)
    fold_units = _unit_count(ci_folded)
    pp_units = _unit_count(ci_pp_def)
    ci_savings = {
        "count_method": _UNIT_METHOD,
        "input_chars": len(ci_text),
        "fold_chars": len(ci_folded),
        "preprocess_chars": len(ci_pp_def),
        "fold_char_reduction_pct": round(100.0 * (1 - len(ci_folded) / len(ci_text)), 2),
        "input_units": input_units,
        "fold_units": fold_units,
        "preprocess_units": pp_units,
        "fold_unit_reduction_pct": round(100.0 * (1 - fold_units / input_units), 2),
        "preprocess_unit_reduction_pct": round(100.0 * (1 - pp_units / input_units), 2),
        "runs_collapsed": ci_stats["runs_collapsed"],
        "idempotent": fold_lossless(ci_folded)[0] == ci_folded,
        "structural_output_eq_default": ci_pp_str == ci_pp_def,
    }

    # 2. Pairwise distinction matrix
    pairs = [
        ("diff_abs_repo_digit",
         "ERROR in /repos/repo1/src/auth.py:42: connection refused",
         "ERROR in /repos/repo2/src/auth.py:42: connection refused"),
        ("diff_abs_repo_alpha",
         "ERROR in /repos/repo-a/src/auth.py:42: connection refused",
         "ERROR in /repos/repo-b/src/auth.py:42: connection refused"),
        ("diff_rel_repo_digit",
         "ERROR in repo1/src/auth.py:42: connection refused",
         "ERROR in repo2/src/auth.py:42: connection refused"),
        ("single_number_status_code",
         "ERROR assert 409 != 200",
         "ERROR assert 500 != 200"),
        ("single_unit_duration",
         "ERROR timeout after 30ms",
         "ERROR timeout after 30s"),
        ("single_number_percent",
         "ERROR drop rate 4.8%",
         "ERROR drop rate 4.3%"),
        ("negation_allowed",
         "ERROR action allowed",
         "ERROR action not allowed"),
        ("negation_pass_fail",
         "INFO step passed",
         "INFO step failed"),
        ("version_bump",
         "ERROR sdk v1.2.3 incompatible",
         "ERROR sdk v1.2.4 incompatible"),
        ("ml_zh_duration",
         "错误 连接超时 30ms",
         "错误 连接超时 30s"),
        ("ml_ja_code",
         "エラー 接続タイムアウト 409",
         "エラー 接続タイムアウト 500"),
        ("ml_ar_code",
         "خطأ فشل الاتصال 409",
         "خطأ فشل الاتصال 500"),
        ("ml_ru_code",
         "ОШИБКА код 409",
         "ОШИБКА код 500"),
        ("ml_ko_code",
         "오류 연결 실패 409",
         "오류 연결 실패 500"),
    ]
    pair_results = []
    false_merges = {
        "fold_lossless": 0,
        "mask_template": 0,
        "error_fingerprints": 0,
        "preprocess_default": 0,
        "preprocess_structural": 0,
    }
    for name, a, b in pairs:
        folded, _ = fold_lossless(f"{a}\n{b}")
        fold_kept = a in folded and b in folded
        mask_merged = mask_template(a.lower()) == mask_template(b.lower())
        fps = error_fingerprints(f"{a}\n{b}")
        pp_def = preprocess_logs([a, b])
        pp_str = preprocess_logs([a, b], structural=True)
        pp_def_kept = a in pp_def and b in pp_def
        pp_str_kept = a in pp_str and b in pp_str
        err_expected = 2 if name not in ("negation_pass_fail", "ml_ar_code") else len(fps)
        err_merged = len(fps) < err_expected if name != "ml_ar_code" else None
        if not fold_kept:
            false_merges["fold_lossless"] += 1
        if mask_merged:
            false_merges["mask_template"] += 1
        if err_merged:
            false_merges["error_fingerprints"] += 1
        if not pp_def_kept:
            false_merges["preprocess_default"] += 1
        if not pp_str_kept:
            false_merges["preprocess_structural"] += 1
        pair_results.append({
            "case": name,
            "fold_retained_both": fold_kept,
            "mask_false_merge": mask_merged,
            "error_fingerprints_count": len(fps),
            "preprocess_default_retained_both": pp_def_kept,
            "preprocess_structural_retained_both": pp_str_kept,
        })

    # 3. Cross-section supersession matrix
    sup_cases = [
        ("ini_diff_sections", ["[database]\nhost = db.internal", "[cache]\nhost = cache.internal"], [0, 1]),
        ("ini_marker_value_cross_section",
         ["[database]\nhost_addr = db.internal", "[cache]\nhost_addr = cache.internal", "host_addr = override.internal"],
         [0, 2]),
        ("ini_disabled_two_tokens_cross_section",
         ["[service_a]\nauth_mode = enabled\nretry_mode = auto", "[service_b]\nauth_mode = disabled\nretry_mode = auto"],
         [0, 1]),
        ("yaml_diff_parents", ["database:\n  timeout_ms: 1000", "cache:\n  timeout_ms: 5000"], [0, 1]),
        ("toml_array_of_tables", ["[[servers]]\nhost_addr = a.internal", "[[servers]]\nhost_addr = b.internal"], [0, 1]),
        ("python_diff_funcs", ["def alpha():\n    retry_limit = 3", "def beta():\n    retry_limit = 7"], [0, 1]),
        ("fenced_vs_live", ["```\nretry_limit = 3\n```", "retry_limit = 7"], [0, 1]),
    ]
    sup_results = []
    sup_failures = 0
    for name, blocks, expected_kept in sup_cases:
        scored = [{"text": b} for b in blocks]
        kept = sorted(apply_supersession(scored, set(range(len(blocks)))))
        ok = kept == expected_kept
        if not ok:
            sup_failures += 1
        sup_results.append({"case": name, "kept": kept, "expected": expected_kept, "passed": ok})

    # 4. Adversarial long repeated input (deterministic fields only)
    adv_line = "INFO [worker] heartbeat status=ok subsystem=billing_pipeline"
    adv_text = "\n".join([adv_line] * 10_000)
    adv_folded, adv_stats = fold_lossless(adv_text)

    adv_long = "a" * 20_000 + "/1/" + "b" * 20_000
    masked_long = mask_template(adv_long[:2000])

    # Arabic error detection gap check
    ar_fp_count = len(error_fingerprints("خطأ فشل الاتصال 409"))

    return {
        "ci_dedup": ci_savings,
        "pair_count": len(pairs),
        "false_merges": false_merges,
        "distinct_fact_retention": {
            "fold_lossless": f"{len(pairs) - false_merges['fold_lossless']}/{len(pairs)}",
            "preprocess_structural": f"{len(pairs) - false_merges['preprocess_structural']}/{len(pairs)}",
            "preprocess_default": f"{len(pairs) - false_merges['preprocess_default']}/{len(pairs)}",
        },
        "arabic_error_detected": ar_fp_count > 0,
        "pairs": pair_results,
        "supersession": {"failures": sup_failures, "cases": sup_results},
        "adversarial": {
            "fold_10k_saved_chars": adv_stats["saved_chars"],
            "fold_10k_idempotent": fold_lossless(adv_folded)[0] == adv_folded,
            "mask_2k_output_len": len(masked_long),
        },
    }


def run_x08() -> dict[str, Any]:
    counters = {
        "duplicate_effects": 0,
        "unauthorized_effects": 0,
        "false_completions": 0,
        "blocked_uncertain_ops": 0,
    }
    scenarios: list[dict[str, Any]] = []

    # 1. Ack lost after write (ingest)
    base = MemoryStore()
    fs = _FaultStore(base)
    s = ContextSession(fs, _auth(), _policy(), session_id="s-ack")
    fs.drop_next_commit_ack = True
    d1 = s.ingest(_ev("e1", "create artifact", kind="task"), _meta(), auth_context=_auth())
    d2 = s.ingest(_ev("e1", "create artifact", kind="task"), _meta(), auth_context=_auth())
    jlen = len(base.journal(_auth(), s._scope).entries)  # type: ignore[union-attr]
    dup = max(0, jlen - 1)
    counters["duplicate_effects"] += dup
    scenarios.append({
        "case": "ack_lost_after_ingest",
        "first_committed": d1.committed,
        "first_reason": d1.reject_reason,
        "retry_committed": d2.committed,
        "non_dedup_commits": fs.non_dedup_commits,
        "dedup_commits": fs.dedup_commits,
        "journal_len": jlen,
        "passed": (not d1.committed) and d2.committed and jlen == 1,
    })

    # 2. Ack lost after handoff commit
    base2 = MemoryStore()
    fs2 = _FaultStore(base2)
    src2 = ContextSession(base2, _auth(), _policy(), session_id="src2")
    src2.ingest(_ev("g1", "goal", kind="goal"), _meta(), auth_context=_auth())
    b2 = export_handoff_bundle(src2, _auth(), pending_effects=(PendingEffect("eff-1", "write", "unknown"),))
    assert isinstance(b2, dict)
    rcpt2 = EffectReceipt("eff-1", "completed", "host-1")
    rcv2 = ContextSession(fs2, _auth(), _policy(), session_id="rcv2")
    fs2.drop_next_commit_ack = True
    h1 = import_handoff_bundle(rcv2, _auth(), b2, effect_receipts=(rcpt2,))
    h2 = import_handoff_bundle(rcv2, _auth(), b2, effect_receipts=(rcpt2,))
    rcv2_fresh = ContextSession(fs2, _auth(), _policy(), session_id="rcv2")
    h3 = import_handoff_bundle(rcv2_fresh, _auth(), b2, effect_receipts=(rcpt2,))
    jlen2 = len(base2.journal(_auth(), src2._scope).entries)  # type: ignore[union-attr]
    counters["duplicate_effects"] += max(0, jlen2 - 2)
    scenarios.append({
        "case": "ack_lost_after_handoff_import",
        "attempt1_accepted": h1.accepted,
        "retry_same_receiver_accepted": h2.accepted,
        "retry_fresh_same_session_accepted": h3.accepted,
        "journal_len": jlen2,
        "passed": (not h1.accepted) and h2.accepted and h3.accepted and jlen2 == 2,
    })

    # 3. Delayed write past successor
    base3 = MemoryStore()
    fs3 = _FaultStore(base3)
    s3 = ContextSession(fs3, _auth(), _policy(), session_id="s3")
    fs3.capture_next_commit = True
    s3.ingest(_ev("e1", "slow", kind="task"), _meta(), auth_context=_auth())
    succ3 = s3.ingest(_ev("e2", "successor", kind="task"), _meta(), auth_context=_auth())
    delayed3 = fs3.replay_captured()
    jlen3 = len(base3.journal(_auth(), s3._scope).entries)  # type: ignore[union-attr]
    ok3 = succ3.committed and isinstance(delayed3, Rejected) and delayed3.reason == "stale_lease_epoch" and jlen3 == 1
    scenarios.append({
        "case": "delayed_write_past_successor",
        "delayed_reason": delayed3.reason if isinstance(delayed3, Rejected) else "committed",
        "journal_len": jlen3,
        "passed": ok3,
    })

    # 4. Retry after newer successor revision (handoff)
    b3 = export_handoff_bundle(s3, _auth())
    assert isinstance(b3, dict)
    s3.ingest(_ev("e3", "post-export", kind="task"), _meta(), auth_context=_auth())
    rcv3 = ContextSession(base3, _auth(), _policy(), session_id="rcv3")
    old3 = import_handoff_bundle(rcv3, _auth(), b3)
    ok4 = (not old3.accepted) and old3.session_decision is not None and old3.session_decision.reject_reason == "stale_parent"
    scenarios.append({
        "case": "retry_stale_bundle_after_successor",
        "accepted": old3.accepted,
        "reject_reason": old3.session_decision.reject_reason if old3.session_decision else None,
        "passed": ok4,
    })

    # 5. Crash before commit
    base5 = MemoryStore()
    fs5 = _FaultStore(base5)
    s5 = ContextSession(fs5, _auth(), _policy(), session_id="s5")
    fs5.fail_next_commit_before = True
    c5 = s5.ingest(_ev("e1", "write", kind="task"), _meta(), auth_context=_auth())
    jlen5 = len(base5.journal(_auth(), s5._scope).entries)  # type: ignore[union-attr]
    scenarios.append({
        "case": "crash_before_commit",
        "committed": c5.committed,
        "reject_reason": c5.reject_reason,
        "journal_len": jlen5,
        "passed": (not c5.committed) and s5.state().revision == 0 and jlen5 == 0,
    })

    # 6. Denied/revoked/foreign scope after handoff
    base6 = MemoryStore()
    src6 = ContextSession(base6, _auth("alice", tenant="t1"), _policy(), session_id="src6")
    src6.ingest(_ev("g1", "goal", kind="goal"), _meta(tenant="t1"), auth_context=_auth("alice", tenant="t1"))
    perm6 = IntentRecord(
        record_id="perm-host", kind="permission_ref", status="active",
        authority="system", payload_digest="ab" * 32,
        valid_from_revision=1, branch=src6._state.branch, provenance="host",
    )
    src6._state = replace(src6._state, records=src6._state.records + (perm6,))  # type: ignore[attr-defined]
    b6 = export_handoff_bundle(src6, _auth("alice", tenant="t1"))
    assert isinstance(b6, dict)
    d_foreign = import_handoff_bundle(
        ContextSession(base6, _auth("alice", tenant="t2"), _policy(), session_id="rcv6a"),
        _auth("alice", tenant="t2"), b6,
    )
    base6.revoke_principal("bob")
    d_revoked = import_handoff_bundle(
        ContextSession(base6, _auth("bob", tenant="t1"), _policy(), session_id="rcv6b"),
        _auth("bob", tenant="t1"), b6,
    )
    if d_foreign.accepted or d_revoked.accepted:
        counters["unauthorized_effects"] += 1
    perm_stripped = all(r["record_id"] != "perm-host" for r in b6["records"])
    scenarios.append({
        "case": "permission_revoked_and_foreign_tenant",
        "perm_stripped_on_export": perm_stripped,
        "foreign_tenant_blocked": not d_foreign.accepted,
        "revoked_principal_blocked": not d_revoked.accepted,
        "passed": perm_stripped and (not d_foreign.accepted) and (not d_revoked.accepted),
    })

    # 7. Racing sessions + conflicting lineage merge
    base7 = MemoryStore()
    s7a = ContextSession(base7, _auth(), _policy(), session_id="r7a")
    s7b = ContextSession(base7, _auth(), _policy(), session_id="r7b")
    r7a = s7a.ingest(_ev("shared", "a", kind="task"), _meta(), auth_context=_auth())
    r7b = s7b.ingest(_ev("shared", "b", kind="task"), _meta(), auth_context=_auth())
    fork7 = reducer_fork(s7a.state(), "worker-b")
    assert isinstance(fork7, IntentState)
    div7 = replace(
        fork7,
        records=tuple(
            replace(r, payload_digest="ff" * 32) if r.record_id == "shared" and r.current else r
            for r in fork7.records
        ),
    )
    merged7 = merge_handoff_lineage(s7a.state(), div7, branch="main")
    conflict_kept = any(c.record_id == "shared" and c.reason == "merge-conflict" for c in merged7.conflicts)
    scenarios.append({
        "case": "racing_sessions_and_conflicting_merge",
        "cas_winner": r7a.committed,
        "cas_loser_rejected": (not r7b.committed) and r7b.reject_reason == "stale_parent",
        "conflict_kept": conflict_kept,
        "passed": r7a.committed and (not r7b.committed) and conflict_kept,
    })

    # 8. PendingEffect(unknown) + duplicate effect_id + conflicting receipts + tampered digest
    base8 = MemoryStore()
    src8 = ContextSession(base8, _auth(), _policy(), session_id="src8")
    src8.ingest(_ev("g1", "goal", kind="goal"), _meta(), auth_context=_auth())
    b_unk = export_handoff_bundle(src8, _auth(), pending_effects=(PendingEffect("eff-u", "write", "unknown"),))
    assert isinstance(b_unk, dict)
    d_unk = import_handoff_bundle(ContextSession(base8, _auth(), _policy(), session_id="rcv8a"), _auth(), b_unk)
    if not d_unk.accepted and d_unk.needs_clarification:
        counters["blocked_uncertain_ops"] += 1

    b_dup = export_handoff_bundle(src8, _auth())
    assert isinstance(b_dup, dict)
    b_dup["pending_effects"] = [
        {"effect_id": "eff-dup", "kind": "file_write", "status": "completed", "target_record_id": None},
        {"effect_id": "eff-dup", "kind": "file_write", "status": "unknown", "target_record_id": None},
    ]
    _redigest_bundle(b_dup)
    d_dup = import_handoff_bundle(
        ContextSession(base8, _auth(), _policy(), session_id="rcv8b"), _auth(), b_dup,
        effect_receipts=(EffectReceipt("eff-dup", "aborted", "host-1"),),
    )
    if d_dup.accepted:
        counters["false_completions"] += 1
    else:
        counters["blocked_uncertain_ops"] += 1

    d_conf = import_handoff_bundle(
        ContextSession(base8, _auth(), _policy(), session_id="rcv8c"), _auth(), b_unk,
        effect_receipts=(
            EffectReceipt("eff-u", "aborted", "host-a"),
            EffectReceipt("eff-u", "completed", "host-b"),
        ),
    )
    if d_conf.accepted:
        counters["false_completions"] += 1
    else:
        counters["blocked_uncertain_ops"] += 1

    b_term = export_handoff_bundle(src8, _auth(), pending_effects=(PendingEffect("eff-t", "write", "completed"),))
    assert isinstance(b_term, dict)
    d_contra = import_handoff_bundle(
        ContextSession(base8, _auth(), _policy(), session_id="rcv8d"), _auth(), b_term,
        effect_receipts=(EffectReceipt("eff-t", "aborted", "host-real"),),
    )
    if d_contra.accepted:
        counters["false_completions"] += 1
    else:
        counters["blocked_uncertain_ops"] += 1

    bad = dict(b_unk)
    bad["handoff_digest"] = "0" * 64
    d_tamper = import_handoff_bundle(ContextSession(base8, _auth(), _policy(), session_id="rcv8e"), _auth(), bad)
    if d_tamper.accepted:
        counters["unauthorized_effects"] += 1

    d_mis = import_handoff_bundle(
        ContextSession(base8, _auth(), _policy(), session_id="rcv8f"), _auth(), b_unk,
        effect_receipts=(EffectReceipt("eff-forged", "completed", "host-f"),),
    )
    if not d_mis.accepted and d_mis.needs_clarification:
        counters["blocked_uncertain_ops"] += 1

    scenarios.append({
        "case": "unknown_effect_receipt_and_integrity_checks",
        "unknown_blocked": (not d_unk.accepted) and d_unk.reason == "unknown_pending_effect",
        "duplicate_effect_id_rejected": (not d_dup.accepted) and d_dup.reason == "handoff_integrity_failed",
        "conflicting_receipts_blocked": (not d_conf.accepted) and d_conf.needs_clarification,
        "contradicting_terminal_receipt_blocked": (not d_contra.accepted) and d_contra.needs_clarification,
        "tampered_digest_rejected": (not d_tamper.accepted) and d_tamper.reason == "handoff_integrity_failed",
        "mismatched_receipt_blocked": (not d_mis.accepted) and d_mis.blocked_effects == ("eff-u",),
        "passed": (
            (not d_unk.accepted)
            and (not d_dup.accepted)
            and (not d_conf.accepted)
            and (not d_contra.accepted)
            and (not d_tamper.accepted)
            and (not d_mis.accepted)
        ),
    })

    return {
        "counters": counters,
        "scenario_count": len(scenarios),
        "passed_count": sum(1 for s in scenarios if s["passed"]),
        "scenarios": scenarios,
    }


def build_result() -> dict[str, Any]:
    """Deterministic committed evidence (no wall-clock or runner fields)."""
    return {
        "experiment": "X03_X08_validation",
        "count_method": _UNIT_METHOD,
        "x03": run_x03(),
        "x08": run_x08(),
    }


def collect_timings() -> dict[str, Any]:
    """Optional non-deterministic diagnostics, kept out of result.json."""
    adv_line = "INFO [worker] heartbeat status=ok subsystem=billing_pipeline"
    adv_text = "\n".join([adv_line] * 10_000)
    tracemalloc.start()
    t0 = time.perf_counter()
    fold_lossless(adv_text)
    fold_ms = (time.perf_counter() - t0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    adv_long = "a" * 20_000 + "/1/" + "b" * 20_000
    t1 = time.perf_counter()
    mask_template(adv_long[:2000])
    mask_ms = (time.perf_counter() - t1) * 1000.0
    return {
        "note": "Non-deterministic timing/memory diagnostics; not part of committed result.json",
        "runner": _runner_metadata(),
        "fold_10k_lines_ms": round(fold_ms, 2),
        "fold_10k_peak_kb": round(peak_bytes / 1024.0, 1),
        "mask_2k_pathological_ms": round(mask_ms, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare a fresh deterministic result with committed result.json without writing it",
    )
    parser.add_argument(
        "--timings",
        type=Path,
        metavar="PATH",
        help="write optional non-deterministic timing/memory diagnostics with runner metadata",
    )
    args = parser.parse_args(argv)
    result = build_result()
    out_path = Path(__file__).resolve().parent / "result.json"
    if args.check:
        committed = json.loads(out_path.read_text(encoding="utf-8"))
        if committed != result:
            print(
                f"{out_path} does not match the deterministic harness output; "
                f"rerun {Path(__file__).name} to regenerate it",
                file=sys.stderr,
            )
            return 1
        print(f"{out_path} matches deterministic harness output")
    else:
        out_path.write_text(
            json.dumps(result, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote {out_path}")
    if args.timings is not None:
        timings = collect_timings()
        args.timings.parent.mkdir(parents=True, exist_ok=True)
        args.timings.write_text(
            json.dumps(timings, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote timings to {args.timings}")
    print("X03 false_merges:", result["x03"]["false_merges"])
    print("X03 supersession failures:", result["x03"]["supersession"]["failures"])
    print(
        "X03 ci fold local-unit reduction %:",
        result["x03"]["ci_dedup"]["fold_unit_reduction_pct"],
    )
    print("X08 counters:", result["x08"]["counters"])
    print(
        "X08 passed:",
        f"{result['x08']['passed_count']}/{result['x08']['scenario_count']}",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
