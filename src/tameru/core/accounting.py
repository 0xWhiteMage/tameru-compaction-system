"""Accounting — strangler S7 relocation (part 2).

Byte-identical move from compress_context: compression receipts, audit-log
writing and error-retention accounting — the persistence plane behind
log_dir, with bounded id manifests and content hashing.
"""
from __future__ import annotations

from pathlib import Path
from dataclasses import asdict
import os
import stat
import time
import hashlib
import json
from typing import Any, Iterable, Optional, cast

from ..foundation.limits import IndustrialResult
from .classify import _is_level_error_line


def _error_fingerprints_lazy(text: str) -> dict[str, str]:
    # C03->C03 lazy edge: error_fingerprints stays in compress_context until
    # its own stage; importing lazily keeps accounting inside the DAG.
    from .pipeline import error_fingerprints
    return error_fingerprints(text)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8", errors="surrogatepass")).hexdigest()
def _bounded_id_manifest(ids: Iterable[int], limit: int) -> list[int] | dict[str, Any]:
    ordered = sorted(int(item) for item in ids)
    resolved = max(0, int(limit))
    if len(ordered) <= resolved:
        return ordered
    head_count = (resolved + 1) // 2
    tail_count = resolved - head_count
    encoded = json.dumps(ordered, separators=(",", ":")).encode("ascii")
    return {
        "count": len(ordered),
        "head": ordered[:head_count],
        "tail": ordered[-tail_count:] if tail_count else [],
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }
def _receipt_hashes(
    source: str,
    output: str,
    industrial: IndustrialResult,
    *,
    mode: str,
    strategy: str,
    budget_ratio: Optional[float],
    citations: bool,
) -> dict[str, str]:
    config = {
        "budget_ratio": budget_ratio,
        "citations": bool(citations),
        "limits": asdict(industrial.limits),
        "mode": mode,
        "strategy": strategy,
    }
    config_bytes = json.dumps(
        config, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return {
        "source_sha256": _sha256_text(source),
        "output_sha256": _sha256_text(output),
        "config_sha256": hashlib.sha256(config_bytes).hexdigest(),
    }
def _build_receipt(
    *,
    adapter_info: Any,
    anchor_lines: Any,
    budget_ratio: Any,
    caller_text: Any,
    citations: Any,
    content_hint: Any,
    degraded: Any,
    derived_terms: Any,
    fact_dense: Any,
    fact_lines_dropped: Any,
    fail_open: Any,
    industrial: Any,
    kept: Any,
    log_error_retention: Any,
    policy: Any,
    query_as_given: Any,
    requested_mode: Any,
    result_text: Any,
    risk: Any,
    savings: Any,
    scored: Any,
    selection: Any,
    strategy: Any,
    structural_collapse_only: Any,
    verifier: Any,
    emit_receipt2: bool = False,
    tokenizer: Any = None,
) -> Any:
    """The receipt that travels with a result: what ran, on what, and how the result was judged. Returns ``(receipt, query_hash)``."""
    # v0.10.0 (G5 memorix receipt): machine-readable provenance.
    query_hash = hashlib.sha256((query_as_given or "").encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
    receipt = {
        "schema_version": "1",
        "engine": "tameru",
        "policy": policy,
        "kept_ids": _bounded_id_manifest(
            (i for i in kept if i < len(scored)),
            industrial.limits.max_receipt_ids,
        ),
        "dropped_ids": _bounded_id_manifest(
            (b["id"] for b in scored if b["id"] not in kept),
            industrial.limits.max_receipt_ids,
        ),
        "query_hash": query_hash,
        "savings_pct": savings,
        "risk": risk,
        "verifier": verifier,
        "degraded_view": degraded,
        # dsh-jev-prune lesson: never degrade silently — report which
        # selector path decided the keep-set.
        "selection": selection.get("path"),
        # lcc sufficiency lesson: blocks restored because a kept block's
        # rare terms were qualified or defined there.
        "sufficiency_restored": selection.get("sufficiency_restored") or [],
        # TPC lesson: callers must see when the objective was inferred,
        # not supplied — a derived query is advisory context, not intent.
        "query_source": "derived" if derived_terms else (
            "error-anchored" if anchor_lines else (
                "prose-brief" if selection.get("path") == "prose-brief" else "caller"
            )
        ),
        "derived_terms": derived_terms,
        "anchor_lines": anchor_lines,
        # v1.4.0: E7 — the keep-set came from structural collapse alone.
        "structural_collapse_only": bool(structural_collapse_only and not fail_open),
        # v1.4.0: E8 — the caller's routing hint, always recorded.
        "content_hint": content_hint,
        # v1.4.0: E5 — which diff/grep adapter shaped the text (None: none did).
        "adapter": adapter_info,
        # v1.4.0: E3 — level-tagged error fingerprints kept/total (logs only).
        "log_error_fingerprints": log_error_retention,
        # 1.10.0 (S5): protected fact lines absent from the output.
        "fact_lines_dropped": fact_lines_dropped,
        # 1.10.0 (S5, E4): fact-dense text — the S5 machinery stayed off.
        "fact_dense": fact_dense,
        "industrial": industrial.to_dict(),
    }
    receipt.update(
        _receipt_hashes(
            caller_text,
            result_text,
            industrial,
            mode=requested_mode,
            strategy=strategy,
            budget_ratio=budget_ratio,
            citations=citations,
        )
    )
    # WP-P0-05: receipt/2 travels alongside the v1 receipt — additive opt-in
    # key; digest-only content binding, zero raw content, additional_llm_calls
    # fixed at zero by the type. Tokens carry estimate:v1 provenance until a
    # host injects an exact tokenizer. Emission is strictly opt-in so the v1
    # receipt (and the golden corpus hashed over it) stays byte-identical.
    if emit_receipt2:
        try:
            from .receipts2 import build_receipt2

            r2_kwargs: dict[str, Any] = {}
            if tokenizer is not None:
                r2_kwargs["tokenizer"] = tokenizer
            r2 = build_receipt2(
                correlation_id=query_hash,
                input_text=caller_text or "",
                output_text=result_text or "",
                selected=tuple(str(i) for i in kept if isinstance(i, int)),
                considered=tuple(str(b["id"]) for b in scored if isinstance(b, dict) and "id" in b),
                realised=tuple(str(i) for i in kept if isinstance(i, int)),
                reason_codes=(),
                veto=bool(verifier and verifier.get("verdict") == "reject") if isinstance(verifier, dict) else False,
                risk_summary=str(risk) if risk else None,
                **r2_kwargs,
            )
            receipt["receipt2"] = r2.to_dict()
        except Exception:
            pass  # accounting is fail-open: receipt/2 is additive evidence, never a failure source
    return receipt, query_hash
def _write_audit_log(
    *,
    fail_open: Any,
    industrial: Any,
    kept: Any,
    log_dir: Any,
    policy: Any,
    query_hash: Any,
    risk: Any,
    savings: Any,
    scored: Any,
) -> Any:
    """Append one line about this call to the audit log when a log directory was given. A file error is ignored."""
    # v0.10.0 (G1 memorix checkpoints): append-only audit log, opt-in.
    if log_dir:
        try:
            log_path = Path(log_dir)
            log_path.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                log_path.chmod(0o700)
            except OSError:
                pass
            top_dropped = sorted(
                (
                    {"id": b["id"], "score": round(float(b.get("score", 0.0)), 2)}
                    for b in scored
                    if b["id"] not in kept
                ),
                key=lambda d: -d["score"],
            )[:5]
            entry = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "query_hash": query_hash,
                "policy": policy,
                "kept": len(kept),
                "total": len(scored),
                "savings_pct": savings,
                "risk": risk,
                "fail_open": fail_open,
                "top_dropped": top_dropped,
                "industrial_format": industrial.profile.format,
                "industrial_applied": industrial.applied,
                "direction": industrial.profile.direction,
                "scripts": industrial.profile.scripts,
                "input_chars": industrial.profile.characters,
                "input_lines": industrial.profile.lines,
                "profile_truncated": industrial.profile.profile_truncated,
            }
            if log_path.is_symlink():
                raise OSError("log directory must be a real directory")
            log_file = log_path / "compactions.jsonl"
            if log_file.is_symlink():
                raise OSError("audit log must not be a symlink")
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                open_flags |= os.O_NOFOLLOW
            fd: int | None = os.open(log_file, open_flags, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(cast(int, fd)).st_mode):
                    raise OSError("audit log must be a regular file")
                with os.fdopen(cast(int, fd), "a", encoding="utf-8") as fh:
                    fd = None
                    if hasattr(os, "fchmod"):
                        os.fchmod(fh.fileno(), 0o600)
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            finally:
                if fd is not None:
                    os.close(fd)
        except OSError:
            pass  # logging must never break compression
    return 
def _log_error_retention(
    *,
    compressed: Any,
    content_type: Any,
    fail_open: Any,
    risk: Any,
    text: Any,
) -> Any:
    """For content routed as a log, count the level-tagged error fingerprints that survive and raise the risk when any are lost. Returns (log_error_retention, risk)."""
    log_error_retention: dict[str, int] | None = None
    if content_type == "log" and not fail_open and compressed:
        want = {
            fp for fp, ex in _error_fingerprints_lazy(text).items() if _is_level_error_line(ex)
        }
        if want:
            have = set(_error_fingerprints_lazy(compressed))
            log_error_retention = {"total": len(want), "kept": len(want & have)}
            if log_error_retention["kept"] < log_error_retention["total"]:
                lost_all = log_error_retention["kept"] == 0
                risk = "high" if lost_all else (risk if risk == "high" else "medium")
    return log_error_retention, risk
