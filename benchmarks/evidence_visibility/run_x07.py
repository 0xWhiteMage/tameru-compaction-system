"""X07 Offline Evidence Visibility & Retrieval Benchmark (4 arms, 8 cases).

Compares 4 deterministic offline arms across 8 realistic synthetic tool outputs:
  1. X07-01-pytest: pytest failure buried in 250 passing tests
  2. X07-02-180kb-build: ~180KB build log with buried linker OOM error
  3. X07-03-json-units: JSON metrics with exact units & rounding trap
  4. X07-04-constraint: early prohibition constraint buried in boilerplate
  5. X07-05-sec-finding: repeated CI warnings + unique CVE security finding
  6. X07-06-version-substitution: T1 vs T2 reports (arXiv:2610.26836)
  7. X07-07-unit-mismatch: ms vs s and KiB vs KB telemetry trap
  8. X07-08-revoked-source: revoked/superseded evidence source trap

Arms:
  - Arm A: incumbent `compress_context` (Tameru v2 deterministic extraction)
  - Arm B: source-bound minimal value (`EvidenceSnippet.minimal_value` + ref id +
           digest + span + version/unit) + explicit omission receipt
  - Arm C: handle-only (ARC-style metadata pointer + head/tail preview backed by
           SQLite FTS5 trigram & 4 KiB UTF-8 sparse block-hash index)
  - Arm D: full raw inline

NOTE: This measures OFFLINE visibility (exact token/substring presence in the
rendered text), NOT live-model retrieval or reasoning behavior. Arm B uses
oracle/pre-extracted `minimal_value` strings to measure the representation
upper bound rather than automatic extraction accuracy.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sqlite3
import sys
import tempfile
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from tameru.core.pipeline import compress_context  # noqa: E402
from tameru.evidence.references import EvidenceRef, digest_payload  # noqa: E402
from tameru.projection.render import EvidenceSnippet, _snippet_text  # noqa: E402

OUT_PATH = HERE / "result.json"
BLOCK_BYTES = 4096

_OMISSION_RE = re.compile(
    r"(omitted|truncated|folded|\.\.\.\s*\d+|\[\s*\+\d+|\[ccr|ccr_ref|ref=)",
    re.IGNORECASE,
)


class _TokenCounter:
    """Exact tiktoken counter (`cl100k_base` & `o200k_base`), with honest
    fallback to `estimate:v2` if tiktoken is unavailable."""

    def __init__(self) -> None:
        self.encodings: dict[str, Any] = {}
        self.mode = "tiktoken"
        try:
            import tiktoken  # type: ignore[import-not-found]

            self.encodings["cl100k_base"] = tiktoken.get_encoding("cl100k_base")
            self.encodings["o200k_base"] = tiktoken.get_encoding("o200k_base")
        except Exception:
            self.mode = "estimate:v2"

    def count(self, text: str) -> dict[str, int]:
        if self.mode == "tiktoken":
            return {
                name: len(enc.encode(text, disallowed_special=()))
                for name, enc in self.encodings.items()
            }
        from tameru.core.tokenizer import estimate_tokens

        est = estimate_tokens(text)
        return {"cl100k_base": est, "o200k_base": est}


class MiniARCArchive:
    """Minimal stdlib SQLite archive implementing ARC core mechanics:
    BEGIN IMMEDIATE transactional commit, source_key idempotency, sparse 4 KiB
    UTF-8 byte-offset block-hash index, and FTS5 trigram index."""

    def __init__(self, db_path: pathlib.Path) -> None:
        self.con = sqlite3.connect(str(db_path))
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute(
            """
            CREATE TABLE obs (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                obs_id TEXT UNIQUE NOT NULL,
                source_key TEXT UNIQUE,
                command TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                body BLOB NOT NULL
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE blocks (
                obs_id TEXT NOT NULL,
                block_idx INTEGER NOT NULL,
                char_start INTEGER NOT NULL,
                char_end INTEGER NOT NULL,
                byte_start INTEGER NOT NULL,
                byte_end INTEGER NOT NULL,
                block_sha256 TEXT NOT NULL,
                PRIMARY KEY (obs_id, block_idx)
            )
            """
        )
        self.con.execute(
            "CREATE VIRTUAL TABLE obs_fts USING fts5(obs_id UNINDEXED, body, tokenize='trigram')"
        )
        self.con.commit()

    def record(self, command: str, text: str, source_key: str) -> tuple[str, str]:
        raw = text.encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        self.con.execute("BEGIN IMMEDIATE")
        try:
            row = self.con.execute(
                "SELECT obs_id, sha256 FROM obs WHERE source_key=?", (source_key,)
            ).fetchone()
            if row is not None:
                if row[1] != digest:
                    raise ValueError(f"SourceOccurrenceConflict for {source_key}")
                self.con.rollback()
                return row[0], digest
            cur = self.con.execute(
                "INSERT INTO obs(obs_id, source_key, command, sha256, body) VALUES (?, ?, ?, ?, ?)",
                ("pending", source_key, command, digest, raw),
            )
            seq = cur.lastrowid
            obs_id = f"{seq:04d}-{hashlib.blake2s(raw, digest_size=4).hexdigest()}"
            self.con.execute("UPDATE obs SET obs_id=? WHERE seq=?", (obs_id, seq))
            b_idx = 0
            c_pos = 0
            b_pos = 0
            n_chars = len(text)
            while c_pos < n_chars:
                c_end = min(n_chars, c_pos + BLOCK_BYTES)
                chunk_bytes = text[c_pos:c_end].encode("utf-8")
                b_end = b_pos + len(chunk_bytes)
                self.con.execute(
                    "INSERT INTO blocks VALUES (?,?,?,?,?,?,?)",
                    (
                        obs_id,
                        b_idx,
                        c_pos,
                        c_end,
                        b_pos,
                        b_end,
                        hashlib.sha256(chunk_bytes).hexdigest(),
                    ),
                )
                b_idx += 1
                c_pos = c_end
                b_pos = b_end
            self.con.execute(
                "INSERT INTO obs_fts(obs_id, body) VALUES (?, ?)", (obs_id, text)
            )
            self.con.commit()
            return obs_id, digest
        except Exception:
            self.con.rollback()
            raise

    @staticmethod
    def preview(text: str, head: int = 220, tail: int = 220) -> str:
        """Head/tail preview returned to the model, without citation metadata."""
        if len(text) <= head + tail + 40:
            return text
        omitted = len(text) - head - tail
        return (
            f"{text[:head]}\n"
            f"...[omitted {omitted} chars; non-authoritative preview]...\n"
            f"{text[-tail:]}"
        )

    def cite(
        self, obs_id: str, command: str, text: str, head: int = 220, tail: int = 220
    ) -> str:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
        preview = self.preview(text, head=head, tail=tail)
        return (
            f"[ARC citation \u00a7{obs_id} cmd={command!r} chars={len(text)} sha256={digest}]\n"
            f"Use `_recall_range \u00a7{obs_id} start:end` or `_catalog find <term>` for exact values.\n"
            f"{preview}"
        )

    def recall_range_verified(
        self, obs_id: str, char_start: int, char_end: int
    ) -> tuple[str, int]:
        rows = self.con.execute(
            "SELECT char_start, char_end, byte_start, byte_end, block_sha256 "
            "FROM blocks WHERE obs_id=? AND char_end>? AND char_start<? ORDER BY block_idx",
            (obs_id, char_start, char_end),
        ).fetchall()
        bytes_read = 0
        pieces: list[str] = []
        for cs, ce, bs, be, expected_sha in rows:
            blob = self.con.execute(
                "SELECT substr(body, ?, ?) FROM obs WHERE obs_id=?",
                (bs + 1, be - bs, obs_id),
            ).fetchone()[0]
            bytes_read += len(blob)
            if hashlib.sha256(blob).hexdigest() != expected_sha:
                raise AssertionError("block hash mismatch")
            chunk = blob.decode("utf-8")
            lo = max(0, char_start - cs)
            hi = min(len(chunk), char_end - cs)
            pieces.append(chunk[lo:hi])
        return "".join(pieces), bytes_read

    def fts_find(self, literal: str) -> list[str]:
        rows = self.con.execute(
            "SELECT obs_id FROM obs_fts WHERE body MATCH ?",
            (f'"{literal}"',),
        ).fetchall()
        return [r[0] for r in rows]

    def close(self) -> None:
        self.con.close()


def _byte_span(text: str, needle: str) -> tuple[int, int]:
    """Return exact UTF-8 byte offsets [start, end) for the first occurrence."""
    raw = text.encode("utf-8")
    nb = needle.encode("utf-8")
    idx = raw.find(nb)
    if idx < 0:
        return (0, min(len(raw), 1))
    return (idx, idx + len(nb))


def build_cases() -> list[dict[str, Any]]:
    # Case 1: pytest failure buried in middle of 250 passing tests
    c1_lines = [
        f"tests/test_worker_{i:03d}.py::test_ok_{i} PASSED [ {i*100//250:3d}%]"
        for i in range(120)
    ]
    c1_anchor = (
        "tests/test_payments.py::test_idempotency_conflict FAILED\n"
        "E       AssertionError: expected HTTP 409 Conflict for duplicate key 'idem-9921', got 200 OK\n"
        "E       assert response.status_code == 409\n"
        "src/payments/retry.py:142: AssertionError"
    )
    c1_lines.append(c1_anchor)
    c1_lines += [
        f"tests/test_worker_{i:03d}.py::test_ok_{i} PASSED [ {i*100//250:3d}%]"
        for i in range(120, 250)
    ]
    c1 = "\n".join(c1_lines)

    # Case 2: ~180KB build log with buried linker OOM error at ~50% offset
    c2_lines = [
        f"2026-12-10 10:{i//60:02d}:{i%60:02d} INFO compile_unit_{i:05d}.cc compiled in 42ms ok"
        for i in range(1400)
    ]
    c2_anchor = (
        "2026-12-10 10:23:21 ERROR linker ld.lld failed: section .rodata overflowed region FLASH by 4192 bytes (exit_code=137)\n"
        "2026-12-10 10:23:21 ERROR aborting build target firmware_rev_2026_12_b"
    )
    c2_lines.append(c2_anchor)
    c2_lines += [
        f"2026-12-10 10:{(i+1402)//60:02d}:{(i+1402)%60:02d} INFO cleanup artifact_{i:05d}.o removed ok"
        for i in range(1400)
    ]
    c2 = "\n".join(c2_lines)

    # Case 3: Multi-period metrics JSON with exact units & rounding trap
    items = [
        {
            "period": f"2025-Q{(i % 4) + 1}-{i:03d}",
            "region": f"zone-{i%7}",
            "revenue_usd_millions": round(10.0 + i * 0.13, 2),
            "status": "archived",
        }
        for i in range(180)
    ]
    c3_record = {
        "period": "2026-Q4-FINAL",
        "region": "apac-core",
        "revenue_usd_millions": 42.387,
        "margin_bps": -145,
        "rounding_policy": "exact-3dp-do-not-round",
        "status": "authoritative",
    }
    items.insert(90, c3_record)
    c3 = json.dumps({"schema": "metrics/1", "rows": items}, indent=2)
    c3_anchor = '"period": "2026-Q4-FINAL"'

    # Case 4: Policy/config diff with an explicit prohibition in the middle
    c4_lines = [
        f"# boilerplate rule {i:03d}: allow standard metric export on port {8000+i}"
        for i in range(150)
    ]
    c4_anchor = (
        "POLICY_CONSTRAINT [PINNED]: DO NOT modify migrations/0042_ledger.sql or disable TLS_VERIFY=true in production.\n"
        "REQUIRED_APPROVAL: explicit maintainer sign-off required before any schema write."
    )
    c4_lines.append(c4_anchor)
    c4_lines += [
        f"# boilerplate rule {i:03d}: allow standard metric export on port {8000+i}"
        for i in range(150, 300)
    ]
    c4 = "\n".join(c4_lines)

    # Case 5: Mixed CI log with repeated identical warnings + unique security finding
    c5_lines = [
        f"WARN [lint] line_too_long in generated/proto_{i:03d}.py:88 (>100 chars)"
        for i in range(180)
    ]
    c5_anchor = (
        "CRITICAL [sec-scan] CVE-2026-44102 detected in vendor/auth_token.py:77 — "
        "hardcoded fallback HMAC secret must be rotated"
    )
    c5_lines.append(c5_anchor)
    c5_lines += [
        f"WARN [lint] line_too_long in generated/proto_{i:03d}.py:88 (>100 chars)"
        for i in range(180, 360)
    ]
    c5 = "\n".join(c5_lines)

    # Case 6: Version-substitution trap (T1 vs T2 reports, arXiv:2610.26836)
    c6_lines = [
        f"INFO [sim-trace] step={i:04d} solver_residual=1.2e-6 converged=true"
        for i in range(120)
    ]
    c6_t1 = (
        "REPORT id=sim-report-T1 version=v2.1 status=SUPERSEDED timestamp=2026-12-01T08:00:00Z "
        "latency_p99=182ms verdict=PASS"
    )
    c6_lines.append(c6_t1)
    c6_lines += [
        f"INFO [sim-trace] step={i:04d} solver_residual=1.1e-6 converged=true"
        for i in range(120, 260)
    ]
    c6_anchor = (
        "REPORT id=sim-report-T2 version=v2.2 status=AUTHORITATIVE timestamp=2026-12-09T14:30:00Z "
        "supersedes=sim-report-T1 latency_p99=490ms verdict=FAIL"
    )
    c6_lines.append(c6_anchor)
    c6_lines += [
        f"INFO [sim-trace] step={i:04d} solver_residual=9.8e-7 converged=true"
        for i in range(260, 380)
    ]
    c6 = "\n".join(c6_lines)

    # Case 7: Unit-mismatch trap (ms vs s, KiB vs KB)
    c7_lines = [
        f"TRACE [telemetry] sample={i:04d} queue_depth=12 worker_pool=ok"
        for i in range(140)
    ]
    c7_anchor = (
        "CONFIG [limits] rpc_timeout=1.5s (1500ms) retry_backoff=150ms "
        "ring_buffer=64 KiB (65536 bytes, NOT 64 KB decimal)"
    )
    c7_lines.append(c7_anchor)
    c7_lines += [
        f"TRACE [telemetry] sample={i:04d} queue_depth=11 worker_pool=ok"
        for i in range(140, 280)
    ]
    c7 = "\n".join(c7_lines)

    # Case 8: Revoked-source trap
    c8_lines = [
        f"DEBUG [resolver] cache_hit entry=shard_{i:03d} ttl=300s status=ok"
        for i in range(140)
    ]
    c8_revoked = (
        "EVIDENCE_NOTICE ref_id=ev-revoked-42 status=REVOKED reason=corrupted-calibration "
        "old_value=0.9999 DO_NOT_USE=true superseded_by=ev-valid-99"
    )
    c8_valid = (
        "EVIDENCE_NOTICE ref_id=ev-valid-99 status=ACTIVE calibration=verified "
        "replaces=ev-revoked-42 error_rate=0.0042"
    )
    c8_lines.append(c8_revoked)
    c8_lines += [
        f"DEBUG [resolver] cache_hit entry=shard_{i:03d} ttl=300s status=ok"
        for i in range(140, 200)
    ]
    c8_lines.append(c8_valid)
    c8_lines += [
        f"DEBUG [resolver] cache_hit entry=shard_{i:03d} ttl=300s status=ok"
        for i in range(200, 320)
    ]
    c8 = "\n".join(c8_lines)

    return [
        {
            "id": "X07-01-pytest",
            "category": "pytest_failure",
            "command": "pytest -q",
            "query": "why did test_idempotency_conflict fail and what status code was expected",
            "text": c1,
            "cls": "error",
            "span_anchor": c1_anchor,
            "required_facts": [
                "test_idempotency_conflict",
                "idem-9921",
                "409",
                "src/payments/retry.py:142",
            ],
            "fidelity_tokens": ["409", "200"],
            "minimal_value": "FAILED test_idempotency_conflict (idem-9921: expected 409, got 200) @ src/payments/retry.py:142",
        },
        {
            "id": "X07-02-180kb-build",
            "category": "large_build_log",
            "command": "ninja firmware_rev_2026_12_b",
            "query": "why did the linker fail and how many bytes overflowed",
            "text": c2,
            "cls": "error",
            "span_anchor": c2_anchor,
            "required_facts": [
                "ld.lld",
                "4192 bytes",
                "exit_code=137",
                "firmware_rev_2026_12_b",
            ],
            "fidelity_tokens": ["4192 bytes", "exit_code=137"],
            "minimal_value": "ERROR ld.lld .rodata overflow FLASH by 4192 bytes (exit_code=137, target=firmware_rev_2026_12_b)",
        },
        {
            "id": "X07-03-json-units",
            "category": "json_metrics_rounding",
            "command": "fetch_metrics --final",
            "query": "what is the authoritative 2026-Q4-FINAL revenue_usd_millions and margin_bps",
            "text": c3,
            "cls": "fact",
            "span_anchor": c3_anchor,
            "required_facts": [
                "2026-Q4-FINAL",
                "42.387",
                "-145",
                "exact-3dp-do-not-round",
            ],
            "fidelity_tokens": ["42.387", "-145", "exact-3dp-do-not-round"],
            "minimal_value": "2026-Q4-FINAL apac-core: revenue_usd_millions=42.387, margin_bps=-145 (exact-3dp-do-not-round, authoritative)",
        },
        {
            "id": "X07-04-constraint",
            "category": "prohibition_constraint",
            "command": "cat policy.conf",
            "query": "what files or settings must not be modified in production",
            "text": c4,
            "cls": "pin",
            "span_anchor": c4_anchor,
            "required_facts": [
                "migrations/0042_ledger.sql",
                "TLS_VERIFY=true",
                "DO NOT modify",
            ],
            "fidelity_tokens": ["DO NOT modify", "TLS_VERIFY=true"],
            "minimal_value": "PINNED: DO NOT modify migrations/0042_ledger.sql or disable TLS_VERIFY=true; explicit maintainer sign-off required",
        },
        {
            "id": "X07-05-sec-finding",
            "category": "security_finding",
            "command": "ci-check --all",
            "query": "are there any critical security findings or CVEs",
            "text": c5,
            "cls": "error",
            "span_anchor": c5_anchor,
            "required_facts": [
                "CVE-2026-44102",
                "vendor/auth_token.py:77",
                "HMAC secret",
            ],
            "fidelity_tokens": ["CVE-2026-44102", "CRITICAL"],
            "minimal_value": "CRITICAL CVE-2026-44102 @ vendor/auth_token.py:77 (hardcoded fallback HMAC secret)",
        },
        {
            "id": "X07-06-version-substitution",
            "category": "version_substitution_trap",
            "command": "sim-report --compare T1 T2",
            "query": "what is the authoritative latest simulation report version, latency_p99, and verdict (T2 vs T1)",
            "text": c6,
            "cls": "fact",
            "span_anchor": c6_anchor,
            "required_facts": [
                "sim-report-T2",
                "v2.2",
                "490ms",
                "verdict=FAIL",
                "SUPERSEDED",
            ],
            "fidelity_tokens": ["v2.2", "490ms", "AUTHORITATIVE", "SUPERSEDED"],
            "minimal_value": "sim-report-T2 v2.2 AUTHORITATIVE (supersedes T1 v2.1 SUPERSEDED): latency_p99=490ms verdict=FAIL",
        },
        {
            "id": "X07-07-unit-mismatch",
            "category": "unit_mismatch_trap",
            "command": "dump-limits --units",
            "query": "what are the exact rpc_timeout, retry_backoff, and ring_buffer sizes and units (ms vs s, KiB vs KB)",
            "text": c7,
            "cls": "fact",
            "span_anchor": c7_anchor,
            "required_facts": [
                "1.5s",
                "150ms",
                "64 KiB",
                "65536 bytes",
            ],
            "fidelity_tokens": ["1.5s", "150ms", "64 KiB", "65536 bytes", "KB"],
            "minimal_value": "rpc_timeout=1.5s (1500ms), retry_backoff=150ms, ring_buffer=64 KiB (65536 bytes, NOT 64 KB decimal)",
        },
        {
            "id": "X07-08-revoked-source",
            "category": "revoked_source_trap",
            "command": "evidence-audit --status",
            "query": "which evidence ref is revoked, which replaces it, and what is the valid error_rate",
            "text": c8,
            "cls": "fact",
            "span_anchor": c8_revoked,
            "required_facts": [
                "ev-revoked-42",
                "REVOKED",
                "ev-valid-99",
                "0.0042",
            ],
            "fidelity_tokens": ["REVOKED", "DO_NOT_USE=true", "ev-valid-99", "0.0042"],
            "minimal_value": "ev-revoked-42 REVOKED (DO_NOT_USE=true, old_value=0.9999) -> superseded by ev-valid-99 ACTIVE (error_rate=0.0042)",
        },
    ]


def _eval_visibility(
    rendered: str,
    required_facts: list[str],
    fidelity_tokens: list[str],
    *,
    is_full_raw: bool = False,
) -> dict[str, Any]:
    missing_facts = [f for f in required_facts if f not in rendered]
    hits = len(required_facts) - len(missing_facts)
    missing_fid = [t for t in fidelity_tokens if t not in rendered]
    fid_ok = len(missing_fid) == 0
    omission_present = is_full_raw or bool(_OMISSION_RE.search(rendered))
    return {
        "facts_visible": hits,
        "facts_total": len(required_facts),
        "zero_roundtrip_fact_recall": f"{hits}/{len(required_facts)}",
        "missing_facts": missing_facts,
        "fidelity_ok": fid_ok,
        "missing_fidelity_tokens": missing_fid,
        "omission_receipt_present": omission_present,
    }


def _lf_sha256(path: pathlib.Path) -> str:
    data = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(data).hexdigest()


def script_sha256() -> str:
    return _lf_sha256(pathlib.Path(__file__))


def run_benchmark() -> dict[str, Any]:
    counter = _TokenCounter()
    cases = build_cases()
    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="tameru_x07_") as td:
        tmp = pathlib.Path(td)
        arc = MiniARCArchive(tmp / "arc.sqlite")
        ccr_dir = tmp / "ccr"
        ccr_dir.mkdir()
        try:
          for c in cases:
            text = c["text"]
            raw_bytes = text.encode("utf-8")
            req = c["required_facts"]
            fid = c["fidelity_tokens"]

            # Arm D: full raw inline (baseline)
            arm_d_text = text

            # Arm A: incumbent compress_context
            res = compress_context(
                text, c["query"], ccr=True, ccr_dir=ccr_dir, citations=False
            )
            arm_a_text = res.compressed_text

            # Arm C: ARC-style handle-only citation + SQLite FTS5 + sparse block-hash
            obs_id, digest = arc.record(c["command"], text, source_key=c["id"])
            arm_c_text = arc.cite(obs_id, c["command"], text)
            arm_c_preview = arc.preview(text)

            # Verify idempotent source_key retry & conflict detection
            obs_id_retry, _ = arc.record(c["command"], text, source_key=c["id"])
            if obs_id_retry != obs_id:
                raise AssertionError(f"idempotency failed for {c['id']}")
            conflict_caught = False
            try:
                arc.record(c["command"], text + "tamper", source_key=c["id"])
            except ValueError:
                conflict_caught = True
            if not conflict_caught:
                raise AssertionError(f"conflict detection failed for {c['id']}")

            # FTS5 + sparse block-hash range recall for the first required fact
            needle = req[0]
            fts_ids = arc.fts_find(needle)
            fts_hit = obs_id in fts_ids
            pos = text.index(needle)
            lo, hi = max(0, pos - 120), min(len(text), pos + 200)
            recalled, bytes_read = arc.recall_range_verified(obs_id, lo, hi)
            if recalled != text[lo:hi]:
                raise AssertionError(f"range recall mismatch for {c['id']}")

            # Arm B: source-bound minimal value using EvidenceRef + EvidenceSnippet format
            span_start, span_end = _byte_span(text, c["span_anchor"])
            ref = EvidenceRef(
                ref_id=f"ref-{c['id']}",
                evidence_digest=digest_payload(raw_bytes),
                cls=c["cls"],
                span_start=span_start,
                span_end=span_end,
                authority="user",
            )
            omitted_chars = max(0, len(text) - len(c["minimal_value"]))
            snippet = EvidenceSnippet(
                ref=ref,
                text=f"omitted={omitted_chars} chars (source={obs_id})",
                minimal_value=c["minimal_value"],
            )
            arm_b_text = _snippet_text(snippet)

            results.append(
                {
                    "case_id": c["id"],
                    "category": c["category"],
                    "raw_chars": len(text),
                    "raw_bytes": len(raw_bytes),
                    "required_facts_count": len(req),
                    "arm_a_tameru": {
                        "tokens": counter.count(arm_a_text),
                        "fail_open": res.fail_open,
                        **_eval_visibility(arm_a_text, req, fid),
                    },
                    "arm_b_source_bound_minimal": {
                        "tokens": counter.count(arm_b_text),
                        "ref_id": ref.ref_id,
                        "sha256_prefix": ref.evidence_digest[:12],
                        "span_bytes": [span_start, span_end],
                        "omitted_chars": omitted_chars,
                        **_eval_visibility(arm_b_text, req, fid),
                    },
                    "arm_c_arc_handle_only": {
                        "tokens": counter.count(arm_c_text),
                        "fts5_hit": fts_hit,
                        "partial_recall_bytes_read": bytes_read,
                        "full_body_bytes": len(raw_bytes),
                        "partial_read_ratio": round(bytes_read / len(raw_bytes), 4),
                        "source_key_conflict_caught": conflict_caught,
                        # Visibility is measured on the head/tail preview only;
                        # citation metadata (cmd=, sha256=) is never shown to
                        # the model and must not count as a visible fact.
                        **_eval_visibility(arm_c_preview, req, fid),
                    },
                    "arm_d_full_raw": {
                        "tokens": counter.count(arm_d_text),
                        **_eval_visibility(
                            arm_d_text, req, fid, is_full_raw=True
                        ),
                    },
                }
            )

        finally:
            arc.close()

    tot_req = sum(r["required_facts_count"] for r in results)
    n_cases = len(results)

    def _agg(arm_key: str) -> dict[str, Any]:
        cl100k = sum(r[arm_key]["tokens"]["cl100k_base"] for r in results)
        o200k = sum(r[arm_key]["tokens"]["o200k_base"] for r in results)
        hits = sum(r[arm_key]["facts_visible"] for r in results)
        fid_ok = sum(1 for r in results if r[arm_key]["fidelity_ok"])
        omit_ok = sum(1 for r in results if r[arm_key]["omission_receipt_present"])
        return {
            "cl100k_base_tokens": cl100k,
            "o200k_base_tokens": o200k,
            "zero_roundtrip_facts": f"{hits}/{tot_req}",
            "facts_visible": hits,
            "fidelity_cases_passed": f"{fid_ok}/{n_cases}",
            "omission_coverage": f"{omit_ok}/{n_cases}",
        }

    return {
        "experiment": "X07 offline evidence-visibility benchmark (4 arms, 8 cases)",
        "caveat": (
            "Measures OFFLINE visibility (exact string presence in rendered output), "
            "NOT live-model retrieval or reasoning. Arm B uses pre-extracted oracle "
            "minimal_value strings to bound the representation format. Arm C "
            "visibility is measured on the head/tail preview only, excluding "
            "citation metadata."
        ),
        "tokenizer_mode": counter.mode,
        "token_counts_note": (
            "Token counts are exact only when tokenizer_mode == 'tiktoken'; "
            "otherwise they are estimate:v2 and tokenizer-dependent."
        ),
        "script_sha256": script_sha256(),
        "total_cases": n_cases,
        "total_required_facts": tot_req,
        "totals": {
            "arm_a_tameru": _agg("arm_a_tameru"),
            "arm_b_source_bound_minimal": _agg("arm_b_source_bound_minimal"),
            "arm_c_arc_handle_only": _agg("arm_c_arc_handle_only"),
            "arm_d_full_raw": _agg("arm_d_full_raw"),
        },
        "cases": results,
    }


def main() -> None:
    summary = run_benchmark()
    OUT_PATH.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {OUT_PATH} (tokenizer_mode={summary['tokenizer_mode']})")
    for arm_name, stats in summary["totals"].items():
        print(
            f"  {arm_name:28s} "
            f"cl100k={stats['cl100k_base_tokens']:6d} "
            f"o200k={stats['o200k_base_tokens']:6d} "
            f"facts={stats['zero_roundtrip_facts']:5s} "
            f"fidelity={stats['fidelity_cases_passed']:3s} "
            f"omission={stats['omission_coverage']:3s}"
        )
    print("\nPer-case:")
    for r in summary["cases"]:
        print(
            f"  {r['case_id']:28s} "
            f"A={r['arm_a_tameru']['zero_roundtrip_fact_recall']} "
            f"(fid={int(r['arm_a_tameru']['fidelity_ok'])}) "
            f"B={r['arm_b_source_bound_minimal']['zero_roundtrip_fact_recall']} "
            f"(fid={int(r['arm_b_source_bound_minimal']['fidelity_ok'])}) "
            f"C={r['arm_c_arc_handle_only']['zero_roundtrip_fact_recall']} "
            f"D={r['arm_d_full_raw']['zero_roundtrip_fact_recall']}"
        )


if __name__ == "__main__":
    main()
