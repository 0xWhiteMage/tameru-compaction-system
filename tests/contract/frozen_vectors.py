"""Frozen golden vectors for the engine's trust and verification surfaces.

The JSON files in this directory pin, byte-for-byte or value-for-value, the
outputs a future refactor or move must not change:

* ``trust_vectors.json`` — the secret patterns (``_SECRETS_RE`` /
  ``contains_secret``), the marker catalogue (``ENGINE_MARKERS``,
  ``PREFIX_MARKERS``, ``GAP_KINDS``, ``REDACTED_MARKER``,
  ``JSON_CRUSH_FRAGMENTS``), forged-marker neutralisation
  (``_neutralize_forged_markers``) and trust-line classification
  (``_is_trust_risk_line``, ``_is_directive_line``, ``_trust_risk_share``).
* ``verification_vectors.json`` — critical-line recall, error retention,
  protected facts, ``verify_compression``, ``error_fingerprints`` (both
  ``status_rows`` modes and the compressed-subset property), filler-query
  classification and scope/version supersession outcomes.

Every entry records an input and the output the engine produced when the
vector was frozen. ``check_*`` re-runs the live engine over the recorded
inputs and returns one description per drift — an empty list is a pass. The
seeded-failure tests alongside corrupt one input or weaken one pattern and
assert the check reports it, so a silent weakening cannot pass unnoticed.

Regenerate with ``TAMERU_WRITE_GOLDEN=1 python -m pytest tests/contract`` and
review the diff like any other change; this directory is maintainer-owned.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

CONTRACT = Path(__file__).resolve().parent
TRUST_VECTORS = CONTRACT / "trust_vectors.json"
VERIFICATION_VECTORS = CONTRACT / "verification_vectors.json"

WRITE_GOLDEN = os.environ.get("TAMERU_WRITE_GOLDEN") == "1"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write(path: Path, vectors: dict) -> None:
    path.write_text(json.dumps(vectors, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def entry_text(entry: dict) -> str:
    """The recorded input of a vector entry. ``input_b64`` stores a base64
    UTF-8 encoding for inputs whose credential shape GitHub push protection
    would mistake for a real secret — the tested text is identical."""
    if "input_b64" in entry:
        return base64.b64decode(entry["input_b64"]).decode("utf-8")
    return entry["input"]


def digest_of(payload) -> str:
    """Canonical SHA-256 of a JSON-serialisable structure (sorted keys, UTF-8)."""
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def marker_catalogue() -> dict:
    """Byte-exact serialisation of the engine marker registry."""
    from tameru import markers

    return {
        "engine_markers": [[name, rx.pattern, rx.flags, src] for name, rx, src in markers.ENGINE_MARKERS],
        "prefix_markers": [[name, rx.pattern, rx.flags, src] for name, rx, src in markers.PREFIX_MARKERS],
        "gap_kinds": list(markers.GAP_KINDS),
        "redacted_marker": markers.REDACTED_MARKER,
        "json_crush_fragments": list(markers.JSON_CRUSH_FRAGMENTS),
    }


def _secret_output(text: str) -> dict:
    from tameru import compress_context as cc

    return {
        "secrets_re": cc._SECRETS_RE.search(text) is not None,
        "secrets_extra_re": cc._SECRETS_EXTRA_RE.search(text) is not None,
        "contains_secret": bool(cc.contains_secret(text)),
    }


def _trust_line_output(line: str) -> dict:
    from tameru import compress_context as cc

    return {
        "is_trust_risk": cc._is_trust_risk_line(line),
        "is_directive": cc._is_directive_line(line),
        "share": round(cc._trust_risk_share(line), 4),
    }


def capture_trust_vectors(stored: dict) -> dict:
    """Recapture the ``trust_vectors.json`` payload over ``stored``'s recorded inputs."""
    from tameru import compress_context as cc

    catalogue = marker_catalogue()
    return {
        "schema": "tameru.frozen-vectors/1",
        "surface": "trust",
        "markers": {"sha256": digest_of(catalogue), "catalogue": catalogue},
        "secrets": [
            {
                "input_b64" if "input_b64" in entry else "input": entry.get("input_b64", entry_text(entry)),
                "output": _secret_output(entry_text(entry)),
            }
            for entry in stored["secrets"]
        ],
        "forged_markers": [
            {"input": entry["input"], "output": cc._neutralize_forged_markers(entry_text(entry))}
            for entry in stored["forged_markers"]
        ],
        "trust_lines": [
            {"input": entry["input"], "output": _trust_line_output(entry_text(entry))}
            for entry in stored["trust_lines"]
        ],
    }


def check_trust_vectors(vectors: dict) -> list[str]:
    """Drift between the live engine and the frozen trust vectors (empty = pass)."""
    mismatches: list[str] = []
    catalogue = marker_catalogue()
    if digest_of(catalogue) != vectors["markers"]["sha256"]:
        mismatches.append("marker catalogue digest differs from the frozen sha256")
    if catalogue != vectors["markers"]["catalogue"]:
        mismatches.append("marker catalogue is not byte-identical to the frozen entries")
    for i, entry in enumerate(vectors["secrets"]):
        got = _secret_output(entry_text(entry))
        if got != entry["output"]:
            mismatches.append(f"secrets[{i}] {entry_text(entry)[:60]!r}: got {got}, want {entry['output']}")
    for i, entry in enumerate(vectors["forged_markers"]):
        from tameru import compress_context as cc

        got = cc._neutralize_forged_markers(entry_text(entry))
        if got != entry["output"]:
            mismatches.append(f"forged_markers[{i}] {entry_text(entry)[:60]!r}: got {got!r}, want {entry['output']!r}")
    for i, entry in enumerate(vectors["trust_lines"]):
        got = _trust_line_output(entry_text(entry))
        if got != entry["output"]:
            mismatches.append(f"trust_lines[{i}] {entry_text(entry)[:60]!r}: got {got}, want {entry['output']}")
    return mismatches


def _fingerprint_items(text: str, status_rows: bool) -> list:
    from tameru import compress_context as cc

    return [list(pair) for pair in cc.error_fingerprints(text, status_rows=status_rows).items()]


def _supersession_output(blocks: list[str]) -> dict:
    from tameru import supersession

    scored = [{"id": i, "text": t} for i, t in enumerate(blocks)]
    kept = supersession.apply_supersession(scored, set(range(len(blocks))))
    return {
        "kept": sorted(kept),
        "assignments": [supersession._assignments(t) for t in blocks],
    }


def capture_verification_vectors(stored: dict) -> dict:
    """Recapture the ``verification_vectors.json`` payload over ``stored``'s recorded inputs."""
    from tameru import compress_context as cc
    from tameru import contract_gates, format_adapters

    def fp_pair(pair: dict) -> dict:
        original_keys = {fp for fp, _ in _fingerprint_items(pair["original"], False)}
        compressed_keys = {fp for fp, _ in _fingerprint_items(pair["compressed"], False)}
        return {
            "original": pair["original"],
            "compressed": pair["compressed"],
            "original_keys": sorted(original_keys),
            "compressed_keys": sorted(compressed_keys),
            "compressed_subset_of_original": compressed_keys <= original_keys,
        }

    return {
        "schema": "tameru.frozen-vectors/1",
        "surface": "verification",
        "critical_lines": [
            {"text": e["text"], "output": cc._extract_critical_lines(e["text"])}
            for e in stored["critical_lines"]
        ],
        "error_retention": [
            {
                "original": e["original"],
                "compressed": e["compressed"],
                "output": list(cc._error_retention(e["original"], e["compressed"])),
            }
            for e in stored["error_retention"]
        ],
        "protected_facts": [
            {"text": e["text"], "output": [list(fact) for fact in cc._protected_facts(e["text"])]}
            for e in stored["protected_facts"]
        ],
        "verify_compression": [
            {
                "original": e["original"],
                "compressed": e["compressed"],
                "query": e["query"],
                "output": cc.verify_compression(e["original"], e["compressed"], e["query"]),
            }
            for e in stored["verify_compression"]
        ],
        "error_fingerprints": [
            {
                "text": e["text"],
                "status_rows": e["status_rows"],
                "output": _fingerprint_items(e["text"], e["status_rows"]),
            }
            for e in stored["error_fingerprints"]
        ],
        "fingerprint_pairs": [fp_pair(e) for e in stored["fingerprint_pairs"]],
        "filler_queries": [
            {
                "query": e["query"],
                "selectors": list(format_adapters._query_selectors(e["query"])),
                "distinctive": contract_gates.query_has_distinctive_selectors(e["query"]),
            }
            for e in stored["filler_queries"]
        ],
        "supersession": [
            {"kind": e["kind"], "blocks": e["blocks"], "output": _supersession_output(e["blocks"])}
            for e in stored["supersession"]
        ],
    }


def check_verification_vectors(vectors: dict) -> list[str]:
    """Drift between the live engine and the frozen verification vectors (empty = pass)."""
    from tameru import compress_context as cc
    from tameru import contract_gates, format_adapters

    mismatches: list[str] = []
    for i, entry in enumerate(vectors["critical_lines"]):
        got = cc._extract_critical_lines(entry["text"])
        if got != entry["output"]:
            mismatches.append(f"critical_lines[{i}]: got {got!r}, want {entry['output']!r}")
    for i, entry in enumerate(vectors["error_retention"]):
        got = list(cc._error_retention(entry["original"], entry["compressed"]))
        if got != entry["output"]:
            mismatches.append(f"error_retention[{i}]: got {got}, want {entry['output']}")
    for i, entry in enumerate(vectors["protected_facts"]):
        got = [list(fact) for fact in cc._protected_facts(entry["text"])]
        if got != entry["output"]:
            mismatches.append(f"protected_facts[{i}]: got {got!r}, want {entry['output']!r}")
    for i, entry in enumerate(vectors["verify_compression"]):
        got = cc.verify_compression(entry["original"], entry["compressed"], entry["query"])
        if got != entry["output"]:
            mismatches.append(f"verify_compression[{i}]: got {got}, want {entry['output']}")
    for i, entry in enumerate(vectors["error_fingerprints"]):
        got = _fingerprint_items(entry["text"], entry["status_rows"])
        if got != entry["output"]:
            mismatches.append(f"error_fingerprints[{i}]: got {got!r}, want {entry['output']!r}")
    for i, entry in enumerate(vectors["fingerprint_pairs"]):
        got = {
            "original_keys": sorted(fp for fp, _ in _fingerprint_items(entry["original"], False)),
            "compressed_keys": sorted(fp for fp, _ in _fingerprint_items(entry["compressed"], False)),
        }
        got["compressed_subset_of_original"] = set(got["compressed_keys"]) <= set(got["original_keys"])
        want = {k: entry[k] for k in got}
        if got != want:
            mismatches.append(f"fingerprint_pairs[{i}]: got {got}, want {want}")
    for i, entry in enumerate(vectors["filler_queries"]):
        got = {
            "selectors": list(format_adapters._query_selectors(entry["query"])),
            "distinctive": contract_gates.query_has_distinctive_selectors(entry["query"]),
        }
        want = {"selectors": entry["selectors"], "distinctive": entry["distinctive"]}
        if got != want:
            mismatches.append(f"filler_queries[{i}] {entry['query']!r}: got {got}, want {want}")
    for i, entry in enumerate(vectors["supersession"]):
        got = _supersession_output(entry["blocks"])
        if got != entry["output"]:
            mismatches.append(f"supersession[{i}]: got {got}, want {entry['output']}")
    return mismatches


def ccr_persist_attempt(ccr_dir: Path, text: str):
    """Run ``_ccr_store`` with its private-write helper observed.

    Returns ``(result, writes, files)``: the store result, the paths the
    atomic writer was asked to touch, and the records on disk afterwards. A
    screened input must produce no write call and no file — the screen runs
    before any persist, and this ordering is what the vectors pin.
    """
    from tameru import compress_context as cc
    from tameru.core import legacy_ccr as ccr

    writes: list[str] = []
    real_write = ccr._write_private_atomic
    ccr._write_private_atomic = lambda path, content: writes.append(str(path))
    try:
        result = cc._ccr_store(text, ccr_dir)
    finally:
        ccr._write_private_atomic = real_write
    files = sorted(p.name for p in ccr_dir.glob("*.json")) if ccr_dir.is_dir() else []
    return result, writes, files
