"""Legacy CCR — strangler S8 relocation.

Byte-identical move from compress_context: cross-compaction retrieval —
pointer records, hash addressing, TTL sweeping, tool-payload wrapping and
the private atomic write shared with the audit log.
"""
from __future__ import annotations

import math
import hashlib
import json
import os
import re
import stat
import tempfile
import threading
import time
from dataclasses import dataclass, field as dc_field
from pathlib import Path
from typing import Any, cast

from ..formats.structured_reports import loads_for_rewrite, report_format
from ..trust.trust_lines import _contains_secret, _is_trust_risk_line
from ..trust.secrets import _env_is_sensitive, _env_match, _secret_line_hit
from .segment import estimate_tokens

try:
    DEFAULT_CCR_DIR = Path.home() / ".tameru" / "cache" / "context-compress-ccr"
except Exception:
    DEFAULT_CCR_DIR = Path(tempfile.gettempdir()) / ".tameru" / "cache" / "context-compress-ccr"



CCR_TTL_SECONDS = 6 * 60 * 60
CCR_MAX_CLOCK_SKEW_SECONDS = 5 * 60
CCR_SWEEP_MAX_RECORDS = 256
_CCR_TEMP_GRACE_SECONDS = 600
_CCR_HASH_RE = re.compile(r"^[0-9a-f]{24}$")
_CCR_SWEEP_CURSOR: dict[str, int] = {}
_CCR_SWEEP_LOCK = threading.Lock()
_CCR_POINTER_RE = re.compile(r"\[CC-Retrieve: (?P<hash>[0-9a-f]{24})\]")
@dataclass(frozen=True)
class ToolPayload:
    """A tool result split into its text payload and its envelope (v1.4.0).

    ``inner``   the payload text (the whole input when it was not wrapped)
    ``field``   ``"content"`` or ``"output"`` when unwrapped, else ``None``
    ``meta``    the OTHER top-level keys whose values are scalars
                (str/int/float/bool/None), in original key order — for Hermes
                tools that is ``exit_code``, ``error``, ``total_lines``, ...
    ``wrapped`` True when the input was a JSON object wrapper
    ``order``   every top-level key of the original object, in order (lets
                :func:`rewrap_tool_payload` put the payload back where it was);
                not part of equality or repr, so ``ToolPayload(inner, field,
                meta, wrapped)`` built by hand compares equal to an unwrapped one
    """

    inner: str
    field: str | None
    meta: dict[str, Any]
    wrapped: bool
    order: tuple[str, ...] = dc_field(default=(), compare=False, repr=False)
def unwrap_tool_payload(text: str, min_field_chars: int = 200) -> ToolPayload:
    """Split a Hermes tool result into payload and envelope.

    Detection mirrors :func:`unwrap_hermes_tool`: a JSON object with a string
    ``content`` or ``output`` longer than ``min_field_chars`` (``content``
    first). Anything else comes back as ``ToolPayload(text, None, {}, False)``.
    A recognized report document (SARIF, notebook, GraphQL) is NOT a tool
    envelope even when it carries a long ``content``/``output`` property.
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    unwrapped = ToolPayload(inner=text, field=None, meta={}, wrapped=False)
    if not isinstance(text, str):
        return unwrapped
    stripped = text.strip()
    if not stripped.startswith("{"):
        return unwrapped
    try:
        parsed = loads_for_rewrite(stripped)
    except (ValueError, RecursionError):  # JSONDecodeError + the 4300-digit int limit
        return unwrapped
    if not isinstance(parsed, dict) or report_format(parsed) is not None:
        return unwrapped
    for key in ("content", "output"):
        val = parsed.get(key)
        if isinstance(val, str) and len(val) > min_field_chars:
            meta = {
                k: v
                for k, v in parsed.items()
                if k != key and (v is None or isinstance(v, (str, int, float, bool)))
            }
            return ToolPayload(
                inner=val, field=key, meta=meta, wrapped=True, order=tuple(parsed)
            )
    return unwrapped
def cache_wrap(compressed: str, query: str) -> str:
    # The query is the LAST thing the model reads inside the wrapper, so an
    # instruction typed into it lands with the wrapper's authority. A caller's
    # query is meant to be a question; a line of it that reads as a directive
    # is neutralized rather than echoed as engine-framed text.
    safe_query = query
    # The risk screen is line-anchored in places, so a multi-line query must
    # be judged line by line: a benign first line must not shield a directive
    # typed on line two.
    if query and any(_is_trust_risk_line(ln) for ln in query.split("\n")):
        safe_query = "\n".join(
            "［" + ln.strip() + "］" if _is_trust_risk_line(ln) else ln
            for ln in query.split("\n")
        )
    return (
        "<compressed_context version=\"1\">\n"
        "The following text is extractive context: original wording only, "
        "low-value blocks removed. Use it to answer the user.\n\n"
        "--- context ---\n"
        f"{compressed}\n"
        "--- end context ---\n"
        "</compressed_context>\n\n"
        f"Answer the question: {safe_query}"
    )
def _ccr_metadata(data: Any) -> tuple[float, float] | None:
    """Return validated ``(stored_at, ttl)`` metadata for a CCR record."""
    if not isinstance(data, dict):
        return None
    try:
        stored = float(data["stored_at"])
        ttl = float(data.get("ttl", CCR_TTL_SECONDS))
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    if (
        not math.isfinite(stored)
        or not math.isfinite(ttl)
        or stored <= 0
        or ttl <= 0
    ):
        return None
    return stored, ttl
def sweep_ccr_cache(
    ccr_dir: str | Path = DEFAULT_CCR_DIR,
    *,
    now: float | None = None,
    max_records: int | None = None,
    skip_recent: bool = False,
) -> int:
    """Delete expired valid CCR records and return the removal count.

    Files that cannot be read or parsed are left untouched: retention
    maintenance is best-effort. A file that parses but is not a valid record
    (bad metadata, a non-object payload) is removed like an expired one.
    With ``skip_recent``, a file modified within the TTL is left for a later
    sweep without being read, so a copied or touched record can outlive its
    TTL by at most one TTL.
    """
    global _CCR_SWEEP_CURSOR
    root = Path(ccr_dir)
    if root.is_symlink() or not root.is_dir():
        return 0
    try:
        current = time.time() if now is None else float(now)
    except (TypeError, ValueError, OverflowError):
        return 0
    if not math.isfinite(current) or current <= 0:
        return 0
    removed = 0
    limit = None if max_records is None else max(0, int(max_records))
    # Cursor progression only works when every call sees the same ordering,
    # so the directory is listed once, partitioned by name, and sorted.
    try:
        with os.scandir(root) as scanned:
            entries = list(scanned)
    except OSError:
        return 0
    names = [entry.name for entry in entries]
    records = sorted(root / entry.name for entry in entries if entry.name.endswith(".json"))
    if skip_recent:
        # ``_ccr_store`` always writes stored_at=now and the constant TTL, so a
        # file modified less than a TTL ago cannot have expired; stat it once
        # here instead of paying a JSON read per record. A stat error or a
        # mtime beyond the allowed clock skew stays a candidate.
        by_name = {entry.name: entry for entry in entries}
        kept = []
        for fp in records:
            entry = by_name[fp.name]
            try:
                mtime = entry.stat(follow_symlinks=False).st_mtime
            except OSError:
                kept.append(fp)
                continue
            if -CCR_MAX_CLOCK_SKEW_SECONDS <= current - mtime < CCR_TTL_SECONDS:
                continue
            kept.append(fp)
        records = kept
    if limit is not None and records:
        total = len(records)
        key = str(root.resolve())
        with _CCR_SWEEP_LOCK:
            if not isinstance(_CCR_SWEEP_CURSOR, dict):
                _CCR_SWEEP_CURSOR = {}
            start = int(_CCR_SWEEP_CURSOR.get(key, 0)) % total
            count = min(limit, total)
            _CCR_SWEEP_CURSOR[key] = (start + count) % total
        records = [records[(start + offset) % total] for offset in range(count)]
    for fp in records:
        if not _CCR_HASH_RE.fullmatch(fp.stem):
            continue
        try:
            data = _read_ccr_record(fp)
        except (OSError, UnicodeError, ValueError, RecursionError):
            # ValueError covers JSONDecodeError + the 4300-digit int limit.
            continue
        metadata = _ccr_metadata(data)
        if (
            metadata is not None
            and metadata[0] <= current + CCR_MAX_CLOCK_SKEW_SECONDS
            and current - metadata[0] <= metadata[1]
        ):
            continue
        try:
            fp.unlink()
            removed += 1
        except OSError:
            continue
    # A killed store leaves a ``.<name>.XXXXXX`` temp file holding the full
    # original. Remove it once it is old enough that no live writer could
    # still hold it.
    for name in names:
        if not name.startswith(".") or ".json." not in name:
            continue
        fp = root / name
        try:
            info = fp.lstat()
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and current - info.st_mtime > _CCR_TEMP_GRACE_SECONDS:
            try:
                fp.unlink()
                removed += 1
            except OSError:
                continue
    return removed
def _ccr_line_hit(line: str) -> bool:
    """Per-line credential decision for archival screening.

    Once ``_contains_secret`` has cleared the whole text, an ASCII line can
    only add the ``.env`` sensitivity hit (its ``_secret_scan`` share is a
    subset of the whole-text scan); non-ASCII lines go through the canonical
    ``_secret_line_hit`` so NFKC-obfuscated material is never archived.
    """
    if line.isascii():
        em = _env_match(line)
        return em is not None and _env_is_sensitive(em.group(1), em.group(2))
    return _secret_line_hit(line)


def _ccr_store(original: str, ccr_dir: str | Path) -> dict[str, Any] | None:
    # Secrets screen: archival would persist credentials to disk at rest.
    # The unwrapped payload is screened too — inside a JSON tool envelope a
    # line-start credential is escaped as ``\nX``, which the line-anchored
    # rules cannot see on the raw envelope text. Lines are screened with the
    # same per-line decision the trust screen applies so NFKC-obfuscated and
    # ``.env``-sensitive secrets are never written to disk either.
    inner = unwrap_tool_payload(original).inner
    if (
        _contains_secret(original)
        or _contains_secret(inner)
        or any(_ccr_line_hit(ln) for ln in original.split("\n"))
        or any(_ccr_line_hit(ln) for ln in inner.split("\n"))
    ):
        return None
    path = Path(ccr_dir)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise OSError(f"CCR directory must be a real directory: {path}")
    try:
        path.chmod(0o700)
    except OSError:
        pass
    sweep_ccr_cache(path, max_records=CCR_SWEEP_MAX_RECORDS, skip_recent=True)
    digest = hashlib.sha256(original.encode("utf-8", errors="surrogatepass")).hexdigest()[:24]
    payload = {
        "hash": digest,
        "stored_at": time.time(),
        "ttl": CCR_TTL_SECONDS,
        "original": original,
    }
    record = path / f"{digest}.json"
    encoded = json.dumps(payload).encode("utf-8")
    if len(encoded) > _CCR_MAX_RECORD_BYTES:
        return None
    _write_private_atomic(record, encoded)
    return {"hash": digest, "path": str(record)}
def _write_private_atomic(path: str | Path, content: str | bytes) -> None:
    """Atomically replace bytes or a UTF-8 sidecar with owner-only permissions."""
    target = Path(path)
    try:
        target.parent.mkdir(parents=True, mode=0o700)
    except FileExistsError:
        if not target.parent.is_dir():
            raise
    else:
        try:
            target.parent.chmod(0o700)
        except OSError:
            pass
    if target.parent.is_symlink():
        # A symlinked parent would redirect the temp file and the final
        # os.replace outside the intended directory.
        raise OSError(f"refusing to write through symlinked parent: {target.parent}")
    fd: int | None = None
    temporary: str | None = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with (os.fdopen(fd, "wb") if isinstance(content, bytes)
              else os.fdopen(fd, "w", encoding="utf-8")) as fh:
            fd = None
            fh.write(cast(Any, content))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, target)
        temporary = None
        if not hasattr(os, "fchmod"):
            # POSIX already hardened the inode with fchmod before the rename;
            # a post-replace path chmod would be a TOCTOU window on the target.
            target.chmod(0o600)
    finally:
        if fd is not None:
            os.close(fd)
        if temporary is not None:
            try:
                Path(temporary).unlink()
            except OSError:
                pass
_CCR_MAX_RECORD_BYTES = 128 * 1024 * 1024  # exceeds 8M input chars at 12 JSON bytes per char
def _read_ccr_record(fp: Path) -> Any:
    if hasattr(os, "O_NOFOLLOW"):
        # O_NOFOLLOW + fstat closes the lstat-then-open symlink race: a record
        # swapped for a symlink (or a non-regular file) fails the open itself.
        # O_NONBLOCK keeps a FIFO record from hanging the open before fstat
        # can reject it — regular files ignore the flag.
        fd = os.open(fp, os.O_RDONLY | os.O_NOFOLLOW
                     | getattr(os, "O_NONBLOCK", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError("CCR record must be a regular file")
            if info.st_size > _CCR_MAX_RECORD_BYTES:
                raise OSError("CCR record exceeds size limit")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw = fh.read(_CCR_MAX_RECORD_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
    else:
        info = fp.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise OSError("CCR record must be a regular file")
        if info.st_size > _CCR_MAX_RECORD_BYTES:
            raise OSError("CCR record exceeds size limit")
        with fp.open("rb") as fh:
            raw = fh.read(_CCR_MAX_RECORD_BYTES + 1)
    if len(raw) > _CCR_MAX_RECORD_BYTES:
        raise OSError("CCR record exceeds size limit")
    return json.loads(raw.decode("utf-8-sig"))
def _ccr_original(data: Any, digest: str) -> str | None:
    if not isinstance(data, dict) or data.get("hash") != digest:
        return None
    original = data.get("original")
    if not isinstance(original, str):
        return None
    actual = hashlib.sha256(original.encode("utf-8", errors="surrogatepass")).hexdigest()[:24]
    return original if actual == digest else None
def list_ccr(
    ccr_dir: str | Path = DEFAULT_CCR_DIR,
    *,
    offset: int = 0,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """List live CCR records newest-first (pi-lcm lcm_grep/describe analog).

    Returns metadata only — hash, stored_at, ttl, chars, and a short
    preview — so callers can discover records without loading full
    originals. Expired or malformed records are skipped.
    """
    root = Path(ccr_dir)
    if root.is_symlink() or not root.is_dir():
        return []
    out: list[dict[str, Any]] = []
    current = time.time()
    for fp in root.glob("*.json"):
        if not fp.name.startswith(".") and _CCR_HASH_RE.fullmatch(fp.stem):
            try:
                data = _read_ccr_record(fp)
            except (OSError, UnicodeError, ValueError, RecursionError):
                continue
            if not isinstance(data, dict):
                continue
            metadata = _ccr_metadata(data)
            if (
                metadata is None
                or metadata[0] > current + CCR_MAX_CLOCK_SKEW_SECONDS
                or current - metadata[0] > metadata[1]
            ):
                continue
            record_hash = data.get("hash")
            original = _ccr_original(data, fp.stem)
            if (
                not isinstance(record_hash, str)
                or record_hash != fp.stem
                or not isinstance(original, str)
            ):
                continue
            out.append({
                "hash": record_hash,
                "stored_at": metadata[0],
                "ttl": metadata[1],
                "chars": len(original),
                "preview": original[:80],
            })
    out.sort(key=lambda r: (-r["stored_at"], r["hash"]))
    start = max(0, int(offset))
    if limit is None:
        return out[start:]
    return out[start:start + max(0, int(limit))]
def _finalize_result_text_and_ccr(
    *,
    _ccr_defer: Any,
    cache_prefix: Any,
    caller_text: Any,
    ccr: Any,
    ccr_dir: Any,
    compressed: Any,
    fail_open: Any,
    kept: Any,
    line_keep: Any,
    original_text: Any,
    original_tokens: Any,
    query_as_given: Any,
    risk: Any,
    scored: Any,
    secret_in_input: Any,
    trust_filtered: Any,
) -> Any:
    """Wrap the compressed text for the cache prefix, append and store the CCR pointer, and apply the final size guard. Returns ``(result_text, ccr_info, compressed, kept, fail_open, risk, cache_applied, line_keep)``."""
    result_text = compressed
    cache_applied = False
    if cache_prefix and not fail_open:
        # Kept text that already carries a wrapper delimiter would make the
        # real closing tags ambiguous — a forged ``</compressed_context>``
        # lets trailing tool text sit outside the extract frame. Emit the
        # extract unwrapped rather than give that text the engine's framing.
        if not any(
            delimiter in compressed
            for delimiter in ("<compressed_context", "</compressed_context", "--- end context ---")
        ):
            result_text = cache_wrap(compressed, query_as_given or "")
            cache_applied = True

    ccr_info = None
    pending_ccr_hash = None
    candidate_text = result_text
    if ccr and not fail_open and compressed != original_text and not secret_in_input:
        pending_ccr_hash = hashlib.sha256(caller_text.encode("utf-8", errors="surrogatepass")).hexdigest()[:24]
        # A pointer-shaped line inside the kept text must not suppress the
        # real record reference — withhold only when this exact pointer is
        # already present.
        real_pointer = f"[CC-Retrieve: {pending_ccr_hash}]"
        if real_pointer not in candidate_text:
            final_break = "\n"
            if candidate_text.endswith("\r\n"):
                final_break = "\r\n"
            elif candidate_text.endswith(("\n", "\r")):
                final_break = candidate_text[-1]
            candidate_text = candidate_text.rstrip() + f"{final_break}{real_pointer}\n"

    if not fail_open and not trust_filtered and estimate_tokens(candidate_text) > original_tokens:
        result_text = caller_text
        compressed = caller_text
        kept = {b["id"] for b in scored}
        fail_open = True
        risk = "high"
        cache_applied = False
        line_keep = 1.0
    else:
        result_text = candidate_text
        if pending_ccr_hash is not None:
            if _ccr_defer:
                # Probe path: keep the marker; the caller stores once at reuse.
                ccr_info = {"hash": pending_ccr_hash, "path": None, "deferred": True}
            else:
                try:
                    # Recovery means the caller's exact bytes, not a preprocessed view.
                    ccr_info = _ccr_store(caller_text, ccr_dir)
                except OSError:
                    ccr_info = None
                if ccr_info is None:
                    # Store refused (secret screen) or failed — never emit a
                    # dangling retrieval pointer.
                    result_text = result_text.replace(
                        f"\n[CC-Retrieve: {pending_ccr_hash}]\n", ""
                    )
    return result_text, ccr_info, compressed, kept, fail_open, risk, cache_applied, line_keep
