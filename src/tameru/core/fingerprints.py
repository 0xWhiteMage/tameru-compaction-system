"""Non-error fingerprint machinery — strangler S3 relocation from compress_context.

Byte-identical move: log-line fingerprints, duplicate detection, fact-line
protection digests and block fingerprints. Error fingerprints live in
``tameru.analysis.fingerprints`` (C01b).
"""
from __future__ import annotations

import contextvars
import functools
import unicodedata
import hashlib
import re as re
from typing import Any, Callable, cast

from ..analysis.fingerprints import _is_error_line
from ..analysis.mask import mask_template
from ..foundation.content_cache import CACHE as _CONTENT, _MISS, _MEMO_MAX_CHARS
from ..foundation.scan_cache import _RX_LINE_CAP, _scan_line_cached
from ..foundation.version import ENGINE_VERSION
from ..trust.secrets import _secret_scan
from ..agent_formats import _env_is_sensitive, _env_match
from .classify import _ACCESS_LOG_LINE_RE, _lead_ts_end

_PROGRESS_RE = re.compile(
    r"^\[?[=#_>\-*\s]{3,}\d{1,3}%[^\n]*$"
    r"|^Compiling [\w-]+ v[\d.]+"
    r"|^Downloading\b"
    r"|^Downloading crates"
    r"|^Pulling fs layer"
    r"|^Step \d+/\d+",
)

def _log_fingerprint_uncached(line: str) -> str | None:
    """Template form of a log line: volatile fields -> placeholders.

    Returns None for marker lines ([\u00d7N] ...) so re-running preprocessing
    never re-collapses its own output markers (NTK idempotency invariant).
    """
    if line.lstrip().startswith(("[\u00d7", "[last] ")):
        return None
    stripped = _PROGRESS_RE.match(line.strip())
    if stripped:
        return None
    # v1.4.0 (E10): volatile fields (ids, ips, timestamps, durations, quoted
    # strings, paths) are masked before the digits, by the same function the
    # error fingerprint uses.
    # Access-log 2xx/3xx fold by method/status class; 4xx/5xx stay verbatim.
    access = _ACCESS_LOG_LINE_RE.match(line.strip())
    if access and access.group(2) in "45":
        return None
    s = mask_template(line[:_RX_LINE_CAP].lower())
    if access:
        s = f"{s[:220]} <{access.group(1)} {access.group(2)}xx>"
    return s[:240] or None

def _log_fingerprint(line: str) -> str | None:
    return _scan_line_cached("logfp", line, lambda: _log_fingerprint_uncached(line))

_FACT_OFF: "contextvars.ContextVar[bool]" = contextvars.ContextVar("tameru_fact_off", default=False)

_FACT_KEY_HEAD = r"[\w.\-一-鿿]"

_FACT_KEY = rf"{_FACT_KEY_HEAD}(?:[\w.\- 一-鿿]{{0,58}}{_FACT_KEY_HEAD})?"

_FACT_ASSIGN_RE = re.compile(
    rf"^[ \t]*(?:#|;|//|--)?[ \t]*"
    rf"(?P<key>{_FACT_KEY})[ \t]*(?:=>|->|=|:)[ \t]*"
    rf"(?P<value>\S[^\n]{{0,399}}?)[ \t]*$"
)

_FACT_INLINE_EQ_RE = re.compile(
    rf"(?P<key>{_FACT_KEY_HEAD}(?:[\w.\-一-鿿]{{0,58}}{_FACT_KEY_HEAD})?)"
    r"=(?P<value>[^\s\"',}\])]{1,120})"
)

_FACT_VALUE_ALNUM_RE = re.compile(r"[^\W_]")

_FACT_PROTECT_FP_MAX = 2  # rarity: a fingerprint seen more times is filler, not a fact

_FACT_FLOOR_MAX_LINES = 8

def _fact_parts(line: str) -> tuple[str, str] | None:
    """``(key, value)`` when ``line`` is fact-shaped, else ``None``. Shape is judged on the
    NFKC view (full-width ``：``/``＝`` count as ``:``/``=``); callers keep the raw line, so the
    output bytes are never normalised."""
    probe = line if line.isascii() else unicodedata.normalize("NFKC", line)
    if "=" not in probe and ":" not in probe and "->" not in probe:
        return None
    rest = probe[_lead_ts_end(probe):]
    m = _FACT_ASSIGN_RE.match(rest)
    if m is not None:
        key, value = m.group("key"), m.group("value")
    else:
        m = _FACT_INLINE_EQ_RE.search(rest)
        if m is None:
            return None
        key, value = m.group("key"), m.group("value")
    if _FACT_VALUE_ALNUM_RE.search(value) is None:
        return None
    return key.strip(), value

def _protected_fact_lines(
    lines: list[str], fingerprint: Callable[[str], str | None] = _log_fingerprint
) -> list[tuple[int, str, str, str]]:
    """``(index, key, value, line)`` of the lines the S5 rule protects: fact-shaped, not an error
    line (errors are covered by error anchoring), and rare — its ``_log_fingerprint`` occurs at most
    ``_FACT_PROTECT_FP_MAX`` times in the text, so repeated filler is not a fact. A pure CSV row
    without an assignment is not fact-shaped. When the same normalised key appears on several
    fact-shaped lines, only the LAST one is protected (newest wins). ``fingerprint`` lets callers
    share a memoised ``_log_fingerprint`` (every line is fingerprinted once)."""
    # Perf: shape/error detection is memoised per distinct CANDIDATE line (a repeated
    # non-candidate only re-runs the cheap shape test); the rarity (fingerprint) pass
    # only runs when a candidate exists and fingerprints each distinct line once. S7: the
    # memos hold candidates only — memoising every distinct line pinned ~2 MiB at 1M.
    eval_memo: dict[str, tuple[tuple[str, str], bool]] = {}
    fp_memo: dict[str, object] = {}
    cands: list[tuple[int, str, str, object, str]] = []
    cand_fps: set[object] = set()
    for i, ln in enumerate(lines):
        try:
            parts, is_err = eval_memo[ln]
        except KeyError:
            parts = cast(Any, _fact_parts(ln))
            if parts is None:
                continue
            # 1.10.0 (S5, E5): a secret-bearing line is never protected — a credentials strip is
            # a safety deletion the floor/restore must not resurrect. Covers both env-keyed
            # assignments (``DB_PASSWORD=…``) the env-dump reducer removes and secret-shaped
            # values inside fact-shaped prose (``config note: key AKIA… stored``).
            probe = ln if ln.isascii() else unicodedata.normalize("NFKC", ln)
            em = _env_match(probe)
            is_err = (
                _is_error_line(ln)
                or _secret_scan(probe)
                or (em is not None and _env_is_sensitive(em.group(1), em.group(2)))
            )
            eval_memo[ln] = (parts, is_err)
        if is_err:
            continue
        try:
            fp = fp_memo[ln]
        except KeyError:
            fp = fp_memo[ln] = fingerprint(ln)
        cand_fps.add(fp)
        cands.append((i, parts[0], parts[1], fp, ln))
    if not cands:
        return []
    counts: dict[object, int] = {}
    for ln in lines:
        try:
            fp = fp_memo[ln]
        except KeyError:
            fp = fingerprint(ln)   # non-candidates are counted, not memoised
        if fp is not None and fp in cand_fps:
            counts[fp] = counts.get(fp, 0) + 1
    kept = [c for c in cands if c[3] is None or counts.get(c[3], 0) <= _FACT_PROTECT_FP_MAX]
    last_at_key: dict[str, int] = {}
    for pos, c in enumerate(kept):
        last_at_key[" ".join(c[1].casefold().split())] = pos
    protected = set(last_at_key.values())
    return [(i, k, v, ln) for pos, (i, k, v, _fp, ln) in enumerate(kept) if pos in protected]

def _fact_dense(facts: list[Any], nonblank: int) -> bool:
    """1.10.0 (S5, E4): the text is fact-DENSE — more than ``_FACT_FLOOR_MAX_LINES`` fact
    candidates, or facts on more than a tenth of the non-blank lines — when the S5 machinery
    (exemptions, the selection floor, ``fact_lines_dropped``, its confidence caps) stays off:
    S5 protects buried facts, not config/git-log dumps that are facts throughout."""
    return bool(facts) and (len(facts) > _FACT_FLOOR_MAX_LINES or 10 * len(facts) > nonblank)

def _fact_protected_set(lines: list[str], fingerprint: Callable[[str], str | None] = _log_fingerprint) -> set[int]:
    """Indices into ``lines`` of the protected fact lines — empty on a fact-dense text. Larger
    inputs go through the ``_fact_summary`` memo so every stage that sees the same text
    shares one detection."""
    if _FACT_OFF.get():
        return set()
    if len(lines) >= 16:
        return {i for i, _k, _v, _ln in _protected_facts_lines(lines)}
    facts = _protected_fact_lines(lines, fingerprint)
    nonblank = sum(1 for ln in lines if ln.strip())
    if _fact_dense(facts, nonblank):
        return set()
    return {i for i, _k, _v, _ln in facts}

def _fact_lines_uncached(lines: list[str]) -> tuple[tuple[tuple[int, str, str, str], ...], bool]:
    facts = _protected_fact_lines(lines)
    nonblank = sum(1 for ln in lines if ln.strip())
    dense = _fact_dense(facts, nonblank)
    return (() if dense else tuple(facts)), dense

def _lines_digest_key(lines: list[str], name: str) -> str:
    """``content_key``-style digest over pre-split lines under analysis ``name`` (S7):
    digested in 4096-line slices — C-speed joins, no full-size copy — where a text-keyed
    memo's ``"\\n".join(lines)`` was a second 2 MiB copy at 1M. ``\\n`` never occurs inside
    a line and each slice is length-prefixed, so the digest is unambiguous."""
    digest = hashlib.sha256()
    for part in (ENGINE_VERSION, name):
        digest.update(part.encode("utf-8", "surrogatepass"))
        digest.update(b"\x00")
    digest.update(len(lines).to_bytes(8, "little"))
    for i in range(0, len(lines), 4096):
        encoded = "\n".join(lines[i : i + 4096]).encode("utf-8", "surrogatepass")
        digest.update(len(encoded).to_bytes(4, "little"))
        digest.update(encoded)
    return digest.hexdigest()[:32]

def _fact_lines_key(lines: list[str]) -> str:
    return _lines_digest_key(lines, "fact_summary")

def _fact_summary_lines(lines: list[str]) -> tuple[tuple[tuple[int, str, str, str], ...], bool]:
    """The ``_fact_summary`` memo keyed on the caller's own ``lines`` — same records, no join."""
    key = _fact_lines_key(lines)
    hit = _CONTENT.get(key)
    if hit is _MISS:
        hit = _fact_lines_uncached(lines)
        _CONTENT.set(key, hit)
    return cast(tuple[tuple[tuple[int, str, str, str], ...], bool], hit)

def _protected_facts_lines(lines: list[str]) -> tuple[tuple[int, str, str, str], ...]:
    """``_protected_facts`` for an already-split text (the join length gates the memo)."""
    if sum(map(len, lines)) + len(lines) - 1 <= _MEMO_MAX_CHARS:
        return _fact_summary_lines(lines)[0]
    return _fact_lines_uncached(lines)[0]

@functools.lru_cache(maxsize=16384)
def _dup_fp(text: str) -> str:
    """Duplicate-block key: lowercased, volatile fields masked per line (``mask_template``), capped at 240."""
    parts: list[str] = []
    size = -1
    for line in text[:4000].split("\n"):
        masked = mask_template(line.lower())
        parts.append(masked)
        size += len(masked) + 1
        if size >= 240:
            break
    return " ".join(parts)[:240]

def _block_fingerprint(block: dict[str, Any]) -> str:
    """Stable fingerprint for freeze-on-first-sight: type + id + content.

    The block id distinguishes repeated identical records that can receive
    different head/middle/tail decisions. Appending turns preserves prior ids.
    """
    content_hash = hashlib.sha256(block["text"].encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
    return f"{block['type']}:{block.get('id', '?')}:{content_hash}"
