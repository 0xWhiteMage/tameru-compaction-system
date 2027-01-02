"""Secret detection and redaction (C04 trust screen).

The value-aware detection primitive lives in the C01b analysis kernel
(``analysis.secrets``) so the trust screen, evidence classification and the
pipeline compose ONE canonical decision — this module consumes it and keeps
the trust-side memoized entry point plus the redaction action. The flat
compat layer's published names are re-exported unchanged; behavior is
byte-identical.
"""
from collections.abc import Callable
import unicodedata

from ..foundation.content_cache import _MEMO_MAX_CHARS, content_memo
from ..foundation.version import ENGINE_VERSION
from .markers import REDACTED_MARKER
from ..analysis.directives import (
    _SECRET_LITERALS as _SECRET_LITERALS,
    _SECRET_LITERALS_CASEFOLDED as _SECRET_LITERALS_CASEFOLDED,
    _env_is_sensitive as _env_is_sensitive,
    _env_key_is_sensitive as _env_key_is_sensitive,
    _env_match as _env_match,
)
from ..analysis.secrets import (
    _PGPASS_HINT_RE as _PGPASS_HINT_RE,
    _SECRET_FOLDED_LITERALS as _SECRET_FOLDED_LITERALS,
    _SECRET_KEYWORD as _SECRET_KEYWORD,
    _SECRET_NEW_KEYWORD as _SECRET_NEW_KEYWORD,
    _SECRET_NOT_CODE as _SECRET_NOT_CODE,
    _SECRETS_EXTRA_RE as _SECRETS_EXTRA_RE,
    _SECRETS_RE as _SECRETS_RE,
    _cookie_block_spans as _cookie_block_spans,
    _pem_block_spans as _pem_block_spans,
    _secret_line_hit as _secret_line_hit,
    _secret_scan as _secret_scan,
)

@content_memo("contains_secret", max_chars=_MEMO_MAX_CHARS, version=lambda: ENGINE_VERSION)
def _contains_secret_cached(text: str) -> bool:
    return _secret_scan(text)

_REDACT_PASSES = 3


def _split_line_ending(line: str) -> tuple[str, str]:
    if line.endswith("\r\n"):
        return line[:-2], "\r\n"
    if line.endswith("\n") or line.endswith("\r"):
        return line[:-1], line[-1:]
    return line, ""


def _parity_redact_body(body: str, *, scan_open: bool) -> str | None:
    """Redact one line body the canonical screen flags but the regexes miss.

    ``_secret_line_hit`` judges the NFKC-normalised probe and ``.env``
    sensitivity, so ``redact_secrets_in`` must agree with it or an
    obfuscated credential survives redaction while the screen calls it a
    secret. An ASCII ``KEY=value`` line keeps its ``KEY=`` prefix; anything
    else the screen calls credential material becomes the marker itself.
    """
    if body.isascii():
        if scan_open and _secret_scan(body):
            return REDACTED_MARKER
        em = _env_match(body)
        if em is not None and _env_is_sensitive(em.group(1), em.group(2)):
            return body[: em.start(2)] + REDACTED_MARKER
        return None
    if not _secret_line_hit(body):
        return None
    return REDACTED_MARKER


def _redact_screen_only_lines(text: str, *, scan_open: bool) -> str:
    """Line-by-line parity pass; clean text is returned byte-identical."""
    if text.isascii() and not scan_open and "=" not in text:
        return text
    lines = text.splitlines(keepends=True)
    out: list[str] | None = None
    for i, line in enumerate(lines):
        body, ending = _split_line_ending(line)
        redacted = _parity_redact_body(body, scan_open=scan_open)
        if redacted is None:
            continue
        if out is None:
            out = list(lines)
        out[i] = redacted + ending
    return text if out is None else "".join(out)


def _span_blocks_redacted(
    text: str, spans_of: Callable[[str], list[tuple[int, int]]]
) -> str:
    spans = spans_of(text)
    if not spans:
        return text
    out: list[str] = []
    prev = 0
    for start, end in spans:
        out.append(text[prev:start])
        out.append(REDACTED_MARKER)
        prev = end
    out.append(text[prev:])
    return "".join(out)


def _pem_blocks_redacted(text: str) -> str:
    """Replace every ``_pem_block_spans`` armor block with the marker.

    Runs before the regex passes: the scanner owns PEM/PGP private-key
    armor end-to-end (any size, footerless strictness included), so the
    value patterns never see a half-redacted block."""
    return _span_blocks_redacted(text, _pem_block_spans)


def _cookie_blocks_redacted(text: str) -> str:
    """Replace every ``_cookie_block_spans`` overlong header with the marker.

    Runs before the regex passes for the same reason as the armor
    scanner: the span pass alone knows whether the header sits inside a
    JSON string, so the value patterns never see — or misjudge — an
    overlong header."""
    return _span_blocks_redacted(text, _cookie_block_spans)


def redact_secrets_in(text: str) -> str:
    """Replace every match of the engine's own secret patterns with ``[tameru:redacted]``.

    Deterministic and idempotent. Uses the same literal prefilter as
    :func:`contains_secret`, so text with no credential-shaped content is returned
    untouched (the same object). A final line pass keeps parity with
    ``_secret_line_hit``: NFKC-obfuscated secrets and ``.env``-sensitive
    assignments the value regexes cannot see are still redacted."""
    text = _pem_blocks_redacted(text)
    text = _cookie_blocks_redacted(text)
    scan_open = _secret_scan(text)
    for _ in range(_REDACT_PASSES):
        if not scan_open:
            break
        text = _SECRETS_RE.sub(REDACTED_MARKER, text)
        text = _SECRETS_EXTRA_RE.sub(REDACTED_MARKER, text)
        scan_open = _secret_scan(text)
    return _redact_screen_only_lines(text, scan_open=scan_open)


def has_secret_for_persistence(text: str) -> bool:
    """Strict credential predicate for persistence and disclosure boundaries.

    Matches :func:`_secret_scan` plus NFKC-obfuscated credentials and
    per-line credential-named ``.env`` assignments (``_env_key_is_sensitive``)
    without tripping the broad value-entropy clause on ordinary identifiers.
    """
    if not text:
        return False
    value = text if isinstance(text, str) else str(text)
    if _secret_scan(value):
        return True
    if not value.isascii():
        probe = unicodedata.normalize("NFKC", value)
        if _secret_scan(probe):
            return True
        if any(_secret_line_hit(line) for line in value.splitlines()):
            return True
    else:
        probe = value
    if "=" in probe:
        return any(_env_key_is_sensitive(line) for line in probe.splitlines())
    return False
