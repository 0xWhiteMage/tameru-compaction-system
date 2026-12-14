"""Secret detection and redaction (C04 trust screen).

The value-aware detection primitive lives in the C01b analysis kernel
(``analysis.secrets``) so the trust screen, evidence classification and the
pipeline compose ONE canonical decision — this module consumes it and keeps
the trust-side memoized entry point plus the redaction action. The flat
compat layer's published names are re-exported unchanged; behavior is
byte-identical.
"""
from ..foundation.content_cache import _MEMO_MAX_CHARS, content_memo
from ..foundation.version import ENGINE_VERSION
from .markers import REDACTED_MARKER
from ..analysis.directives import _SECRET_LITERALS as _SECRET_LITERALS, _SECRET_LITERALS_CASEFOLDED as _SECRET_LITERALS_CASEFOLDED
from ..analysis.secrets import (
    _PGPASS_HINT_RE as _PGPASS_HINT_RE,
    _SECRET_FOLDED_LITERALS as _SECRET_FOLDED_LITERALS,
    _SECRET_KEYWORD as _SECRET_KEYWORD,
    _SECRET_NEW_KEYWORD as _SECRET_NEW_KEYWORD,
    _SECRET_NOT_CODE as _SECRET_NOT_CODE,
    _SECRETS_EXTRA_RE as _SECRETS_EXTRA_RE,
    _SECRETS_RE as _SECRETS_RE,
    _secret_line_hit as _secret_line_hit,
    _secret_scan as _secret_scan,
)

@content_memo("contains_secret", max_chars=_MEMO_MAX_CHARS, version=lambda: ENGINE_VERSION)
def _contains_secret_cached(text: str) -> bool:
    return _secret_scan(text)

_REDACT_PASSES = 3

def redact_secrets_in(text: str) -> str:
    """Replace every match of the engine's own secret patterns with ``[tameru:redacted]``.

    Deterministic and idempotent. Uses the same literal prefilter as
    :func:`contains_secret`, so text with no credential-shaped content is returned
    untouched (the same object)."""
    for _ in range(_REDACT_PASSES):
        if not _secret_scan(text):
            return text
        text = _SECRETS_RE.sub(REDACTED_MARKER, text)
        text = _SECRETS_EXTRA_RE.sub(REDACTED_MARKER, text)
    return text
