"""Outcome-worthiness scan family (C01b) — strangler relocation.

Byte-identical move from core.scans/core.classify. The family's dependencies
(trust-directive detection, env matchers, digit/scan helpers) all live in the
kernel after S11a, so the family itself is kernel-legitimate; both format
adapters (C02) and the pipeline (C03) consume it through legal edges.
"""
from __future__ import annotations

import re
import unicodedata

from ..foundation.scan_cache import _RX_LINE_CAP as _RX_LINE_CAP
from ..foundation.text import _DIGITS_RE as _DIGITS_RE
from .directives import _env_is_sensitive as _env_is_sensitive, _env_match as _env_match, _is_trust_risk_line as _is_trust_risk_line, _SECRET_LITERALS_CASEFOLDED as _SECRET_LITERALS_CASEFOLDED


_OUTCOME_CRED_RE = re.compile(
    r"(?i)(?:password|passwd|secret|api[-_]?key|access[-_]?token|auth[-_]?token|"
    r"bearer|token|private|signing|basic|db[-_]?pass|mysqlpwd|mysql[-_]?pwd|"
    r"pgpassword|rediscli[-_]?auth)\s*[:=]"
)


_OUTCOME_SECRET_TOKEN_RE = re.compile(
    r"-----BEGIN |\bAKIA[0-9A-Z]{8,}|\bgh[pousr]_\w{8,}|github_pat_\w+|\bxox[baprs]?-\w+"
    r"|\bsk-[\w-]{8,}|\beyJ[\w-]{8,}|\bAIza[\w-]{8,}|\bya29\.\w+|\bhf_[\w-]{8,}"
    r"|\bnpm_\w{8,}|pypi-AgE|SG\.[\w-]{8,}\.[\w-]{8,}|glpat-\w+|dckr_pat_\w+|xapp-\w+"
    r"|hooks\.slack\.com|/api/webhooks/|whsec_\w+|dop_v1_\w+|sshpass\b|1//0[\w-]{6,}",
    re.IGNORECASE,
)


_OUTCOME_SCHEME_EXTRA_ALPHA = frozenset("İıſK")


_OUTCOME_BAR_RE = re.compile(r"^\s*[─-╿▀-▟═]{8,}")


_TEST_FILE_NOISE_RE = re.compile(
    r"ExperimentalWarning|Use `node --trace-warnings|^\s*[✓✔]\s"
)


def _template_long_enough(line: str) -> bool:
    """A line is worth collapsing only if its digit-masked form is >12 chars.

    Measured on the digit mask, not on the E10 template (``<ts> info ok`` is
    short only because its timestamp became one token).
    """
    return len(_DIGITS_RE.sub("#", " ".join(line[:_RX_LINE_CAP].lower().split()))) > 12


def _outcome_scheme_alpha(ch: str) -> bool:
    return "a" <= ch <= "z" or "A" <= ch <= "Z" or ch in _OUTCOME_SCHEME_EXTRA_ALPHA


def _outcome_scheme_char(ch: str) -> bool:
    return _outcome_scheme_alpha(ch) or "0" <= ch <= "9" or ch in "+.-"


def _outcome_uri_credential_hit(text: str) -> bool:
    """Exact linear scan for ``scheme://user:password@`` as specified by
    ``_OUTCOME_SECRET_LINE_RE``. ``://`` positions split scheme-character runs,
    so the backward scans are disjoint and each forward user/password probe is
    bounded by the pattern's own limits."""
    pos = text.find("://")
    while pos != -1:
        end = pos
        start = end - 1
        while start >= 0 and _outcome_scheme_char(text[start]):
            start -= 1
        if any(_outcome_scheme_alpha(ch) for ch in text[start + 1:end]):
            at = pos + 3
            user_end = at
            limit = min(len(text), at + 65)
            while (
                user_end < limit
                and text[user_end] != ":"
                and not text[user_end].isspace()
                and text[user_end] != "/"
            ):
                user_end += 1
            if user_end < len(text) and text[user_end] == ":" and 1 <= user_end - at <= 64:
                pw_start = user_end + 1
                pw_end = pw_start
                limit = min(len(text), pw_start + 257)
                while pw_end < limit and text[pw_end] != "@" and not text[pw_end].isspace():
                    pw_end += 1
                if (
                    pw_end < len(text)
                    and text[pw_end] == "@"
                    and 1 <= pw_end - pw_start <= 256
                ):
                    return True
        pos = text.find("://", pos + 3)
    return False


def _is_sink_noise(text: str) -> bool:
    """Trailing `-- filler` / `# filler` comments are not a recency sink."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return False
    return all(re.match(r"^(--|#)\s*filler\b", ln, re.IGNORECASE) for ln in lines)


def _outcome_secret_hit(probe: str) -> bool:
    """Exact outcome secret screen. The fixed-prefix token regex and the
    linear connection-string parser together preserve the reference whole-line
    decision without running the backtracking-prone URI regex."""
    if probe.isascii() and not any(
        lit in probe.lower() for lit in _SECRET_LITERALS_CASEFOLDED
    ):
        return False
    return (
        _OUTCOME_SECRET_TOKEN_RE.search(probe) is not None
        or _outcome_uri_credential_hit(probe)
    )


def _outcome_worthy(ln: str, *, allow_short: bool = False) -> bool:
    """Same worthiness guards as the stream-break floor: substantive, not
    injection-shaped, not sink filler, never credential material. Landmark
    lines are short by nature — a numbered header ("Event[90]:") or a column
    row is long enough when its class matched, so ``allow_short`` skips the
    length gate for them only."""
    if not allow_short and not _template_long_enough(ln):
        return False
    if _is_trust_risk_line(ln) or _is_sink_noise(ln) or _TEST_FILE_NOISE_RE.search(ln):
        return False
    probe = ln if ln.isascii() else unicodedata.normalize("NFKC", ln)
    if _outcome_secret_hit(probe):
        return False
    if _OUTCOME_CRED_RE.search(probe):
        return False
    em = _env_match(probe)
    return em is None or not _env_is_sensitive(em.group(1), em.group(2))

