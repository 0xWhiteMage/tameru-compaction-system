"""Secret detection and redaction (C04 trust screen).

Extracted from compress_context in the strangler decomposition (S2). The
flat module re-exports the exact legacy surface; behavior is byte-identical.
The scan machinery reads through the shared per-request scan cache and the
memos register in the state registry exactly as before.
"""
import re

from ..foundation.content_cache import _MEMO_MAX_CHARS, content_memo
from ..foundation.version import ENGINE_VERSION
from .markers import REDACTED_MARKER

_SECRETS_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}"
    r"|\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|(?i:\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b"
    r"\s*[:=]\s*[\"'][^\"'\s]{16,}[\"'])"
    r"|\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"
    r"|\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"
    r"|(?i:\b(?:authorization\s*:\s*)?bearer\s+[A-Za-z0-9._~+/=-]{20,})"
    r"|(?i:\b(?:[A-Za-z0-9_]+_)?(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b"
    r"\s*[:=]\s*"
    # 1.4.1 red-team: an unquoted value that is code (a call, an index, a
    # ``${...}`` / ``<...>`` placeholder, an attribute chain, a snake_case
    # variable such as ``api_key=fallback_api_key,``) names no credential.
    # The exclusions are bounded, as in ``_SECRET_NOT_CODE``.
    r"(?![^\s\"']{0,256}[(\[{<$])(?!(?:[A-Za-z_]\w{0,63}\.){1,8}[A-Za-z_]\w{0,63}(?![^\s,;)\]}]))"
    r"(?![a-z_](?=[a-z0-9_]{0,63}_)[a-z0-9_]{0,63}(?![^\s,;)\]}]))"
    r"[^\s\"']{16,})"
    # 1.4.1 fix-all: the code exclusions above also let through unquoted
    # snake_case passphrases and dotted passwords. A whole-line ``.env`` /
    # shell assignment (``DB_PASSWORD=correct_horse_battery_staple``, no
    # spaces around ``=``) or a YAML ``key: value`` line still names one: the
    # value runs to the end of the line and does not end in ``,`` ``;`` ``)``
    # (a keyword argument on its own line). YAML keeps the attribute-chain
    # exclusion (``api_key: pydantic.types.SecretStr`` is an annotation).
    r"|(?im:^[ \t]*(?:export[ \t]+)?(?:[A-Za-z0-9_]+_)?"
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
    r"=(?![^\s\"']*[(\[{<$])[^\s\"']{15,}[^\s\"',;)][ \t]*\r?$)"
    r"|(?im:^[ \t]*(?:[A-Za-z0-9_]+_)?"
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
    r":[ \t]+(?![^\s\"']*[(\[{<$])(?!(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*[ \t]*$)"
    r"[^\s\"']{15,}[^\s\"',;)][ \t]*\r?$)"
)

_SECRET_KEYWORD = (
    r"(?:[A-Za-z0-9_]{1,64}[_-])?(?:password|passwd|secret|api[_-]?key|access[_-]?token"
    r"|auth[_-]?token|secret[_-]?(?:access[_-]?)?key|client[_-]?secret"
    r"|(?:session|refresh|bearer|id|security)[_-]?token|private[_-]?key|signing[_-]?key"
    r"|db[_-]?pass|mysql[_-]?pwd|pgpassword|rediscli[_-]?auth)"
)
_SECRET_NEW_KEYWORD = (
    r"(?:[A-Za-z0-9_]{1,64}[_-])?(?:secret[_-]?(?:access[_-]?)?key|client[_-]?secret"
    r"|(?:session|refresh|bearer|id|security)[_-]?token|private[_-]?key|signing[_-]?key"
    r"|db[_-]?pass|mysql[_-]?pwd|pgpassword|rediscli[_-]?auth)"
)

_SECRET_NOT_CODE = (
    r"(?![^\s\"']{0,256}[(\[{<$])(?!(?:[A-Za-z_]\w{0,63}\.){1,8}[A-Za-z_]\w{0,63}(?![^\s,;)\]}]))"
    r"(?![a-z_](?=[a-z0-9_]{0,63}_)[a-z0-9_]{0,63}(?![^\s,;)\]}]))"
)
_SECRETS_EXTRA_RE = re.compile(
    r"\bASIA[0-9A-Z]{16}\b"
    r"|\bya29\.[A-Za-z0-9_-]{20,}"
    r"|\b1//0[A-Za-z0-9_-]{40,}"
    r"|\bhf_[A-Za-z0-9]{30,}"
    r"|\bnpm_[A-Za-z0-9]{30,}"
    r"|\bpypi-AgE[A-Za-z0-9_-]{40,}"
    r"|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|\bglpat-[A-Za-z0-9_-]{20,}"
    r"|\bdckr_pat_[A-Za-z0-9_-]{20,}"
    r"|\bxapp-\d-[A-Z0-9]{6,}-\d{6,}-[A-Za-z0-9]{16,}"
    r"|hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"
    r"|discord(?:app)?\.com/api/webhooks/\d{6,}/[A-Za-z0-9_-]{20,}"
    r"|\b(?:sk|rk)_test_[A-Za-z0-9]{16,}"
    r"|\bwhsec_[A-Za-z0-9]{24,}"
    r"|\bdop_v1_[a-f0-9]{40,}"
    r"|\bshp(?:at|ca|pa|ss)_[a-f0-9]{32}"
    r"|\bsq0(?:atp|csp)-[A-Za-z0-9_-]{22,}"
    r"|\bSK[0-9a-f]{32}\b"
    r"|\bkey-[0-9a-f]{32}\b"
    r"|(?i:(?<![A-Za-z0-9])_auth_?token\s*=\s*[^\s\"']{12,})"
    r"|\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"
    r"|(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/]{30,}"
    r"|[?&]sig=[A-Za-z0-9%+/]{30,}"
    # scheme://[user]:password@host (the password holds no "/", "@" or space)
    r"|\b[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@]{0,64}:"
    r"(?![<${%*{]|(?i:pass(?:word|wd)?|secret|token|xxx+|changeme|example|user(?:name)?)@)"
    r"[^\s/@]{4,128}@[A-Za-z0-9._\[-]"
    r"|(?i:\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/]{12,})"
    r"|\bsshpass\s+-p\s*(?:\\?[\"'])?[^\s\\\"']{6,}"
    r"|\bcurl\b[^\n]{0,200}?\s(?:-u|--user)[ =](?:\\?[\"'])?[^\s\\\"']{1,64}:(?:\\?[\"'])?[^\s\\\"']{6,}"
    # ``redis-cli -a <password>`` / ``redis-cli --pass <password>``: the same
    # shape as ``sshpass -p`` and just as common in a connection log. A host's
    # recovery store kept it in plaintext because the screen had no rule.
    r"|\bredis-cli\b[^\n]{0,200}?\s(?:-a|--pass)\s*(?!(?:\\?\"?\$)|(?:(?:\\?[\"'])?<(?i:password|pass|token|secret|redis[-_ ]password)>)|(?:(?:\\?[\"'])?%[A-Za-z_][A-Za-z0-9_]*%))(?:\\?[\"'])?[^\s\\\"']{6,}"
    # ``machine <host> login <user> password <secret>`` — the ``.netrc`` /
    # ``_netrc`` credential record. The password field runs to the end of the
    # line; a bare ``password`` word alone (a column header) still needs a
    # host/login pair to match.
    r"|(?m:^[ \t]*machine\s+\S{1,256}\s+login\s+\S{1,256}\s+password\s+\S{6,}[ \t]*\r?$)"
    # ``token: eyJ…`` in a kubeconfig — a JWT whose ``eyJ`` prefix is the only
    # literal. The base pattern's keyword list does not include the bare
    # ``token`` word, so an unquoted assignment of one was not screened.
    # ``\b`` before ``eyJ`` fails after a space+colon (``: `` ends a word),
    # so the JWT head is matched directly.
    r"|(?i:\b(?:token|id_token)\b[\"']?\s*[:=]\s*eyJ[A-Za-z0-9_-]{10,}"
    r"\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
    # quoted key or value: ``"SecretAccessKey": "..."``, ``api_key = '...'``
    r"|(?i:\b" + _SECRET_KEYWORD + r"[\"']?\s*[:=]\s*"
    r"(?:\"(?=[^\"\s]*\d)[^\"\s]{16,}\"|'(?=[^'\s]*\d)[^'\s]{16,}'))"
    # unquoted value of the keywords the original rule does not list
    r"|(?i:\b" + _SECRET_NEW_KEYWORD + r"[\"']?\s*[:=]\s*" + _SECRET_NOT_CODE
    + r"(?=[^\s\"']{0,256}\d)[^\s\"']{16,}(?<![,;)\]}])(?![^\s\"']))"
    # ``GITHUB_TOKEN=ghx...``: upper-case variable names are environment
    # variables, not code
    r"|\b(?:[A-Z][A-Z0-9_]{0,60}_)?(?:TOKEN|ACCESS_KEY)\s*[:=]\s*[\"']?" + _SECRET_NOT_CODE
    # The lookahead and the value are both bounded: an unbounded ``*\d``
    # lookahead rescans the remainder of a digit-free run from every keyword
    # hit, which is quadratic on crafted input such as ``TOKEN=`` repeated.
    + r"(?=[A-Za-z0-9_./+=-]{0,512}\d)[A-Za-z0-9_./+=-]{19,512}[A-Za-z0-9_/+=](?![^\s\"'])"
    # Short literal credentials with both digits and punctuation; code references stay excluded.
    r"|(?i:\b" + _SECRET_KEYWORD + r"[\"']?\s*[:=]\s*[\"']?" + _SECRET_NOT_CODE
    + r"(?=[^\s\"']{0,15}\d)(?=[^\s\"']{0,15}[!@#%&*+=?/~])"
    r"[A-Za-z0-9!@#%&*+=?/~._-]{4,15}(?=[\"'\s,;}\]]|$))"
    # A complete .pgpass record: host:port:database:user:password. Escaped colons are field data.
    r"|(?m:^[ \t]*(?:\\[^\r\n]|[^:\\\s#]){1,256}:(?:\*|[0-9]{1,5}):"
    r"(?:\\[^\r\n]|[^:\\\s]){1,256}:(?:\\[^\r\n]|[^:\\\s]){1,256}:"
    r"(?:\\[^\r\n]|[^:\\\r\n]){1,1024}\r?$)"
)

_SECRET_LITERALS = (
    "-----BEGIN ", "AKIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "xox", "sk-", "eyJ", "AIza", "_live_",
    "ASIA", "ya29.", "1//0", "hf_", "npm_", "pypi-AgE", "SG.", "glpat-", "dckr_pat_",
    "xapp-", "hooks.slack.com", "/api/webhooks/", "_test_", "whsec_", "dop_v1_", "shp",
    "sq0", "SK", ":AA", "Key=", "sig=", "://", "sshpass", "curl", "TOKEN", "ACCESS_KEY", "key-",
    "redis-cli", "machine ", "login ", "password ",
)
# The one alternative that has no literal: a ``.pgpass`` record ``host:port:database:user:password`` at the start of a
# line. A bare ":" used to stand for it, which every timestamp satisfies, so no log was ever ruled out. This hint is the
# record's first three fields and their colons (a superset of the full pattern): an ordinary log line has a space where
# the third field must end, so it does not match and the two long patterns are skipped.
_PGPASS_HINT_RE = re.compile(
    r"(?m:^[ \t]*(?:\\[^\r\n]|[^:\\\s#]){1,256}:(?:\*|[0-9]{1,5}):(?:\\[^\r\n]|[^:\\\s]){1,256}:)"
)
_SECRET_FOLDED_LITERALS = (
    "password", "passwd", "secret", "api_key", "api-key", "apikey", "access_token",
    "access-token", "accesstoken", "auth_token", "auth-token", "authtoken", "bearer",
    "token", "private", "signing", "basic",
    "dbpass", "db_pass", "db-pass", "mysqlpwd", "mysql_pwd", "mysql-pwd",
    "pgpassword", "rediscliauth", "rediscli_auth", "rediscli-auth",
    "redis-cli", "machine ", "login ",
)
_SECRET_LITERALS_CASEFOLDED = tuple(lit.lower() for lit in _SECRET_LITERALS)

def _secret_scan(text: str) -> bool:
    if text.isascii() and not any(lit in text for lit in _SECRET_LITERALS):
        folded = text.lower()
        if not any(lit in folded for lit in _SECRET_FOLDED_LITERALS) and _PGPASS_HINT_RE.search(text) is None:
            return False
    return _SECRETS_RE.search(text) is not None or _SECRETS_EXTRA_RE.search(text) is not None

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
