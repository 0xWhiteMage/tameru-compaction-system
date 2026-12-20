"""Canonical value-aware secret detection (C01b analysis kernel).

The one credential-detection primitive every protection path and every
downstream classifier shares: token shapes, key material headers, URI and
.env credentials, and keyword assignments whose VALUE is credential-shaped
(the anti-code lookaheads keep ``api_key=config.api_key`` and
``password: required`` out). Trust (C04) screens with it; evidence
classification (C07) consumes the same decision through the kernel edge so
a line can never be protected as a secret yet classified as fact — or
flagged as a credential the trust screen itself would pass.
"""
import re
import unicodedata

from .directives import (
    _SECRET_LITERALS as _SECRET_LITERALS,
    _SECRET_LITERALS_CASEFOLDED as _SECRET_LITERALS_CASEFOLDED,
    _env_is_sensitive as _env_is_sensitive,
    _env_match as _env_match,
)

# A PEM separator is a real CRLF/LF or the literal ``\n`` / ``\r\n`` escapes
# found inside JSON-encoded text. Body lines are restricted to real
# PEM/PGP armor content so the separator and body classes stay disjoint:
# every block position parses deterministically and the bounded scan
# stays linear (no ReDoS). Each body line must run to the next separator
# or end-of-text (the trailing lookahead), so a truncated header can
# never half-eat — or swallow whole lines of — diagnostic text that
# follows it.
_PEM_SEP = r"(?:\r\n|\n|\\r\\n|\\n)"
_PEM_ARMOR_HEAD = (
    r"[ \t]*(?:Proc-Type|DEK-Info|Version|Comment|Charset|Hash"
    r"|MessageID):"
)
_PEM_BODY_LINE = (
    # base64 / PGP checksum payload — never a leading "-" line, which
    # keeps ``-----END``/markdown rules outside the body classes. The cap
    # covers unwrapped single-line keys (CI env vars, k8s secrets): real
    # armor wraps at 64 chars, but an unwrapped 4096-bit RSA key runs to
    # ~3.2 KB of base64 on one line.
    r"(?![ \t]*-)[ \t]*[A-Za-z0-9+/=_-]{1,16384}[ \t]*"
    # PEM/PGP armor metadata header — free text to end-of-line.
    r"|" + _PEM_ARMOR_HEAD + r"[^\r\n\\]{0,200}"
    # whitespace-only armor separator — only when another armor line
    # (or the footer's leading dashes) follows, so trailing blank lines
    # before diagnostics are never pulled into the match.
    r"|[ \t]*(?=" + _PEM_SEP + r"(?:[ \t]*[A-Za-z0-9+/=_-]"
    r"|" + _PEM_ARMOR_HEAD + r"|-))"
)
_PEM_BLOCK = (
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:" + _PEM_SEP + r"(?:" + _PEM_BODY_LINE + r")"
    r"(?=" + _PEM_SEP + r"|$)){0,200}"
    r"(?:" + _PEM_SEP
    + r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)?"
)
_SECRETS_RE = re.compile(
    _PEM_BLOCK
    + r"|\bAKIA[0-9A-Z]{16}\b"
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
    r"(?![^\s\"']{0,256}[(\[{<$])(?!(?:[A-Za-z_]\w{0,63}\.){1,8}[A-Za-z_]\w{0,63}(?![^\s,)\]};]))"
    r"(?![a-z_](?=[a-z0-9_]{0,63}_)[a-z0-9_]{0,63}(?![^\s,)\]};]))"
    r"[^\s\"']{16,})"
    # 1.4.1 fix-all: the code exclusions above also let through unquoted
    # snake_case passphrases and dotted passwords. A whole-line ``.env`` /
    # shell assignment (``DB_PASSWORD=correct_horse_battery_staple``, no
    # spaces around ``=``) or a YAML ``key: value`` line still names one: the
    # value runs to the end of the line, past an optional ``#`` comment,
    # and does not end in ``,`` ``;`` ``)`` (a keyword argument on its own
    # line). YAML keeps the attribute-chain exclusion
    # (``api_key: pydantic.types.SecretStr`` is an annotation), and the key
    # may carry the decorations real YAML puts on it: ``- `` sequence
    # markers, quotes, whitespace before the colon.
    r"|(?im:^[ \t]*(?:export[ \t]+)?(?:[A-Za-z0-9_]+_)?"
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
    r"=(?![^\s\"']*[(\[{<$])[^\s\"']{15,}[^\s\"',;)](?:[ \t]+#.*)?[ \t]*\r?$)"
    r"|(?im:^[ \t]*(?:-[ \t]+)*(?:export[ \t]+)?[\"']?(?:[A-Za-z0-9_]+_)?"
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
    r"[\"']?[ \t]*:[ \t]+(?![^\s\"']*[(\[{<$])"
    r"(?!(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*(?:[ \t]+#.*)?[ \t]*$)"
    r"[^\s\"']{15,}[^\s\"',;)](?:[ \t]+#.*)?[ \t]*\r?$)"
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
    r"(?![^\s\"']{0,256}[(\[{<$])(?!(?:[A-Za-z_]\w{0,63}\.){1,8}[A-Za-z_]\w{0,63}(?![^\s,)\]};]))"
    r"(?![a-z_](?=[a-z0-9_]{0,63}_)[a-z0-9_]{0,63}(?![^\s,)\]};]))"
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
    r"[^\s/@]{4,128}(?=@[A-Za-z0-9._\[-])"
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
    # ``Cookie:`` / ``Set-Cookie:`` headers carrying a session-class credential.
    # The bounded greedy scan reaches the LAST sensitive ``name=value`` in the
    # header so every credential cookie is inside the match; benign cookies
    # (``theme=dark``) never satisfy the name list or the 16-char value floor.
    r"|(?i:\b(?:set-cookie|cookie)[ \t]*:[ \t]*[^\r\n]{0,2048}"
    r"\b(?:session|sessid|sessionid|session[_-]id|sid|token|auth|jwt|csrf"
    r"|connect\.sid|access[_-]?token|id[_-]?token|refresh[_-]?token)"
    r"[ \t]*=[ \t]*[^\s;,]{16,})"
)

# The one alternative that has no literal: a ``.pgpass`` record ``host:port:database:user:password`` at the start of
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
    "redis-cli", "machine ", "login ", "cookie",
)


def _secret_scan(text: str) -> bool:
    if text.isascii() and not any(lit in text for lit in _SECRET_LITERALS):
        folded = text.lower()
        if not any(lit in folded for lit in _SECRET_FOLDED_LITERALS) and _PGPASS_HINT_RE.search(text) is None:
            return False
    return _SECRETS_RE.search(text) is not None or _SECRETS_EXTRA_RE.search(text) is not None


def _secret_line_hit(text: str) -> bool:
    """The canonical credential decision for one raw line.

    The NFKC-normalised probe (the same bytes the trust screen judges), the
    value-aware ``_secret_scan``, then the env-assignment sensitivity test —
    the composition the engine's protection paths apply. A line is
    credential material exactly when the screen would treat it as such:
    keyword-shaped but valueless text (``private: false``, ``token: yes``)
    is NOT a hit, while bearer headers, provider live keys and real
    assignments are.
    """
    probe = text if text.isascii() else unicodedata.normalize("NFKC", text)
    if _secret_scan(probe):
        return True
    em = _env_match(probe)
    return em is not None and _env_is_sensitive(em.group(1), em.group(2))
