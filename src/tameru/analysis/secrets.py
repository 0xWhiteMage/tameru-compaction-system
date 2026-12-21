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
import bisect
import re
import unicodedata

from .directives import (
    _SECRET_LITERALS as _SECRET_LITERALS,
    _SECRET_LITERALS_CASEFOLDED as _SECRET_LITERALS_CASEFOLDED,
    _env_is_sensitive as _env_is_sensitive,
    _env_match as _env_match,
)

# PEM/PGP armor is scanned by a small linear state machine, not a regex:
# the old bounded ``{0,200}`` body repeat and per-line caps could leave
# the END footer and tail of an oversized block outside the match, and
# the footerless path could swallow diagnostic lines that merely look
# like armor. ``_pem_block_spans`` walks BEGIN -> armor lines -> optional
# END footer in one pass; a proven block (footer present) redacts
# end-to-end at any size, while a footerless block keeps only the lines
# up to the LAST base64 payload line — trailing armor-shaped headers
# (``Version:``, ``Comment:``) after it are diagnostics, not key
# material, and stay outside the span. An armor metadata header never
# terminates the scan on length, and an unrecognized line triggers a
# lookup in footer positions computed once for the whole text: a footer
# proves the block, so the span runs through it; without one the strict
# footerless rule applies.
# Separators are real CRLF/LF or the literal ``\n`` / ``\r\n`` escapes
# found in JSON-encoded text.
_PEM_BEGIN_SRC = r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----"
_PEM_END_SRC = r"-----END ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----"
_PEM_SEP_SRC = r"\\r\\n|\\n|\r\n|\n"
_PEM_BEGIN_RE = re.compile(_PEM_BEGIN_SRC)
_PEM_END_RE = re.compile(_PEM_END_SRC)
_PEM_SEP_RE = re.compile(_PEM_SEP_SRC)
# A footer on its own armor line: separator + END dashes. Used to scan
# forward past an unrecognized line — a matching footer proves the
# block continues, so the whole span through it redacts.
_PEM_FOOTER_RE = re.compile(r"(?:" + _PEM_SEP_SRC + r")" + _PEM_END_SRC)
_PEM_HEAD_RE = re.compile(
    r"[ \t]*(?:Proc-Type|DEK-Info|Version|Comment|Charset|Hash"
    r"|MessageID):[^\r\n\\]*")
_PEM_PAYLOAD_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
_PEM_BEGIN_LITERAL = "-----BEGIN "


def _pem_line_kind(text: str, pos: int) -> tuple[str, int]:
    """Classify the armor line starting at ``pos`` (just past a
    separator); ``end`` is the offset of the next separator or
    end-of-text. ``other`` lines are not armor; the caller decides
    whether a later END footer still proves the block."""
    m = _PEM_END_RE.match(text, pos)
    if m is not None:
        return "end", m.end()
    i = pos
    while i < len(text) and text[i] in " \t":
        i += 1
    if i < len(text) and text[i] != "-":
        j = i
        while j < len(text) and text[j] in _PEM_PAYLOAD_CHARS:
            j += 1
        if j > i:
            k = j
            while k < len(text) and text[k] in " \t":
                k += 1
            if k >= len(text) or _PEM_SEP_RE.match(text, k) is not None:
                return "payload", k
    m = _PEM_HEAD_RE.match(text, pos)
    if m is not None:
        k = m.end()
        if k >= len(text) or _PEM_SEP_RE.match(text, k) is not None:
            return "head", k
    if i >= len(text) or _PEM_SEP_RE.match(text, i) is not None:
        return "blank", i
    return "other", pos


def _pem_block_spans(text: str) -> list[tuple[int, int]]:
    """``[start, end)`` spans of PEM/PGP private-key armor blocks.

    A block runs from ``-----BEGIN ... PRIVATE KEY-----`` through the
    matching ``-----END`` footer when one follows the armor lines, else
    through the last armor payload line only.
    """
    spans: list[tuple[int, int]] = []
    pos = 0
    if _PEM_BEGIN_LITERAL not in text:
        return spans
    # END-footer proof positions and BEGIN positions for the whole text,
    # computed once: rescanning the remaining tail per malformed BEGIN made
    # footerless input carrying many BEGINs quadratic. A footer only proves
    # a block when its armor label matches the BEGIN's and no other BEGIN
    # stands between them — a footer past the next BEGIN belongs to that
    # block, not this one.
    footer_starts: list[int] = []
    footer_ends: list[int] = []
    footer_labels: list[str] = []
    for footer in _PEM_FOOTER_RE.finditer(text):
        footer_starts.append(footer.start())
        footer_ends.append(footer.end())
        footer_labels.append(footer.group(1))
    begin_starts: list[int] = [m.start() for m in _PEM_BEGIN_RE.finditer(text)]
    # Payload line ends for the whole text, computed once: when no footer
    # proves a block, the footerless span still ends at the LAST payload
    # line — which may sit after an unrecognized armor line — so the
    # per-block lookup bisects this list instead of rescanning the tail.
    payload_ends: list[int] = []
    scan = 0
    while True:
        sep = _PEM_SEP_RE.search(text, scan)
        if sep is None:
            break
        kind, end = _pem_line_kind(text, sep.end())
        if kind == "payload":
            payload_ends.append(end)
        if end > sep.end():
            scan = end
        else:
            nxt = _PEM_SEP_RE.search(text, sep.end())
            if nxt is None:
                break
            scan = nxt.start()
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if begin is None:
            return spans
        cursor = begin.end()
        last_payload = None
        footer_end = None
        while True:
            sep = _PEM_SEP_RE.match(text, cursor)
            if sep is None:
                break
            kind, end = _pem_line_kind(text, sep.end())
            if kind == "end":
                footer_end = end
                break
            if kind == "other":
                if _PEM_BEGIN_RE.match(text, sep.end()) is not None:
                    break
                # An unrecognized line does not prove the block ended: the
                # first END footer at or after it that matches this block's
                # armor label — and sits before the next BEGIN — proves the
                # block and the span redacts through it.
                i = bisect.bisect_left(footer_starts, sep.end())
                j = bisect.bisect_left(begin_starts, sep.end())
                bound = begin_starts[j] if j < len(begin_starts) else len(text) + 1
                while i < len(footer_starts) and footer_starts[i] < bound:
                    if footer_labels[i] == begin.group(1):
                        footer_end = footer_ends[i]
                        break
                    i += 1
                if footer_end is not None:
                    break
                # No footer proves the block: it is footerless, but its
                # span still runs to the LAST payload line — payload after
                # this unrecognized line is key material too. The region
                # ends at the next BEGIN or the next END footer of any
                # label (a mismatched footer terminates armor without
                # proving the block, so it stays outside the span).
                k = bisect.bisect_left(begin_starts, sep.end())
                region = begin_starts[k] if k < len(begin_starts) else len(text) + 1
                f = bisect.bisect_left(footer_starts, sep.end())
                if f < len(footer_starts):
                    region = min(region, footer_starts[f])
                p = bisect.bisect_right(payload_ends, region)
                if p > 0 and payload_ends[p - 1] > begin.end():
                    last_payload = payload_ends[p - 1]
                break
            if kind == "payload":
                last_payload = end
            cursor = end
        if footer_end is not None:
            spans.append((begin.start(), footer_end))
            pos = footer_end
        elif last_payload is not None:
            spans.append((begin.start(), last_payload))
            pos = last_payload
        else:
            spans.append((begin.start(), begin.end()))
            pos = begin.end()


# Detection parity anchor: the BEGIN header alone still trips the secret
# screen (and gets span-redacted by ``redact_secrets_in``); the armor
# body is handled by ``_pem_block_spans``, not by this pattern.
_PEM_HEADER = r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
_SECRETS_RE = re.compile(
    _PEM_HEADER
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
    # An overlong header is redacted WHOLE in plain text: the bounded scan
    # below reaches at most ~2,048 chars in, so a sensitive pair deeper in
    # the header would survive — the whole line is the conservative collapse.
    # Inside a JSON string the header ends at the string's closing quote:
    # the first alternative stops there (``\\"`` escapes stay inside the
    # value) but only fires when a real record boundary follows — a comma
    # then a quoted member (key or array element) trailed by ``:`` ``,``
    # ``}`` or ``]``, or a direct ``}``/``]`` close — so sibling fields
    # survive while plain-text quote punctuation cannot fake the boundary.
    # The body consumes the post-colon whitespace itself: a separate
    # ``[ \t]*`` there overlaps it and makes padded plain-text headers
    # retry every split point. The bounded alternative must come last or
    # it would win and leave the tail (and its secrets) behind.
    r"|(?i:\b(?:set-cookie|cookie)[ \t]*:(?:[^\"\\\r\n]|\\[^\r\n]){2048,})"
    r"(?=\"(?:[ \t]*,[ \t]*\"[^\"\\]{0,512}\"[ \t]*[:,}\]]|[ \t]*[}\]]))"
    r"|(?i:\b(?:set-cookie|cookie)[ \t]*:[ \t]*[^\r\n]{2048,})"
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
