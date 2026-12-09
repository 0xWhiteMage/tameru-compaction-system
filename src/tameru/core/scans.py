"""Outcome and stream-break scans — strangler S9b relocation.

Byte-identical move from compress_context: outcome-worthiness detection
(failure/credential/state scans of tool output) and the stream-break
heuristics that decide where long heterogeneous logs fragment.
"""
from __future__ import annotations

import unicodedata
import re
from typing import Any, cast

from ..error_lines import _OUTCOME_ERR_NEAR_RE, _outcome_is_error_line
from ..formats.families_system import _env_is_sensitive, _env_match
from ..foundation.content_cache import CACHE as _CONTENT, _MEMO_MAX_CHARS, _MISS
from ..foundation.scan_cache import _RX_LINE_CAP
from ..foundation.text import _DIGITS_RE
from ..trust.secrets import (
    _SECRET_FOLDED_LITERALS,
    _SECRET_LITERALS,
    _SECRET_LITERALS_CASEFOLDED,
)
from ..trust.trust_lines import _is_trust_risk_line
from .classify import _is_progress_bar, _is_sink_noise
from .fingerprints import _FACT_PROTECT_FP_MAX, _lines_digest_key, _log_fingerprint



def _template_long_enough(line: str) -> bool:
    """A line is worth collapsing only if its digit-masked form is >12 chars.

    Measured on the digit mask, not on the E10 template (``<ts> info ok`` is
    short only because its timestamp became one token).
    """
    return len(_DIGITS_RE.sub("#", " ".join(line[:_RX_LINE_CAP].lower().split()))) > 12
_STREAM_BREAK_MIN_LINES = 30
_STREAM_BREAK_MAX_RARE = 2
def _stream_break_lines_scan(lines: list[str]) -> tuple[tuple[int, str, str, str], ...]:
    """Floor extras: the break lines of a largely-templated stream.

    A command dump is mostly repeats — same row shape, same heartbeat, same
    record template — plus a few lines that break the pattern, and the breaks
    are the evidence a scored selection cannot recognise:

    - a trailing status/footer line: the last non-blank line whose template is
      rare (``_FACT_PROTECT_FP_MAX``, the same bound as a fact). ``Processed a
      total of N messages``, ``SMART Health Status: OK``, a table header
      repeated at the end — a bare summary with no error keyword and no
      ``key: value`` shape, so neither error anchoring nor S5 sees it. A last
      line that CONTINUES the dominant template (the stream cut mid-run) is
      not a footer and is not flagged.
    - the unique-template rows (at most ``_STREAM_BREAK_MAX_RARE``) in an
      otherwise uniform run: anomalous records a block score treats as
      ordinary — a RUNNING/``<defunct>`` process among sleeping workers, a
      100%-full mount, a red index row. More than two uniques means the text
      is heterogeneous, not uniform-plus-anomalies.

    Returns ``(index, key, value, line)`` in the fact-line shape so the
    selection floor restores a dropped break line the same way; key and value
    are the line itself, so it ranks as query-relevant only when the whole
    line literally occurs in the query.

    Break lines feed ONLY the selection floor — never the stage restores — so
    one can be re-added only while it sits in the final ``lines`` (``f[3] in
    line_set``): a line an earlier stage deleted (a credentials strip, a
    folded marker) is absent from ``lines`` and stays gone — the floor fixes
    selection losses, never safety deletions. Worthiness guards: the break
    line must be substantive (``_template_long_enough``), not injection-shaped
    (trust-risk) and not ``_is_sink_noise`` filler, and it must not look like
    credential material — a secret-bearing tail is stripped evidence, not a
    status footer. The credential check uses the ``_secret_scan`` literal
    prefilter and the env-dump key/value test only: the once-per-call
    ``_SECRETS_RE`` budget leaves no room for per-line regexes, and a literal
    without a regex match merely under-protects, never over-restores.
    """
    nb_count = sum(1 for ln in lines if ln.strip())
    if nb_count < _STREAM_BREAK_MIN_LINES:
        return ()
    nb_i: list[int] = []
    fps: list[str | None] = []
    counts: dict[str, int] = {}
    # ``cand_uniq`` tracks the running unique candidates — non-templated lines plus
    # fingerprints seen exactly once so far. Each remaining line can move it by at
    # most one, so once ``cand_uniq - remaining`` exceeds a tenth of the non-blank
    # count the text provably fails the 90%-repeated test below and the scan exits
    # before building full-size per-line tables on a heterogeneous stream.
    cand_uniq = 0
    for i, ln in enumerate(lines):
        if not ln.strip():
            continue
        nb_i.append(i)
        fp = _log_fingerprint(ln)
        fps.append(fp)
        if fp is None:
            cand_uniq += 1
        else:
            c = counts.get(fp, 0)
            counts[fp] = c + 1
            if c == 0:
                cand_uniq += 1
            elif c == 1:
                cand_uniq -= 1
        if (cand_uniq - (nb_count - len(nb_i))) * 10 > nb_count:
            return ()
    repeated = sum(1 for fp in fps if fp is not None and counts[fp] >= 2)
    if repeated * 10 < nb_count * 9:
        return ()

    def _worthy(ln: str) -> bool:
        # A break line must carry enough distinctive content to be evidence —
        # a tiny stub ("shortline1", "#") is noise, not a status footer or an
        # anomalous record — and injection-shaped or boilerplate lines never
        # qualify.
        if not _template_long_enough(ln):
            return False
        if _is_trust_risk_line(ln) or _is_sink_noise(ln):
            return False
        probe = ln if ln.isascii() else unicodedata.normalize("NFKC", ln)
        if any(lit in probe for lit in _SECRET_LITERALS):
            return False
        if any(lit in probe.lower() for lit in _SECRET_FOLDED_LITERALS):
            return False
        em = _env_match(probe)
        return em is None or not _env_is_sensitive(em.group(1), em.group(2))

    out: list[tuple[int, str, str, str]] = []
    i_last = nb_i[-1]
    last = lines[i_last]
    fp_last = fps[-1]
    if (
        fp_last is not None
        and counts.get(fp_last, 0) <= _FACT_PROTECT_FP_MAX
        and _worthy(last)
    ):
        out.append((i_last, last, last, last))
    rare = [
        (i, lines[i])
        for i, fp in zip(nb_i, fps)
        if fp is not None and counts[fp] == 1
    ]
    if 1 <= len(rare) <= _STREAM_BREAK_MAX_RARE:
        seen = {ln for _i, _k, _v, ln in out}
        out.extend(
            (i, ln, ln, ln) for i, ln in rare if ln not in seen and _worthy(ln)
        )
    return tuple(sorted(out))
_OUTCOME_MAX_LINES = 12
_OUTCOME_SECTION_BODY_MAX = 6
_OUTCOME_FAIL_MAX = 6
_OUTCOME_LONE_KV_MAX = 3
_OUTCOME_SUMMARY_RE = re.compile(
    r"^\s*(?:"
    r"Successfully\s+\w+.*"
    r"|\d[\d,]*\s+(?:scenario|test|check|migration|example|step|spec|assertion)s?\b.*"
    r"\b(?:passed|failed|skipped|undefined|pending|error)\b.*"
    r"|\d[\d,]*\s+requests?\s+in\s+[\d.]+\s*[smh]\b.*"
    r"|Socket errors:.*"
    r"|Verify return code:.*"
    r"|Processed a total of \d.*"
    r"|(?:Stopped|Started|Stopping|Starting)\b.*\b(?:service|daemon|unit|target|scope|slice)\b.*"
    r"|The\s+[\w -]{2,60}\s+was\s+\w+ed\b.*"
    r"|.*\bpromiscuous mode\b.*"
    r"|\w[\w-]*\s+done\b.*"
    r")\s*$",
    re.IGNORECASE,
)
_OUTCOME_PROMPT_RE = re.compile(r"^\s*([A-Za-z_][\w.-]{1,24})[>$#]\s+\S")
_OUTCOME_SECTION_RE = re.compile(r"^\s*(?:[\w.-]+\[\d+\]|(?:Event|Record|Entry|Item|Block|Frame|Packet)\s+#?\d+)\s*:\s*$")
_OUTCOME_KV_RE = re.compile(r"^\s*[a-z][\w.-]{1,39}[:=]\S{1,80}\s*$")
_OUTCOME_LONE_KV_RE = re.compile(r"^\s*\S[^:=>]{1,40}\s*(?::|=|->)\s*\S{1,80}\s*$")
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
_OUTCOME_BAR_RE = re.compile(r"^\s*[─-╿▀-▟═]{8,}")
_OUTCOME_LONE_KV_COMMENT_RE = re.compile(r"^\s*#\s*\S[^:=]{1,30}:\s*\S{1,80}\s*$")
_OUTCOME_STATEKV_RE = re.compile(
    r"^\s*[A-Z][\w .-]{1,30}:\s*(?:down|dead|decommission\w*|failed?|error\w*|"
    r"unhealthy|offline|corrupt\w*|fault\w*|stale|lost|broken|partiallyfailed)\b",
    re.IGNORECASE,
)
_OUTCOME_STANZA_OPENER_RE = re.compile(r"^\s*(?:Name|Node|Address|Service|Device|Brick|Member|Peer)\s*:\s*\S")
_OUTCOME_STANZA_FIELD_RE = re.compile(r"^\s*\w[\w .-]{1,30}:")
_OUTCOME_DATAROW_RE = re.compile(
    r"(?:\$\d|\d+/(?:tcp|udp|sctp)\b|0(?:\.0+)?\s*(?:[KMG]i?bits|pkts|pps)\b"
    r"|\b(?:down|dead|decommission\w*|failed?|error\w*|unhealthy|offline|weak|"
    r"vulnerab\w*|insecure|non-?complian\w*)\b)",
    re.IGNORECASE,
)
_OUTCOME_EVIDROW_RE = re.compile(
    r"^\s*\d+\.\|--"
    r"|^\s*[UD]N\s+\d"
    r"|\d+(?:\.\d+)?%"
    r"|\b\d+(?:\.\d+)?\s?[KMGTPE]i?B\b"
    r"|\|\s*\S.*\|"
    r"|\b(?:disk|part|lvm|rom)\b"
    r"|\b[ds]ports?:\d"
    r"|(?-i:\b(?:ACCEPT|DROP|REJECT|DNAT|SNAT|MASQUERADE)\b)"
    r"|^\d+:\d{2}\.\d\s"
    r"|\(\d+ rows?\)"
    r"|-(?:pci|isa|acpi|virt)-\d"
    r"|\bidle\b",
    re.IGNORECASE,
)
_OUTCOME_BORDER_RE = re.compile(r"^\s*(?:[─═━_]{8,}|(?:\+-+)+\+?)\s*$")
_OUTCOME_ROWSFOOT_RE = re.compile(r"^\s*\(\d+ rows?\)\s*$", re.IGNORECASE)
_OUTCOME_TOTAL_RE = re.compile(r"(?:total|overall|合计|汇总|小计|总计)", re.IGNORECASE)
_OUTCOME_TABLE_HEADS = frozenset(
    "state proto recv-q send-q local peer pid user %cpu %mem vsz rss tty stat start time "
    "command name device filesystem size used avail use% mounted iface mtu rx-ok tx-ok "
    "chain target prot pkts bytes source destination flags options address port".split()
)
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
def _outcome_lines_scan(lines: list[str]) -> tuple[tuple[int, str, str, str], ...]:
    """The outcome/landmark candidates of ``lines`` — at most one small set per
    class so the floor's line budget is not spent on a single shape. Returns the
    fact-line ``(index, key, value, line)`` shape; key/value are the line itself.
    """
    nb_i = [i for i, ln in enumerate(lines) if ln.strip()]
    if len(nb_i) < 10:
        return ()
    # Perf: the failure-context probe runs once per line — err_near needs the
    # whole map before the main loop, which then reuses is_err instead of
    # re-running the same four patterns on every line.
    is_err = [False] * len(lines)
    for i in nb_i:
        is_err[i] = _outcome_is_error_line(lines[i])
    err_near = [False] * len(lines)
    for i in nb_i:
        if is_err[i]:
            for j in range(max(0, i - 2), min(len(lines), i + 3)):
                err_near[j] = True
    summaries: dict[str, tuple[int, str]] = {}
    summary_counts: dict[str, int] = {}
    prompts: dict[str, tuple[int, str]] = {}
    prompt_counts: dict[str, int] = {}
    section_hits: list[tuple[int, str]] = []
    tables: list[tuple[int, str]] = []
    kvs: list[tuple[int, str]] = []
    fail_lines: list[tuple[int, str, str]] = []
    lone_kvs: list[tuple[int, str]] = []
    state_kvs: list[tuple[int, str]] = []
    datarows: list[tuple[int, str]] = []
    borders: list[tuple[int, str]] = []
    for pos, i in enumerate(nb_i):
        ln = lines[i]
        if is_err[i]:
            fp = _log_fingerprint(ln) or ln
            fail_lines.append((i, ln, fp))
            continue
        if _OUTCOME_SUMMARY_RE.match(ln):
            # Repeated progress lines ("Successfully applied N migrations"
            # every step) are a status stream, not an outcome — counted per
            # shape below and dropped; only a shape seen once or twice reports
            # an outcome ("Successfully validated 798 migrations").
            sfp = _log_fingerprint(ln) or ln
            summaries[sfp] = (i, ln)
            summary_counts[sfp] = summary_counts.get(sfp, 0) + 1
            if len(summaries) > 4:
                summaries.pop(next(iter(summaries)))
            continue
        pm = _OUTCOME_PROMPT_RE.match(ln)
        if pm:
            # Prompts dedupe on the COMMAND shape (the part after the prompt
            # marker, digit-bearing tokens masked), so twenty ".stats()" calls
            # are one template and the single ".find()" / "exit" stand out.
            cfp = re.sub(r"\w*\d\w*", "#", ln[pm.end(1):])
            prompts[cfp] = (i, ln)
            prompt_counts[cfp] = prompt_counts.get(cfp, 0) + 1
            continue
        if _OUTCOME_SECTION_RE.match(ln):
            section_hits.append((i, ln))
            continue
        if len(tables) < 2:
            first = ln.strip().split(None, 1)[0].lower().rstrip(":")
            if first in _OUTCOME_TABLE_HEADS and len(ln.split()) >= 3:
                nxt = next((lines[j] for j in nb_i[pos + 1:pos + 3] if j > i), "")
                if len(nxt.split()) >= 3:
                    tables.append((i, ln))
                    continue
        if len(kvs) < 2 and err_near[i] and _OUTCOME_KV_RE.match(ln):
            kvs.append((i, ln))
            continue
        if _OUTCOME_STATEKV_RE.match(ln):
            state_kvs.append((i, ln))
            continue
        if (
            (len(ln.split()) >= 3 or ln.count("|") >= 2 or _OUTCOME_ROWSFOOT_RE.match(ln))
            and not _OUTCOME_BAR_RE.match(ln)
            and (
                _OUTCOME_DATAROW_RE.search(ln)
                or _OUTCOME_ROWSFOOT_RE.match(ln)
                or (any(ch.isdigit() for ch in ln) and _OUTCOME_EVIDROW_RE.search(ln))
            )
        ):
            datarows.append((i, ln))
            continue
        if len(borders) < 3 and _OUTCOME_BORDER_RE.match(ln):
            prev = next((lines[j] for j in reversed(nb_i[:pos])), "")
            nxt = next((lines[j] for j in nb_i[pos + 1:pos + 2]), "")
            # A border earns protection beside a total/summary (the classic
            # score table) or beside a pipe-table row ("+---+" framing the
            # "| peer | id |" grid is the table's landmark edge).
            if (
                _OUTCOME_TOTAL_RE.search(prev) or _OUTCOME_TOTAL_RE.search(nxt)
                or _OUTCOME_SUMMARY_RE.match(prev.strip()) or _OUTCOME_SUMMARY_RE.match(nxt.strip())
                or prev.lstrip().startswith("|") or nxt.lstrip().startswith("|")
            ):
                borders.append((i, ln))
                continue
        if len(lone_kvs) < _OUTCOME_LONE_KV_MAX and (
            _OUTCOME_LONE_KV_RE.match(ln) or _OUTCOME_LONE_KV_COMMENT_RE.match(ln)
        ):
            lone_kvs.append((i, ln))
            continue
    # Rare commands first (the one ".find()" or "exit" among routine ".stats()"
    # calls is the evidence), then the latest of each — the tail is where the
    # session outcome lives.
    prompt_list = [
        v for _cfp, v in sorted(
            prompts.items(), key=lambda kv: (prompt_counts[kv[0]], -kv[1][0])
        )[:3]
    ]
    summary_list = [
        v for fp, v in summaries.items() if summary_counts[fp] <= 2
    ]
    if len(nb_i) and lone_kvs:
        def _kv_delim(ln: str) -> str:
            if _OUTCOME_LONE_KV_COMMENT_RE.match(ln):
                return "#"
            if "->" in ln:
                return "->"
            if "=" in ln:
                return "="
            return ":"

        shares = {"#": 0, "->": 0, "=": 0, ":": 0}
        kv_like = 0
        for i in nb_i:
            ln = lines[i]
            if _OUTCOME_LONE_KV_RE.match(ln) or _OUTCOME_LONE_KV_COMMENT_RE.match(ln):
                kv_like += 1
                shares[_kv_delim(ln)] += 1
        if kv_like / len(nb_i) > 0.30:
            # In a kv-dense stream a singleton matching the dominant delimiter
            # is just another field; a minority-delimiter or comment line still
            # reads as a landmark ("queue_depth=388" amid "key: value" fields).
            dom = max(shares.values())
            lone_kvs = [
                t for t in lone_kvs
                if _kv_delim(t[1]) == "#" or shares[_kv_delim(t[1])] * 2 <= dom
            ]
    # Failure exemplars rank by template rarity — a one-off failure ("invalid
    # user admin" amid routine "for root" rejects) is the evidence. Each
    # surviving template keeps its first and last occurrence: the exemplar
    # plus the most recent instance, which is where buried gold lands.
    fails: list[tuple[int, str]] = []
    if fail_lines:
        fpc: dict[str, int] = {}
        first_per: dict[str, tuple[int, str]] = {}
        last_per: dict[str, tuple[int, str]] = {}
        for i, ln, fp in fail_lines:
            fpc[fp] = fpc.get(fp, 0) + 1
            first_per.setdefault(fp, (i, ln))
            last_per[fp] = (i, ln)
        have: set[int] = set()
        for fp in sorted(first_per, key=lambda f: (fpc[f], -first_per[f][0]))[:_OUTCOME_FAIL_MAX]:
            for cand in (first_per[fp], last_per[fp]):
                if cand[0] not in have and len(fails) < _OUTCOME_FAIL_MAX + 2:
                    fails.append(cand)
                    have.add(cand[0])
    # The line immediately before a failure line is the step whose check
    # produced it ("Then the payment is captured" above "Assertion Failed:") —
    # failure context a score cannot see, protected like the failure itself.
    # A context line whose template IS the stream (more than half the input)
    # is a coincidental neighbour — the failing step a repeated but minority
    # template (a LISTEN row in a socket table) still reads as context.
    errctx: list[tuple[int, str]] = []
    if fails:
        fp_counts: dict[str, int] = {}
        for i in nb_i:
            cfp = _log_fingerprint(lines[i]) or lines[i]
            fp_counts[cfp] = fp_counts.get(cfp, 0) + 1
        for i, _ln in fails:
            j = i - 1
            while j >= 0 and not lines[j].strip():
                j -= 1
            if (
                j >= 0 and not is_err[j] and not _is_progress_bar(lines[j])
                and not _OUTCOME_BAR_RE.match(lines[j])
                and fp_counts.get(_log_fingerprint(lines[j]) or lines[j], 0) * 2 <= len(nb_i)
            ):
                errctx.append((j, lines[j]))
                # The failing step's record may be a stanza whose head sits
                # above contiguous indented fields ("peer: HASH" over
                # "  allowed ips:", "  transfer:"): the field row right before
                # the failure is only the stanza's last line — walk back over
                # the indent to the unindented opener, the record's landmark.
                k = j
                while k >= 0 and lines[k][:1].isspace() and lines[k].strip():
                    k -= 1
                if (
                    k >= 0 and k != j and lines[k].strip() and not is_err[k]
                    and _OUTCOME_LONE_KV_RE.match(lines[k])
                    and fp_counts.get(_log_fingerprint(lines[k]) or lines[k], 0) * 2 <= len(nb_i)
                ):
                    errctx.append((k, lines[k]))
            if len(errctx) >= 4:
                break
    # A state-valued kv field ("State: DECOMMISSIONED") belongs to a stanza
    # whose head ("Name: 10.3.1.8:7868") is the record's landmark — walk back
    # through the contiguous non-indented field block and take the LAST head
    # opener (secondary fields like "Hostname:" are skipped by the opener RE).
    stanza_openers: list[tuple[int, str]] = []
    for i, _ln in state_kvs[:2]:
        head = None
        for j in range(i - 1, max(-1, i - 9), -1):
            pj = lines[j]
            if not pj.strip() or pj[:1].isspace() or not _OUTCOME_STANZA_FIELD_RE.match(pj):
                break
            if _OUTCOME_STANZA_OPENER_RE.match(pj):
                head = (j, pj)
                break
        if head is not None:
            stanza_openers.append(head)
    # The last columned line of the input is the report's final record — the
    # tail position is where the outcome lands ("Live datanodes (923):" lists
    # end on their last entry). A last line whose template IS the stream
    # (uniform access logs) is just another request — the structural fold's
    # [last] marker already carries it.
    tail_row: list[tuple[int, str]] = []
    if nb_i:
        lt = lines[nb_i[-1]]
        fp = _log_fingerprint(lt) or lt
        if (
            (len(lt.split()) >= 3 or _OUTCOME_ROWSFOOT_RE.match(lt))
            and (not _is_progress_bar(lt) or _OUTCOME_EVIDROW_RE.search(lt))
            and not _OUTCOME_BAR_RE.match(lt)
            and sum(1 for i in nb_i if (_log_fingerprint(lines[i]) or lines[i]) == fp) * 2 <= len(nb_i)
        ):
            tail_row.append((nb_i[-1], lt))
    # The last datarow of each contiguous run is the run's terminal record —
    # the destination hop a traceroute ended on, the device above the SMART
    # report, the queue row above "not_found". When the run ends at a failure
    # that terminal row is the evidence the failure was about; runs broken by
    # unrelated lines don't earn it (err_near bounds it to ~one per failure).
    terminal_rows: list[tuple[int, str]] = []
    for k, (i, ln) in enumerate(datarows):
        nxt = datarows[k + 1][0] if k + 1 < len(datarows) else len(lines) + 1  # type: ignore[assignment]
        if nxt - i > 1 and err_near[i]:  # type: ignore[operator]
            terminal_rows.append((i, ln))
    # Datarows rank error-neighbouring rows first — the row the error happened
    # on is the evidence, and it PRECEDES the error line (the device above the
    # SMART report, the port above the warning); at equal distance the row
    # before wins over the row after, which belongs to the next section.
    err_idx = [i for i in nb_i if is_err[i]]

    def _errdist(i: int) -> tuple[int, int]:
        if not err_idx:
            return (10**9, 0)
        e = min(err_idx, key=lambda x: abs(x - i))
        return (abs(i - e), 0 if i < e else 1)

    datarows = sorted(
        datarows, key=lambda t: (not err_near[t[0]], _errdist(t[0]), -t[0])
    )[:2] + terminal_rows
    # Numbered records ("Event[90]:" + indented body) repeat by the dozen, so
    # positional caps pick the wrong ones. A record earns protection from its
    # content: a body carrying an error/status evidence line, or the outcome
    # line itself — and the last record always earns it (the tail is where the
    # final state lives). Inside a kept record only the evidence lines are
    # protected — error/status values, summary lines, and description content
    # indented deeper than the boilerplate fields — never the field rows.
    def _section_record(i: int) -> list[tuple[int, str]]:
        rec: list[tuple[int, str]] = []
        for j in range(i + 1, len(lines)):
            ln = lines[j]
            if _OUTCOME_SECTION_RE.match(ln) or (ln.strip() and not ln[:1].isspace()):
                break
            if ln.strip():
                rec.append((j, ln))
        return rec

    ranked_sections: list[tuple[int, str]] = []
    section_body: list[tuple[int, str]] = []
    recs = [(i, ln, _section_record(i)) for i, ln in section_hits]

    def _record_evidence(rec: list[tuple[int, str]]) -> list[tuple[int, str]]:
        ind = min((len(ln) - len(ln.lstrip()) for _j, ln in rec), default=0)
        return [
            (j, ln) for j, ln in rec
            if _OUTCOME_ERR_NEAR_RE.search(ln)
            or _OUTCOME_SUMMARY_RE.match(ln)
            or len(ln) - len(ln.lstrip()) > ind
        ][:_OUTCOME_SECTION_BODY_MAX]

    err_sections = [(i, ln, rec) for i, ln, rec in recs
                    if any(_OUTCOME_ERR_NEAR_RE.search(b) for _j, b in rec)]
    for i, ln, rec in err_sections[:2]:
        ranked_sections.append((i, ln))
        section_body.extend(_record_evidence(rec))
    if recs and (not ranked_sections or ranked_sections[-1][0] != recs[-1][0]):
        i, ln, rec = recs[-1]
        if len(ranked_sections) < 3:
            ranked_sections.append((i, ln))
            section_body.extend(_record_evidence(rec))

    out = []
    seen = set()
    shorts = (
        {ln for _i, ln in ranked_sections}
        | {ln for _i, ln in tables}
        | {ln for _i, ln in section_body}
        | {ln for _i, ln in fails}
        | {ln for _i, ln in lone_kvs}
        | {ln for _i, ln in borders}
        | {ln for _i, ln in datarows}
        | {ln for _i, ln in tail_row}
        | {ln for _i, ln in errctx}
    )
    merged = (
        summary_list + prompt_list + ranked_sections + tables + kvs
        + section_body + fails + lone_kvs + errctx
        + state_kvs[:3] + stanza_openers + datarows + borders + tail_row
    )
    for i, ln in sorted(merged):
        if ln not in seen and _outcome_worthy(ln, allow_short=ln in shorts):
            out.append((i, ln, ln, ln))
            seen.add(ln)
        if len(out) >= _OUTCOME_MAX_LINES:
            break
    return tuple(out)
_TEST_FILE_NOISE_RE = re.compile(
    r"ExperimentalWarning|Use `node --trace-warnings|^\s*[✓✔]\s"
)

def _stream_break_lines(lines: list[str], n_chars: int) -> tuple[tuple[int, str, str, str], ...]:
    """``_stream_break_lines_scan`` over the caller's pre-split, newline-normalised
    lines (memoised like ``_fact_summary_lines`` — the impl shares its
    ``protected_source`` split with the fact pass rather than paying a second
    line-objects copy at 1M). Texts over the memo cap skip the cache rather than
    pay a second fingerprint pass on a repeat call."""
    if n_chars <= _MEMO_MAX_CHARS:
        key = _lines_digest_key(lines, "stream_break_lines")
        hit = _CONTENT.get(key)
        if hit is _MISS:
            hit = _stream_break_lines_scan(lines)
            _CONTENT.set(key, hit)
        return cast("tuple[tuple[int, str, str, str], ...]", hit)
    return _stream_break_lines_scan(lines)

def _outcome_lines(lines: list[str], n_chars: int) -> tuple[tuple[int, str, str, str], ...]:
    """Memoised ``_outcome_lines_scan`` over the shared ``protected_source``
    split — same cache contract as ``_stream_break_lines``."""
    if n_chars <= _MEMO_MAX_CHARS:
        key = _lines_digest_key(lines, "outcome_lines")
        hit = _CONTENT.get(key)
        if hit is _MISS:
            hit = _outcome_lines_scan(lines)
            _CONTENT.set(key, hit)
        return cast("tuple[tuple[int, str, str, str], ...]", hit)
    return _outcome_lines_scan(lines)
