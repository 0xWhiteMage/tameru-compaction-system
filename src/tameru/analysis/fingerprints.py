"""Error-fingerprint extraction and diagnostic-line detection (C01b).

Single source for the error-fingerprint cone: the error-line recogniser, the
volatile-field fingerprinting, the memoised scan and the diagnostic/compiler
line regexes shared by reducers and the compaction pipeline. Moved out of
compress_context and agent_formats in S1b; both keep exact-surface shims.
"""
from __future__ import annotations

import re
from collections.abc import Callable

from ..foundation.content_cache import _MEMO_MAX_CHARS, _MEMO_MIN_CHARS, content_memo
from ..foundation.scan_cache import _RX_LINE_CAP as _RX_LINE_CAP, _scan_cached, _scan_line_cached
from ..foundation.text import _nfkc, _norm_newlines
from ..foundation.version import ENGINE_VERSION
from .mask import mask_template


_BRACKET_DENORM = str.maketrans(
    {"\uff3b": "[", "\uff3d": "]", "\u300a": "\u27ea", "\u300b": "\u27eb"}
)




_ERR_LEVEL_RE = re.compile(r"\b(?:ERROR|FATAL|CRITICAL|PANIC|FAIL(?:ED|URE)?)(?:_\w+)?\b")


_ERR_STRUCT_LEVEL_RE = re.compile(
    r"(?:^|[\s{,])\"?(?:level|lvl|severity|log\.level)\"?\s*[=:]\s*\"?(?:error|err|fatal|critical|crit|panic|emerg|alert)\b",
    re.IGNORECASE,
)


_ERR_BRACKET_LEVEL_RE = re.compile(r"\[(?:[A-Za-z_]+:)?(?:error|crit|alert|emerg)\]")


_ERR_EXC_RE = re.compile(r"^\s*(?:\w+\.)*\w*(?:Error|Exception):")


_ERR_PANIC_RE = re.compile(r"\bpanic:")


_ERR_TRACEBACK = "Traceback (most recent call last)"


_ERR_NEGATED_RE = re.compile(
    r"\b0\s+(?:errors?|failures?|failed|fatals?)\b"
    r"|\b(?:errors?|failures?|failed|fatals?|critical)(?:_\w+)?\s*[=:]\s*0(?!\w|\.\d)",
    re.IGNORECASE,
)


_COUNT_PREFIX_RE = re.compile(r"^\s*\[(?:\u00d7\d+|last)\]\s*")


_FINGERPRINT_CAP = 160


_ERROR_LINE_HINT_RE = re.compile(
    r"ERROR|FATAL|CRITICAL|PANIC|FAIL|Error:|Exception:|Traceback \(most recent call last\)|panic:|level|lvl|severity|Level|LEVEL|Severity|SEVERITY|error\]|crit\]|alert\]|emerg\]"
)


_STACK_FRAME_LINE_RE = re.compile(
    r"^[ \t]+at\s+\S[^\n]*?(?:\([^()\n]*:\d+(?::\d+)?\)|\bin\s+\S+:line\s+\d+|:\d+:\d+$)"
    r"|^#\d+\s+(?:\S+\(\d+\):|\{main\})"
)


DIAGNOSTIC_CODE_LINE_RE = re.compile(
    # The ``[\w./\\-]+`` alternatives open with a lookbehind so a match can
    # only start at the head of a run — without it every offset inside a long
    # dotted run rescans the run (quadratic on crafted input).
    r"(?<![\w./\\-])[\w./\\-]+\.\w{1,8}:\d+(?::\d+)?:\s*(?:fatal\s+)?(?:error|warning)\b"
    r"|(?<![\w./\\-])[\w./\\-]+\.\w{1,8}\(\d+(?:,\d+)?\):\s*(?:error|warning)\b"
    r"|\berror\[E\d{4}\]"
    r"|\b(?:error|warning)\s+(?:TS|CS|MSB|NU)\d{3,5}\b"
    r"|^\s*[ew]:\s+(?:file://)?\S+:\d+:\d+\s"
    r"|^E: (?:Unable to|Could not|Couldn't|Failed|Package|Version|Sub-process|Unmet|Broken|The repository|Some index files|dpkg|Conflicting|Release file)"
    r"|\bthread '[^'\n]*' panicked at\b"
    r"|\b(?:PHP\s+)?(?:Fatal error|Parse error):"
    r"|^\s*(?:\w+::)*\w*(?:Error|Exception)\s+\("
    r"|\b(?:SIGSEGV|SIGABRT|SIGBUS|SIGILL|SIGFPE|Segmentation fault)\b"
    r"|^\s*Failure/Error:"
    r"|^\s*\S+\s+>\s+\S.*\bFAILED$"
    r"|\bFailed asserting that\b"
    r"|\bexpected:\s*<[^>\n]*>\s*but was:\s*<"
    r"|^\s+(?:expected|got|actual|Expected|Received|Actual|but was):\s+\S"
    r"|^\s+at\s+[\w$.<>/\[\] ]+\([^()\n]*:\d+(?::\d+)?\)"
    r"|^#\d+\s+(?:0x[0-9a-f]+\s+in\s+)?\S+.*\bat\s+\S+:\d+"
    r"|^#\d+\s+\S+\.php\(\d+\):"
    r"|(?<![\w./\\-])[\w./\\-]+\.\w{1,8}:\d+:in\s+[`'(]"
    r"|\bmake(?:\[\d+\])?: \*\*\* .*\bError \d+"
    r"|: command not found$"
    r"|\bPermission denied\b"
    # eslint/stylelint stylish: "  42:7  error  msg  rule"
    r"|^\s+\d+:\d+\s+error\s+\S"
    # Elixir Logger / lowercase bracketed level
    r"|\[error\]"
    # Elixir exception head: "** (KeyError) ..."
    r"|^\*\* \([\w.]+\)"
    # npm (v6-v9 "ERR!", v10+ "error")
    r"|^npm (?:ERR!|error) "
    # kubectl get pods: a status row "<name>  0/1  CrashLoopBackOff  ..."
    r"|^\S+\s+\d+/\d+\s+(?:CrashLoopBackOff|ImagePullBackOff|ErrImagePull|OOMKilled|CreateContainerConfigError|Error)\s"
    # kubectl events: "Warning  BackOff  2m  kubelet  ..."
    r"|^\s*Warning\s+(?:Failed\w*|BackOff|Unhealthy|Evicted)\s"
    # terraform diagnostics box: "│ Error: Invalid count argument"
    r"|^[│|]\s*Error:\s"
    # jest/vitest failing file head: " FAIL  src/x.test.ts"
    r"|^\s*FAIL\s+\S+\.(?:test|spec)\.[cm]?[jt]sx?\b"
    # jest failing test title: "  ● suite › test"
    r"|^\s*● \S.*›"
    # dotnet test failed case
    r"|^\s+Failed\s+[\w.`<>,+]+\s+\[[\d.]+\s*m?s\]"
    # dotnet test summary
    r"|^Failed!\s+-\s+Failed:"
)


_DIAGNOSTIC_LOCALE_RE = re.compile(
    r"(?:エラー|错误|錯誤|异常|異常|오류|에러|致命的|خطأ|استثناء|त्रुटि|विफल)"
    r"|\b(?:FEHLER|ERREUR|ОШИБКА|ERRORE|FOUT|BŁĄD|HATA|ERRO|FALLO)\b"
)


DIAGNOSTIC_LINE_RE = re.compile(DIAGNOSTIC_CODE_LINE_RE.pattern + "|" + _DIAGNOSTIC_LOCALE_RE.pattern)


_DIAGNOSTIC_HINT_RE = re.compile(
    r"error|warning|e:|w:|panicked|Fatal|Parse|Error|Exception|SIG|Segmentation|Failure/|FAILED|make|command not found|Permission denied|ERR!|npm error|\*\* \(|Failed|BackOff|ErrImage|OOMKilled|CreateContainer|Unhealthy|Evicted|FAIL|●|E: "
    r"|Failed asserting|but was|xpected:|got:|ctual:|Received:|at |#|:in "
    r"|エラー|错误|錯誤|异常|異常|오류|에러|致命的|خطأ|استثناء|त्रुटि|विफल"
    r"|FEHLER|ERREUR|ОШИБКА|ERRORE|FOUT|BŁĄD|HATA|ERRO|FALLO"
)


def is_diagnostic_line(line: str, *, code_only: bool = False) -> bool:
    """``DIAGNOSTIC_LINE_RE`` (or ``DIAGNOSTIC_CODE_LINE_RE`` when ``code_only``) matches ``line[:4096]``."""
    head = line[:4096]
    if _DIAGNOSTIC_HINT_RE.search(head) is None:
        return False
    rx = DIAGNOSTIC_CODE_LINE_RE if code_only else DIAGNOSTIC_LINE_RE
    return rx.search(head) is not None


KUBECTL_STATUS_LINE_RE = re.compile(
    r"^\S+\s+\d+/\d+\s+(?:CrashLoopBackOff|ImagePullBackOff|ErrImagePull|OOMKilled|CreateContainerConfigError|Error)\s"
    r"|^\s*Warning\s+(?:Failed\w*|BackOff|Unhealthy|Evicted)\s"
)


def is_kubectl_status_line(line: str) -> bool:
    """A kubectl pod status row ("<name>  0/1  CrashLoopBackOff ...") or Warning event row: diagnostics that steer
    compression, but per-pod state rather than a distinct failure a summary must carry (see ``error_fingerprints``)."""
    return KUBECTL_STATUS_LINE_RE.search(line[:4096]) is not None


def _without_zero_counts(s: str) -> str:
    """``s`` with its literal-zero count phrases ("0 errors", "errors: 0",
    "failed=0") removed. A line is negated only when nothing else in it signals
    a failure: Maven's ``[ERROR] Tests run: 5, Failures: 2, Errors: 0`` reports
    a failure *and* a zero count, and must stay an error line."""
    return _ERR_NEGATED_RE.sub(" ", s)


def _is_error_line_uncached(line: str) -> bool:
    """Level-tagged error, structured level field (``level=error``, JSON
    ``"level": "error"``), ``XxxError:``/``Exception:`` head, traceback head or
    Go panic, or a multi-language compiler/test/runtime diagnostic
    (agent_formats.DIAGNOSTIC_LINE_RE) — the lines :func:`error_fingerprints` keys on."""
    capped = _nfkc(line[:_RX_LINE_CAP])
    if _STACK_FRAME_LINE_RE.match(capped) is not None:
        # 1.10.0: an indented stack FRAME ("    at pkg.Cls.m(File.java:12)") is a location, not an error: the
        # exception head above it is the error. Frames fold; the heads they hang from are what must survive.
        return False
    if is_diagnostic_line(capped) and _ERR_NEGATED_RE.search(capped) is None:
        return True
    if _ERROR_LINE_HINT_RE.search(capped) is None:
        return False
    s = _without_zero_counts(capped)
    # The exception head is anchored at the line start: look past a "[×N] "
    # collapse prefix so the same failure keeps its key after a fold, and
    # past a pytest ``E `` margin — pytest indents the failure payload into
    # ``E       AssertionError: …``, and that line is the error the whole
    # traceback exists for.
    head = s
    prefix = _COUNT_PREFIX_RE.match(s)
    if prefix:
        head = s[prefix.end():]
    pytest_e = re.match(r"^E[ \t]+", head)
    if pytest_e is not None:
        head = head[pytest_e.end():]
    return bool(
        _ERR_LEVEL_RE.search(s)
        or _ERR_EXC_RE.match(head)
        or _ERR_STRUCT_LEVEL_RE.search(s)
        or _ERR_BRACKET_LEVEL_RE.search(s)
        or _ERR_TRACEBACK in s
        or _ERR_PANIC_RE.search(s)
    )


def _is_error_line(line: str) -> bool:
    return _scan_line_cached("error", line, lambda: _is_error_line_uncached(line))


def _error_fp(line: str) -> str:
    """Stable fingerprint of an error line: volatile fields are masked.

    A leading ``[×N] `` collapse marker is stripped, the line lowercased,
    UUIDs -> ``<uuid>``, hex runs of 6+ -> ``<hex>`` (before digits, so ids
    that differ only in digit placement still collide), digits -> ``#``,
    whitespace collapsed, capped at 160 chars.
    """
    s = _COUNT_PREFIX_RE.sub("", _nfkc(line[:_RX_LINE_CAP]), count=1).lower()
    return mask_template(s.translate(_BRACKET_DENORM))[:_FINGERPRINT_CAP]


def _error_fingerprints_scan(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    if not text:
        return found
    for line in _norm_newlines(text).split("\n"):
        if not _is_error_line(line):
            continue
        fp = _error_fp(line)
        if fp and fp not in found:
            found[fp] = line
    return found


@content_memo("error_fingerprints", max_chars=_MEMO_MAX_CHARS, version=lambda: ENGINE_VERSION)
def _error_fingerprints_cached(text: str) -> dict[str, str]:
    return _error_fingerprints_scan(text)


def error_fingerprints(text: str, *, status_row_pred: Callable[[str], bool] | None = None) -> dict[str, str]:
    """Map error fingerprint -> first exemplar line, in original order (v1.4.0).

    An error line is a level-tagged ``ERROR``/``FATAL``/``CRITICAL``/``PANIC``/
    ``FAIL``/``FAILED``/``FAILURE`` line (uppercase tokens, case-sensitive), an
    ``XxxError:`` / ``Exception:`` head line, a ``Traceback (most recent call
    last)`` line or a Go ``panic:`` line. Lines that report zero errors
    ("0 errors", "errors: 0", "failed=0") are not errors.

    The fingerprint masks everything volatile (see :func:`_error_fp`), so 500
    repeats of one failure share a key and the first one is the exemplar.
    Deterministic and stable under compaction: for compressed text ``c`` that
    kept an exemplar of every failure, ``error_fingerprints(x).keys() <=
    error_fingerprints(c).keys()`` — a host can use that as a retention check.

    ``status_row_pred`` — when given, rows it matches are left out of the
    result (kubectl pod status rows and Warning event rows,
    ``is_kubectl_status_line``): hosts that size summaries or briefs by error
    count use it so per-pod state does not crowd out distinct failures. The
    predicate is applied after the cache, never inside a memo key. The public
    flat surface keeps the ``status_rows: bool`` spelling; the shim in
    compress_context binds the predicate.
    """
    if not text:
        return {}
    if type(text) is str and _MEMO_MIN_CHARS <= len(text) <= _MEMO_MAX_CHARS:
        result = dict(_error_fingerprints_cached(text))
    elif type(text) is str:
        # Huge inputs bypass the process-wide memo's size cap, but repeated
        # scans inside one compression may still share the pure result.
        result = dict(_scan_cached("error-fingerprints", text, lambda: _error_fingerprints_scan(text)))
    else:
        result = _error_fingerprints_scan(text)
    if status_row_pred is not None:
        result = {k: v for k, v in result.items() if not status_row_pred(v)}
    return result
