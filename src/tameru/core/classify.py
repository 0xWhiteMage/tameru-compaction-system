"""Non-security line classification — strangler S3 relocation from compress_context.

Byte-identical move: classifies lines for collapse/retention decisions
(tracebacks, progress bars, frames, build noise, chat/log formats). The
security trust-screen classification lives in ``tameru.trust`` (C04).
"""
from __future__ import annotations

import re as re
from typing import Any

from ..analysis.fingerprints import _ERR_LEVEL_RE, _without_zero_counts
from ..foundation.scan_cache import _RX_LINE_CAP
from ..foundation.text import _nfkc

_CL_HEADING_RE = re.compile(r"^#{1,6}\s+")

_CL_FENCE_RE = re.compile(r"^(```|~~~)")

_CL_TRACE_RE = re.compile(
    r"^(Traceback|Caused by:|Error:|Exception:|[A-Za-z]+Error\b|at\s+\S+\(|\s*File\s+\".+\", line \d+"
    # 1.10.0 (structure): per-language chain heads and frames. Packaged Java/.NET exception types,
    # "Exception in thread", .NET "Unhandled exception." and "---> inner", Python chaining sentences,
    # Go goroutines and panics, JS "at fn (file:line:col)" frames and "[cause]".
    r"|Exception in thread\b|Unhandled exception\.|--->\s|Suppressed:|During handling of the above"
    r"|The above exception was|goroutine \d+ \[|panic:|\[cause\]"
    r"|from\s+\S+:\d+:in\s|[\w./-]+:\d+:in\s+[`']"
    r"|#\d+\s+\S+\(\d+\):|#\d+\s+\{main\}|Stack trace:$"
    r"|(?:[A-Za-z_$][\w$]*\.)+[A-Za-z_$][\w$]*(?:Exception|Error)\b(?::|\s|$)"
    r"|at\s+(?:async\s+)?(?:new\s+)?[^\s(]+\s\([^()\s]*:\d+:\d+\)|at\s+(?:async\s+)?\S+:\d+:\d+$)"
)

_CL_LOG_RE = re.compile(
    r"^\[?(20\d\d-\d\d-\d\d|20\d\d/\d\d/\d\d[ T]\d\d:\d\d:\d\d|\d\d:\d\d:\d\d|(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|INFO|WARN|WARNING|ERROR|DEBUG|TRACE|ERR|FAIL|FATAL|OK|(?:info|warn|fail|crit|dbug|trce):)\]?"
)

_CL_LOGFMT_RE = re.compile(
    r"^(?:ts|time|timestamp|t)=[^\s]+(?:\s+level=[A-Za-z0-9_.]+|\s+.*\slevel=[A-Za-z0-9_.]+)"
    r"|^level=[A-Za-z0-9_.]+(?:\s+(?:msg=|message=)|\s+.*\s(?:msg=|message=))"
)

def _cl_logfmt_pairs(t: str) -> int:
    return len(re.findall(r"(?:^|\s)[A-Za-z_][A-Za-z0-9_.]*=", t))

_CL_IMPORT_RE = re.compile(r"^(import|from)\s+|^#include\s+|^using\s+")

_CL_DEFINITION_RE = re.compile(
    r"^(def|class|async\s+def|function|const|let|var|public|private|protected|static|fn|func)\b"
)

_CL_LIST_RE = re.compile(r"^[-*+]\s+|\d+\.\s+")

_CL_TABLE_RE = re.compile(r"^\|.*\|$")

_CL_CHAT_RE = re.compile(r"^(User|Assistant|System|Tool|Developer):")

_CL_CHAT_TAG_RE = re.compile(r"^\[(user|assistant|system|tool|developer)\]", re.IGNORECASE)

_CL_CHAT_ANY_RE = re.compile("(?:" + _CL_CHAT_RE.pattern + ")|(?i:" + _CL_CHAT_TAG_RE.pattern + ")")

_CL_JSON_KEY_RE = re.compile(r'^"[A-Za-z0-9_]+"\s*:')

_CL_COMMENT_RE = re.compile(r"^(\/\/|#|\/\*|\*)")

def _is_trace_line(line: str) -> bool:
    """``classify_line(line) == "trace"`` without the checks that cannot win:
    a heading starts with ``#`` and a fence with a backtick or tilde, which no
    trace pattern can start with."""
    t = line.strip()
    return bool(t) and _CL_TRACE_RE.match(t) is not None

_SYSLOG_PREFIX_RE = re.compile(
    r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d \d\d:\d\d:\d\d \S+ [\w.@/()-]+(?:\[\d+\])?: "
    r"|^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d) \S+ [\w.@/()-]+(?:\[\d+\])?: "
    r"|^\[\s*\d+\.\d{3,}\] "
)

_KLOG_LINE_RE = re.compile(r"^[IWEF]\d{4} \d\d:\d\d:\d\d\.\d+\s+\d+ [\w.-]+:\d+\] ")

_ACCESS_LOG_LINE_RE = re.compile(
    r'^\S+ \S+ \S+ \[\d{1,2}/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] "([A-Z]+) \S+ HTTP/[\d.]+" (\d)\d\d '
)

_REDIS_LINE_RE = re.compile(r"^\d+:[XCSM] \d{1,2} [A-Z][a-z]{2}(?: \d{4})? \d\d:\d\d:\d\d\.\d{3} ([.*#-]) ")

_CL_LOG_ANY_RE = re.compile(
    "(?:" + ")|(?:".join(
        p.pattern
        for p in (_CL_LOG_RE, _SYSLOG_PREFIX_RE, _REDIS_LINE_RE, _KLOG_LINE_RE, _ACCESS_LOG_LINE_RE)
    ) + ")"
)

def classify_line(line: str) -> str:
    t = _nfkc(line.strip())  # 1.10.0: full-width text classifies as the ASCII it looks like
    if not t:
        return "blank"
    if _CL_HEADING_RE.match(t):
        return "heading"
    if _CL_FENCE_RE.match(t):
        return "fence"
    if _CL_TRACE_RE.match(t):
        return "trace"
    if _CL_LOG_ANY_RE.match(t):
        return "log"
    if _CL_LOGFMT_RE.match(t) and _cl_logfmt_pairs(t) >= 3:
        return "log"
    if _CL_IMPORT_RE.match(t):
        return "import"
    if _CL_DEFINITION_RE.match(t):
        return "definition"
    if _CL_LIST_RE.match(t):
        return "list"
    if _CL_TABLE_RE.match(t):
        return "table"
    if _CL_CHAT_ANY_RE.match(t):
        return "chat"
    if t[:1] in "{[" or _CL_JSON_KEY_RE.match(t):
        return "json"
    if _CL_COMMENT_RE.match(t):
        return "comment"
    return "text"

_PROGRESS_BAR_RE = re.compile(r"(\[[=#>\-. ]*\]\s*)?\d{1,3}\s*(%|/\s*\d+)")

_COMPILING_RE = re.compile(r"^Compiling [\w-]+ ")

_PROGRESS_WORD_RE = re.compile(
    r"\b(downloading|uploading|fetching|extracting|receiving|resolving|"
    r"writing|counting|compressing|copying|processing|progress|"
    r"pulling|installing|unpacking)\b",
    re.IGNORECASE,
)

_LETTERS_RE = re.compile(r"[A-Za-z]")

def _is_progress_bar(line: str) -> bool:
    t = line.strip()
    if not t:
        return False
    # (the pattern needs a literal "%" or "/": most lines have neither)
    if ("%" in t or "/" in t) and _PROGRESS_BAR_RE.search(t):
        has_progress_word = _PROGRESS_WORD_RE.search(t) is not None
        for m in _PROGRESS_BAR_RE.finditer(t):
            if "%" in m.group(0) or m.group(1) is not None:
                return True
            if has_progress_word:
                return True
            if not _LETTERS_RE.search(t.replace(m.group(0), "", 1)):
                return True
    return bool(_COMPILING_RE.match(t))

_LEAD_TS_RE = re.compile(
    r"^\s*[\[(]?(?:"
    r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\d{2}:\d{2}:\d{2}(?:[.,]\d+)?"
    r")[\])]?[ \t]*"
)

_CRIT_LINE_RE = re.compile(
    r"\b(?:error|exception|traceback|fatal|critical)\b"   # error keywords
    r"|\bconfig(?:uration)?\s*[=:]"                       # config assignments
    r"|\b(?:port|host|user|password|url|token|key)\s*[=:]"  # key-value pairs
    r"|(?<!^)(?<!^[ \t])(?<!^[ \t][ \t])(?<!^[\[(])(?<!^[ \t][\[(])"
    r"\b20[2-3]\d-\d{2}-\d{2}\b"                          # dates (not line-leading)
    r"|\b\d+\.\d+\.\d+(?:\.\d+)?\b",                      # version numbers
    re.IGNORECASE,
)

_LEAD_ROLE_RE = re.compile(r"[ \t]*(?:User|Assistant|System|Tool|Developer)[ \t]*:[ \t]*")

def _lead_ts_end(line: str) -> int:
    """Index just past a leading timestamp prefix (0 when there is none)."""
    m = _LEAD_TS_RE.match(line)
    return m.end() if m else 0

def _crit_scan_start(line: str) -> int:
    """Where a critical-line scan starts: after a leading timestamp and/or
    chat role label, which are line prefixes rather than facts."""
    pos = _lead_ts_end(line)
    m = _LEAD_ROLE_RE.match(line, pos)
    return m.end() if m else pos

def _is_critical_line(line: str) -> bool:
    """Does ``line`` carry an operational fact (error keyword, config or
    key-value assignment, date, version)? A bare leading timestamp or chat
    role label does not count (E1)."""
    return _CRIT_LINE_RE.search(line, _crit_scan_start(line)) is not None

def _is_level_error_line(line: str) -> bool:
    """A level-tagged ERROR/FATAL/CRITICAL/PANIC/FAIL* log line."""
    return _ERR_LEVEL_RE.search(_without_zero_counts(_nfkc(line[:_RX_LINE_CAP]))) is not None

_FRAME_START_RE = re.compile(r"^\s*(?:at\s+\S|File\s+\"|from\s+\S+:\d+|#\d+\s+\S+\(\d+\):|#\d+\s+\{main\})")

_FRAMEWORK_RE = re.compile(
    r"org\.springframework"
    r"|(?<![\w.])(?:java|javax|jdk|sun|System|Microsoft|scala|kotlin|kotlinx|akka|jakarta)\."
    r"|node_modules|site-packages|/gems/|/lib/ruby/|/vendor/"
    r"|(?<![\w.-])(?:runtime|internal)/"
)

def _is_framework_frame(frame: str) -> bool:
    """A frame inside the language runtime or a framework (so not the caller's own code)."""
    return _FRAMEWORK_RE.search(frame[:_RX_LINE_CAP]) is not None

_CALL_FRAME_RE = re.compile(r"^\s+[\w./$*()\[\]-]+\([^()\n]*:\d+\)")

def _is_frame_line(line: str) -> bool:
    """A stack-frame line (Java/.NET/JS ``at ...``, Python ``File "..."``, Ruby ``from f:1``, indented ``fn(file:line)``); not an exception head or a ``... N more`` tail."""
    capped = line[:_RX_LINE_CAP]
    return _FRAME_START_RE.match(capped) is not None or _CALL_FRAME_RE.match(capped) is not None

_BUILD_NOISE_RE = re.compile(
    r"^\s*(?:"
    r"(?:Compiling|Building|Restoring|Linking|Generating|Copying|Resolving|Fetching|Unpacking|Preparing|Scanning|Packaging|Transpiling|Bundling)\s+\S"
    r"|\[\s*\d+%\]\s+(?:Building|Linking|Scanning|Generating)\b"
    r"|\[\d+/\d+\]\s+(?:Building|Linking|Scanning|Generating|Compiling|CXX|CC|AR|LINK)\b"
    r"|[\w./\\-]+\.(?:cpp|cc|cxx|c|cs|java|kt|go|rs|ts)\s*$"
    r"|(?:clang|clang\+\+|gcc|g\+\+|cc|c\+\+|javac|cl)\S*\s+(?:-c|/c)\s"
    r"|(?:Collecting|Downloading|Downloaded|Using cached|Requirement already satisfied|Obtaining|Building wheel|Created wheel|Stored in directory|Looking in indexes)\b"
    r"|npm (?:WARN deprecated|http fetch|timing|notice)\b"
    r"|\[INFO\]\s+(?:Downloading|Downloaded)\s+from\b"
    r"|(?:PASS|PASSED|Passed|ok)\s+\S"
    r"|(?:✓|✔|√)\s*\S"
    r"|---\s+PASS:\s"
    r"|test\s+\S+\s+\.\.\.\s+ok$"
    r")"
)

def _is_build_noise_line(line: str) -> bool:
    if _BUILD_NOISE_RE.match(line[:_RX_LINE_CAP]) is None:
        return False
    low = line.casefold()
    return not ("error" in low or "fail" in low or "warn" in low and "deprecated" not in low)

def _is_sink_noise(text: str) -> bool:
    """Trailing `-- filler` / `# filler` comments are not a recency sink."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return False
    return all(re.match(r"^(--|#)\s*filler\b", ln, re.IGNORECASE) for ln in lines)

def _is_collapse_only_block(block: dict[str, Any]) -> bool:
    lines = [ln for ln in block.get("text", "").splitlines() if ln.strip()]
    if not lines:
        return False
    return all(ln.lstrip().startswith(("[\u00d7", "[last] ")) for ln in lines)

_WARN_LEVEL_RE = re.compile(r"\b(?:WARN|WARNING)\b")

_WEAK_LINE_HINT_RE = re.compile(
    r"WARN|warn|Failed|exited with|status=|code=|HTTP/"
)

_WEAK_STRUCT_LEVEL_RE = re.compile(
    r"(?i)\b(?:level|lvl|severity)\s*[\"']?\s*[=:]\s*[\"']?(?:warn|warning)\b"
)

_WEAK_FAILURE_WORD_RE = re.compile(
    r"\b(?:failed|failure|failing|fails|timeout|timed\s+out|refused|denied|"
    r"unreachable|rejected|aborted|unavailable|unauthorized|forbidden|crashed|"
    r"exhausted|could\s+not|unable\s+to)\b",
    re.IGNORECASE,
)

_WEAK_FAILED_TO_RE = re.compile(r"[fF]ailed to [a-z]")

_WEAK_EXITED_RE = re.compile(r"[eE]xited with (?:code|status) [1-9]\d*\b")

_WEAK_STATUS_RE = re.compile(r"[sS]tatus=[1-9]\d*/")

_WEAK_CODE_RE = re.compile(r"[cC]ode=(?:killed|dumped)")

_WEAK_HTTP_5XX_RE = re.compile(r'HTTP/\d(?:\.\d)?"\s5\d\d\s\d+')

_WEAK_EXCLUDE_RE = re.compile(
    r"succeeded|recovered|resolved|no longer|0 failed|without fail",
    re.IGNORECASE,
)

def _is_weak_failure_line(line: str) -> bool:
    """Weak failure anchor: a non-error line that still signals a failure, used only as a fallback
    inside ``_anchor_regions`` when there are no error-fingerprint exemplars. True when the line
    (after ``_without_zero_counts``) has a warning level token AND a failure word, or a level-less
    strong failure shape (systemd ``Failed to``/``status=N/``, ``exited with code/status N``,
    ``code=killed|dumped``, or an HTTP access-log 5xx status), and is not excluded by a
    recovery/zero-count phrase."""
    line = line[:_RX_LINE_CAP]
    if "PHP Warning:" in line:
        line = _without_zero_counts(line)
        return not _WEAK_EXCLUDE_RE.search(line)
    if not _WEAK_LINE_HINT_RE.search(line):
        return False
    line = _without_zero_counts(line)
    if _WEAK_EXCLUDE_RE.search(line):
        return False
    if (
        _WARN_LEVEL_RE.search(line) or _WEAK_STRUCT_LEVEL_RE.search(line)
    ) and _WEAK_FAILURE_WORD_RE.search(line):
        return True
    return bool(
        _WEAK_FAILED_TO_RE.search(line)
        or _WEAK_EXITED_RE.search(line)
        or _WEAK_STATUS_RE.search(line)
        or _WEAK_CODE_RE.search(line)
        or _WEAK_HTTP_5XX_RE.search(line)
    )
