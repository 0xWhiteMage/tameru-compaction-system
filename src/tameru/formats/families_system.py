"""System/process-inspection output families — strangler S4a relocation from agent_formats.

Byte-identical move: ps/docker-ps/systemd/vmstat/macos-log/msi/slowlog/env/lint/netstat
detectors and classifiers.
"""
from __future__ import annotations

import re
import statistics
from typing import Sequence, cast

from ..foundation.text import _DIGITS_RE
from ..analysis.directives import _ENV_LINE_RE as _ENV_LINE_RE, _ENV_LOGFMT_TAIL_RE as _ENV_LOGFMT_TAIL_RE, _ENV_SECRET_KEY_RE as _ENV_SECRET_KEY_RE, _LINE_CAP as _LINE_CAP, _env_is_sensitive as _env_is_sensitive, _env_match as _env_match


_LINT_LINE_RE = re.compile(r"^(?:\./)?[\w.@/\\-]+\.\w{1,6}(?::\d+:(?:\d+:)?|\(\d+(?:,\d+){0,3}\):)\s+(\S.*)$")

_LINT_CODE_RE = re.compile(r"^(?:(?:error|warning|note|info):?\s+)?([A-Z]{1,4}\d{2,5})\b")

_LINT_MYPY_CODE_RE = re.compile(r"\[([a-z][a-z0-9-]*)\]\s*$")

_LINT_SEVERITY_RE = re.compile(r"^(error|warning|note|info):\s+")

_LINT_NORM_RE = re.compile(r"\d+|'[^']*'|\"[^\"]*\"")

def _lint_message(line: str) -> str | None:
    m = _LINT_LINE_RE.match(line)
    if not m:
        return None
    message = m.group(1)
    if (
        _LINT_CODE_RE.match(message)
        or _LINT_MYPY_CODE_RE.search(message)
        or _LINT_SEVERITY_RE.match(message)
    ):
        return message
    return None

def _lint_key(message: str) -> str:
    m = _LINT_CODE_RE.match(message)
    if m:
        return m.group(1)
    m = _LINT_MYPY_CODE_RE.search(message)
    if m:
        sev = _LINT_SEVERITY_RE.match(message)
        return f"{sev.group(1)}:{m.group(1)}" if sev else m.group(1)
    sev = _LINT_SEVERITY_RE.match(message)
    return f"{cast('re.Match[str]', sev).group(1)}{_LINT_NORM_RE.sub('#', message)}"  # callers only pass severity-tagged messages

_SLOWLOG_QT_RE = re.compile(r"^# Query_time:\s*([0-9]+(?:\.[0-9]+)?)\s+Lock_time:\s*[0-9]+(?:\.[0-9]+)?\s+Rows_sent:\s*[0-9]+\s+Rows_examined:\s*([0-9]+)\b")

def _slowlog_median(values: Sequence[float]) -> float | None:
    if not values:
        return 0.0
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2

def _detect_slowlog(text: str) -> bool:
    count = 0
    for line in text.splitlines():
        if len(line) > _LINE_CAP:
            continue
        if _SLOWLOG_QT_RE.match(line):
            count += 1
            if count >= 5:
                return True
    return False

def _slowlog_entry_starts(lines: list[str]) -> list[int]:
    total = len(lines)
    prev_nonblank = [-1] * total
    last = -1
    for i, line in enumerate(lines):
        prev_nonblank[i] = last
        if line.strip():
            last = i

    starts: list[int] = []
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        if line.startswith("# Time:"):
            starts.append(i)
        elif line.startswith("# User@Host:"):
            p = prev_nonblank[i]
            if p == -1 or not lines[p].startswith("# Time:"):
                starts.append(i)
        elif _SLOWLOG_QT_RE.match(line):
            p = prev_nonblank[i]
            if p == -1 or (not lines[p].startswith("# User@Host:") and not lines[p].startswith("# Time:")):
                starts.append(i)
    return starts


def _classify_slowlog(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    total = len(lines)
    if any(
        len(line) > _LINE_CAP and line.startswith(("# Query_time:", "# Time:", "# User@Host:"))
        for line in lines
    ):
        return [True] * total, [0] * total, [0] * total
    keep = [False] * total
    tests = [0] * total
    suites = [0] * total
    if total == 0:
        return keep, tests, suites

    starts = _slowlog_entry_starts(lines)

    if not starts:
        for j, line in enumerate(lines):
            if line.strip():
                keep[j] = True
        return keep, tests, suites

    first = starts[0]
    for j in range(first):
        if lines[j].strip():
            keep[j] = True

    entries = []
    for n, start in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else total
        qt = None
        rows = None
        for j in range(start, end):
            m = _SLOWLOG_QT_RE.match(lines[j])
            if m:
                if len(m.group(2)) > 18:
                    return [True] * total, tests, suites
                qt = float(m.group(1))
                if qt == float("inf"):
                    return [True] * total, tests, suites
                rows = int(m.group(2))
                break
        entries.append((start, end, qt, rows))

    qts = [entry[2] for entry in entries if entry[2] is not None]
    rows_examined = [entry[3] for entry in entries if entry[3] is not None]
    med_t = cast(float, _slowlog_median(qts)) if qts else 0.0
    med_r = cast(float, _slowlog_median(rows_examined)) if rows_examined else 0.0

    keep_indices = set()
    for idx, (start, end, qt, rows) in enumerate(entries):
        if qt is None or rows is None:
            keep_indices.add(idx)
            continue
        if qt >= max(1.0, 10.0 * med_t) or rows >= max(10000, 10.0 * med_r):
            keep_indices.add(idx)

    keep_indices.add(0)
    if qts:
        max_qt = max(qts)
        for idx, (start, end, qt, rows) in enumerate(entries):
            if qt is not None and qt == max_qt:
                keep_indices.add(idx)
                break
    else:
        keep_indices.add(0)

    for idx in sorted(keep_indices):
        start, end, _, _ = entries[idx]
        for j in range(start, end):
            if lines[j].strip():
                keep[j] = True

    return keep, tests, suites


_ENV_DIGITS_RE = _DIGITS_RE


def _detect_env_dump(text: str) -> bool:
    if text.count("=") < 20:
        return False

    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 20:
        return False

    allowed_misses = len(lines) - (len(lines) * 9 + 9) // 10
    env_pairs = []
    misses = 0
    for line in lines:
        m = _env_match(line)
        if m is not None:
            env_pairs.append((m.group(1), m.group(2)))
        else:
            misses += 1
            if misses > allowed_misses:
                return False

    if len(env_pairs) * 10 < len(lines) * 9:
        return False

    group_counts: dict[tuple[str, str], int] = {}
    for key, value in env_pairs:
        group = (_ENV_DIGITS_RE.sub("#", key), value)
        group_counts[group] = group_counts.get(group, 0) + 1

    return any(count >= 5 for count in group_counts.values())

def _classify_env_dump(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    env_counts: dict[tuple[str, str], int] = {}
    for line in lines:
        if not line.strip():
            continue
        m = _env_match(line)
        if m is None:
            continue
        key = m.group(1)
        value = m.group(2)
        group = (_ENV_DIGITS_RE.sub("#", key), value)
        env_counts[group] = env_counts.get(group, 0) + 1

    keep = [False] * len(lines)
    seen_groups: set[tuple[str, str]] = set()
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        m = _env_match(line)
        if m is None:
            keep[i] = True
            continue

        key = m.group(1)
        value = m.group(2)
        group = (_ENV_DIGITS_RE.sub("#", key), value)
        is_first = group not in seen_groups
        if is_first:
            seen_groups.add(group)

        if _env_is_sensitive(key, value):
            keep[i] = False
        elif env_counts.get(group, 0) < 5 or is_first:
            keep[i] = True

    return keep, [0] * len(lines), [0] * len(lines)

def _detect_lint(text: str) -> bool:
    nonblank = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if len(line) > _LINE_CAP:
            continue
        nonblank.append(line)
    if len(nonblank) < 8:
        return False
    messages = []
    for line in nonblank:
        message = _lint_message(line)
        if message is not None:
            messages.append(message)
    if len(messages) < 8 or len(messages) * 5 < len(nonblank) * 3:
        return False
    counts: dict[str, int] = {}
    for message in messages:
        key = _lint_key(message)
        counts[key] = counts.get(key, 0) + 1
    return any(count >= 5 for count in counts.values())

def _classify_lint(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    keys: list[str | None] = [None] * len(lines)
    counts: dict[str, int] = {}
    first: dict[str, int] = {}
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        message = _lint_message(line)
        if message is not None:
            key = _lint_key(message)
            keys[i] = key
            counts[key] = counts.get(key, 0) + 1
            if key not in first:
                first[key] = i
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        lint_key = keys[i]
        if lint_key is not None:
            if counts[lint_key] <= 2 or i == first[lint_key]:
                keep[i] = True
        else:
            keep[i] = True
    return keep, tests, suites

_PS_AUX_HEADER_RE = re.compile(r"^USER\s+PID\s+%CPU\s+%MEM\s+VSZ\s+RSS\s+TTY\s+STAT\s+START\s+TIME\s+COMMAND\s*$")

_PS_CPU_HIGH = 20.0

_PS_MEM_HIGH = 10.0

def _detect_ps_aux(text: str) -> bool:
    non_blank = [line for line in text.splitlines() if line.strip()]
    if len(non_blank) < 11:
        return False
    return bool(_PS_AUX_HEADER_RE.match(non_blank[0]))

def _classify_ps_aux(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)
    parsed: list[tuple[int, float, float, str]] = []

    for index, line in enumerate(lines):
        if not line.strip():
            keep[index] = True
            continue
        if _PS_AUX_HEADER_RE.match(line):
            keep[index] = True
            continue
        parts = line.split(None, 10)
        if len(parts) < 11:
            keep[index] = True
            continue
        try:
            cpu = float(parts[2])
            mem = float(parts[3])
        except ValueError:
            keep[index] = True
            continue
        if not (0 <= cpu < float("inf") and 0 <= mem < float("inf")):
            return [True] * len(lines), [0] * len(lines), [0] * len(lines)
        parsed.append((index, cpu, mem, parts[7]))

    if parsed:
        highest_cpu = max(parsed, key=lambda item: item[1])
        highest_mem = max(parsed, key=lambda item: item[2])
        highest_cpu_index = highest_cpu[0]
        highest_mem_index = highest_mem[0]
    else:
        highest_cpu_index = -1
        highest_mem_index = -1

    for index, cpu, mem, stat in parsed:
        if (
            cpu >= _PS_CPU_HIGH
            or mem >= _PS_MEM_HIGH
            or stat.startswith(("Z", "D"))
            or index == highest_cpu_index
            or index == highest_mem_index
        ):
            keep[index] = True

    return keep, [0] * len(lines), [0] * len(lines)

_DOCKER_PS_HEADER_RE = re.compile(r"^(?:CONTAINER ID\s+IMAGE\s+COMMAND\s+CREATED\s+STATUS\s+PORTS\s+NAMES|NAME\s+IMAGE\s+COMMAND\s+SERVICE\s+CREATED\s+STATUS\s+PORTS)\s*$")

# ``\s{2,32}``: docker ps column gaps are a few spaces; the bound keeps the
# whitespace prefix from rescanning long space runs at every position.
_DOCKER_PS_UP_RE = re.compile(r"\s{2,32}Up (?:\d+|About|Less than)[^\n]*?(?=\s{2,32}|$)")

def _detect_docker_ps(text: str) -> bool:
    non_blank = [line for line in text.splitlines() if line.strip()]
    if not non_blank or not _DOCKER_PS_HEADER_RE.match(non_blank[0]):
        return False
    return len(non_blank) >= 9

def _classify_docker_ps(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)
    header_index = None
    for i, line in enumerate(lines):
        if line.strip():
            header_index = i
            break
    if header_index is None:
        return keep, [0] * len(lines), [0] * len(lines)

    keep[header_index] = True

    for i, line in enumerate(lines):
        if i == header_index:
            continue
        if not line.strip():
            keep[i] = True
            continue

        m = _DOCKER_PS_UP_RE.search(line)
        if m is not None and not any(
            marker in m.group(0)
            for marker in ("(unhealthy)", "(health: starting)", "(Paused)")
        ):
            continue
        keep[i] = True

    return keep, [0] * len(lines), [0] * len(lines)

_SYSTEMD_BLAME_RE = re.compile(r"^\s*((?:\d+(?:\.\d+)?(?:h|min|s|ms|us|µs)\s?)+)\s+\S+\.(?:service|mount|socket|target|device|timer|slice|swap|path|scope|automount)\s*$")

def _systemd_duration_seconds(spec: str) -> float:
    units = {
        "h": 3600.0,
        "min": 60.0,
        "s": 1.0,
        "ms": 1e-3,
        "us": 1e-6,
        "µs": 1e-6,
    }
    total = 0.0
    # Bounded digits: durations never approach these limits, and unbounded
    # ``\d+`` made findall quadratic on digit runs.
    for number, unit in re.findall(r"(\d{1,20}(?:\.\d{1,10})?)(h|min|ms|us|µs|s)", spec):
        total += float(number) * units[unit]
    return total

_SYSTEMD_UNIT_HINT_RE = re.compile(r"\.(?:service|mount|socket|target|device|timer|slice|swap|path|scope|automount)\b")

def _detect_systemd_blame(text: str) -> bool:
    if _SYSTEMD_UNIT_HINT_RE.search(text) is None:
        return False
    non_empty_lines = [line for line in text.splitlines() if line.strip()]
    if not non_empty_lines:
        return False
    matches = sum(1 for line in non_empty_lines if _SYSTEMD_BLAME_RE.match(line))
    return matches >= 10 and matches >= 0.7 * len(non_empty_lines)

def _classify_systemd_blame(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    blame = []
    for index, line in enumerate(lines):
        match = _SYSTEMD_BLAME_RE.match(line)
        if match:
            duration = _systemd_duration_seconds(match.group(1))
            blame.append((duration, index))
    if len(blame) > 10:
        keep_indices = {index for _, index in sorted(blame, key=lambda item: (-item[0], item[1]))[:10]}
        for _, index in blame:
            if keep[index] and index not in keep_indices:
                keep[index] = False
    return keep, [0] * len(lines), [0] * len(lines)

_PS_DASH_RE = re.compile(r"^\s*-{2,}(?:\s+-{2,})+\s*$")

def _ps_row_signature(line: str) -> str:
    return _DIGITS_RE.sub("0", " ".join(line.split()))

def _ps_dash_index(lines: list[str]) -> int | None:
    for i, line in enumerate(lines):
        if i == 0:
            continue
        if _PS_DASH_RE.match(line):
            previous = lines[i - 1]
            if previous.strip() and not _PS_DASH_RE.match(previous):
                return i
    return None

def _detect_ps_table(text: str) -> bool:
    if "--" not in text:
        return False
    lines = text.splitlines()
    d = _ps_dash_index(lines)
    if d is None:
        return False
    return sum(1 for line in lines[d + 1:] if line.strip()) >= 10

def _ps_split_discriminating_columns(
    lines: list[str], indices: list[int]
) -> list[list[int]]:
    row_tokens = [lines[i].split() for i in indices]
    width = len(row_tokens[0])
    count = len(indices)
    split_cols: list[int] = []
    for col in range(width):
        freq: dict[str, int] = {}
        for toks in row_tokens:
            val = toks[col]
            freq[val] = freq.get(val, 0) + 1
        if len(freq) <= 1:
            continue
        max_freq = max(freq.values())
        if max_freq * 2 >= count or (len(freq) <= 5 and max_freq >= 3):
            split_cols.append(col)
    if not split_cols:
        return [indices]
    subgroups: dict[tuple[str, ...], list[int]] = {}
    for i, toks in zip(indices, row_tokens):
        key = tuple(toks[col] for col in split_cols)
        subgroups.setdefault(key, []).append(i)
    return list(subgroups.values())


def _classify_ps_table(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    d = _ps_dash_index(lines)
    if d is None:
        return keep, [0] * n, [0] * n

    groups: dict[str, list[int]] = {}
    for i in range(d + 1, n):
        if lines[i].strip():
            groups.setdefault(_ps_row_signature(lines[i]), []).append(i)

    for indices in groups.values():
        if len(indices) < 5:
            continue
        for subgroup in _ps_split_discriminating_columns(lines, indices):
            if len(subgroup) >= 5:
                for i in subgroup[1:-1]:
                    keep[i] = False

    return keep, [0] * n, [0] * n

_PS_ERROR_RECORD_RE = re.compile(r"^\s+\+ (?:CategoryInfo|FullyQualifiedErrorId)\s+: ")

def _detect_ps_error(text: str) -> bool:
    if "+ " not in text:
        return False
    lines = text.splitlines()
    if len(lines) < 12:
        return False
    return any(_PS_ERROR_RECORD_RE.match(line) for line in lines)

def _classify_ps_error(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    i = 0
    while i < n:
        if not lines[i].strip():
            i += 1
            continue
        sig = _ps_row_signature(lines[i])
        j = i + 1
        while j < n and lines[j].strip() and _ps_row_signature(lines[j]) == sig:
            j += 1
        if j - i >= 5:
            for k in range(i + 1, j - 1):
                keep[k] = False
        i = j
    return keep, [0] * n, [0] * n

_MSI_ROUTINE_RE = re.compile(r"^(?:MSI \([sc]\) \([0-9A-F]{2}:[0-9A-F]{2}\) \[[\d:]+\]: Doing action: \S+\s*$|Action start \d{1,2}:\d{2}:\d{2}: \S+\.\s*$|Action ended \d{1,2}:\d{2}:\d{2}: \S+\. Return value [01]\.\s*$)")

def _detect_msi_log(text: str) -> bool:
    if "Action " not in text:
        return False

    has_marker = False
    routine_count = 0
    for line in text.splitlines():
        if "=== Verbose logging started" in line or "MSI (s)" in line or "MSI (c)" in line:
            has_marker = True
        if _MSI_ROUTINE_RE.match(line):
            routine_count += 1

    return has_marker and routine_count >= 10

def _classify_msi_log(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    for i, line in enumerate(lines):
        if _MSI_ROUTINE_RE.match(line):
            keep[i] = False
    return keep, [0] * n, [0] * n

_NETSTAT_HEADER_RE = re.compile(r"^\s*Proto\s+(?:Recv-Q\s+Send-Q\s+)?Local Address\s+Foreign Address\b")

_NETSTAT_ROW_RE = re.compile(r"^\s*(tcp6?|udp6?|TCP|UDP)\s+\S")

_NETSTAT_STATE_RE = re.compile(r"\b(ESTABLISHED|LISTENING|LISTEN|TIME_WAIT|CLOSE_WAIT|SYN_SENT|SYN_RECV|SYN_RECEIVED|FIN_WAIT_?[12]|LAST_ACK|CLOSING|CLOSED)\b")

def _detect_netstat(text: str) -> bool:
    if "Local Address" not in text:
        return False
    header_seen = False
    row_count = 0
    for line in text.splitlines():
        if not header_seen and _NETSTAT_HEADER_RE.match(line):
            header_seen = True
        if _NETSTAT_ROW_RE.match(line):
            row_count += 1
    return header_seen and row_count >= 10

def _classify_netstat(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    groups: dict[tuple[str, str], list[int]] = {}
    for i, line in enumerate(lines):
        match = _NETSTAT_ROW_RE.match(line)
        if match is None:
            continue
        proto = match.group(1).lower()
        state_match = _NETSTAT_STATE_RE.search(line)
        state = state_match.group(1) if state_match else ""
        groups.setdefault((proto, state), []).append(i)
    for indices in groups.values():
        if len(indices) >= 5:
            for index in indices[1:-1]:
                keep[index] = False
    return keep, [0] * n, [0] * n

_MACOS_LOG_RE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+[+-]\d{4}\s+0x[0-9a-f]+\s+(Default|Info|Debug|Error|Fault|Activity)\s")

_MACOS_LOG_COMPACT_RE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+\s+(Df|I|Db|E|Fa|A)\s+\S+\[\d+:[0-9a-f]+\]")

def _macos_log_level(line: str) -> str | None:
    match = _MACOS_LOG_RE.match(line)
    if match is not None:
        return match.group(1)
    match = _MACOS_LOG_COMPACT_RE.match(line)
    if match is not None:
        return match.group(1)
    return None

def _detect_macos_log(text: str) -> bool:
    if "0x" not in text and "[" not in text:
        return False

    lines = text.splitlines()
    level_lines = 0
    year_lines = 0
    year_level_lines = 0
    has_error = False

    for line in lines:
        level = _macos_log_level(line)
        if level is not None:
            level_lines += 1
            if level in ("Error", "Fault", "E", "Fa"):
                has_error = True

        if len(line) > 4 and line[:4].isdigit() and line[4] == "-":
            year_lines += 1
            if level is not None:
                year_level_lines += 1

    if level_lines < 10 or not has_error:
        return False
    if year_lines and year_level_lines * 5 < year_lines * 4:
        return False
    return True

def _classify_macos_log(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    levels = [_macos_log_level(line) for line in lines]
    error_levels = ("Error", "Fault", "E", "Fa")

    routine_indices = [
        i for i, level in enumerate(levels)
        if level is not None and level not in error_levels
    ]
    if routine_indices:
        keep[routine_indices[0]] = True
        keep[routine_indices[-1]] = True

    for i, level in enumerate(levels):
        if level is None:
            keep[i] = True
        elif level in error_levels:
            keep[i] = True
            if i > 0 and levels[i - 1] is not None and levels[i - 1] not in error_levels:
                keep[i - 1] = True
            if i + 1 < n and levels[i + 1] is not None and levels[i + 1] not in error_levels:
                keep[i + 1] = True

    if sum(not kept for kept in keep) < 5:
        keep = [True] * n

    return keep, [0] * n, [0] * n

_VMSTAT_HEADER_RE = re.compile(r"^\s*r\s+b\s+swpd\s+free\s+")

_VMSTAT_ROW_RE = re.compile(r"^\s*\d+(?:\s+\d+){15,17}\s*$")

def _detect_vmstat(text: str) -> bool:
    if "swpd" not in text or "procs" not in text:
        return False
    lines = text.splitlines()
    has_header = any(_VMSTAT_HEADER_RE.match(line) for line in lines)
    row_count = sum(1 for line in lines if _VMSTAT_ROW_RE.match(line))
    return has_header and row_count >= 10

def _classify_vmstat(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    row_indices = [i for i, line in enumerate(lines) if _VMSTAT_ROW_RE.match(line)]
    if len(row_indices) < 10:
        return [True] * n, [0] * n, [0] * n

    keep = [False] * n
    row_set = set(row_indices)
    for i in range(n):
        if i not in row_set:
            keep[i] = True

    parsed_rows = [[int(part) for part in lines[i].split()] for i in row_indices]
    min_columns = min(len(row) for row in parsed_rows)
    medians = [
        statistics.median([row[c] for row in parsed_rows])
        for c in range(min_columns)
    ]

    outlier_flags = []
    for row in parsed_rows:
        is_outlier = False
        for c, value in enumerate(row):
            if c >= min_columns:
                break
            median = medians[c]
            if (value >= 5 * max(median, 1) and value - median >= 5) or (
                median >= 50 and value * 5 <= median
            ):
                is_outlier = True
                break
        outlier_flags.append(is_outlier)

    if not any(outlier_flags):
        return [True] * n, [0] * n, [0] * n

    keep[row_indices[0]] = True
    keep[row_indices[-1]] = True
    for index, is_outlier in zip(row_indices, outlier_flags):
        if is_outlier:
            keep[index] = True

    return keep, [0] * n, [0] * n
