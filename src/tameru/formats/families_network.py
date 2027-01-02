"""Network/diagnostic output families — strangler S4a relocation from agent_formats.

Byte-identical move: curl/ping/traceroute/openssl/nmap/ipconfig/kubectl-rollout/
progress/zero-rows/pg-settings detectors and classifiers.
"""
from __future__ import annotations

import re

_CURL_REQUEST_RE = re.compile(r"^> [A-Z]+ \S+ HTTP/[\d.]+\s*$")

_CURL_STATUS_RE = re.compile(r"^< HTTP/[\d.]+ \d{3}\b")

_CURL_TRACE_RE = re.compile(r"^(?:[*<>{}](?: |$)|[*<>]$)")

_CURL_TLS_NOISE_RE = re.compile(r"^\* (?:TLSv1(?:\.\d)?|SSLv3) \((?:IN|OUT)\), (?:TLS (?:handshake|change cipher|header|Unknown)|Unknown)\b|^[{}] \[\d+ bytes data\]")

_CURL_KEY_HEADER_RE = re.compile(r"^< (?:content-type|content-length|location|retry-after|www-authenticate|[\w-]*(?:error|reason|status|ratelimit|retry|auth)[\w-]*):", re.IGNORECASE)

def _detect_curl_verbose(text: str) -> bool:
    if "> " not in text or "< HTTP/" not in text:
        return False
    lines = text.splitlines()
    request_lines = 0
    status_lines = 0
    trace_lines = 0
    for line in lines:
        if _CURL_REQUEST_RE.match(line):
            request_lines += 1
        if _CURL_STATUS_RE.match(line):
            status_lines += 1
        if _CURL_TRACE_RE.match(line):
            trace_lines += 1
    return request_lines >= 1 and status_lines >= 1 and trace_lines >= 8

def _classify_curl_verbose(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    for index, line in enumerate(lines):
        if _CURL_TLS_NOISE_RE.match(line):
            keep[index] = False

    response_headers: list[int] = []

    def flush_headers() -> None:
        if len(response_headers) > 6:
            for index in response_headers:
                if not _CURL_KEY_HEADER_RE.match(lines[index]):
                    keep[index] = False
        response_headers.clear()

    for index, line in enumerate(lines):
        if _CURL_STATUS_RE.match(line):
            flush_headers()
        elif re.match(r"^< [!#$%&'*+.^_`|~0-9A-Za-z-]+:", line):
            response_headers.append(index)
    flush_headers()

    return keep, [0] * len(lines), [0] * len(lines)

_ROLLOUT_WAIT_RE = re.compile(r'^Waiting for (?:deployment|daemon set|statefulset|rollout|replication controller) "[^"]+" (?:rollout|spec update|partitioned roll out|update)? ?to (?:finish|be observed)\b')

def _detect_rollout_wait(text: str) -> bool:
    if "Waiting for " not in text:
        return False
    return sum(1 for line in text.splitlines() if _ROLLOUT_WAIT_RE.match(line)) >= 6

def _classify_rollout_wait(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    groups: dict[str, list[int]] = {}
    for index, line in enumerate(lines):
        match = _ROLLOUT_WAIT_RE.match(line)
        if match:
            groups.setdefault(match.group(), []).append(index)
    for matching in groups.values():
        if len(matching) >= 6:
            keep_indices = {matching[0], *matching[-2:]}
            for index in matching:
                if index not in keep_indices:
                    keep[index] = False
    return keep, [0] * len(lines), [0] * len(lines)

_ZERO_CELL_RE = re.compile(r"^0+(?:\.0+)?%?$")

_NUMERIC_CELL_RE = re.compile(r"^-?\d+(?:\.\d+)?%?$")

def _zero_row(line: str, width: int) -> bool:
    cells = line.split()
    return len(cells) == width and width >= 4 and all(
        _ZERO_CELL_RE.match(cell) for cell in cells[1:]
    )

def _numeric_row(line: str, width: int) -> bool:
    cells = line.split()
    return len(cells) == width and width >= 4 and all(
        _NUMERIC_CELL_RE.match(cell) for cell in cells[1:]
    )

_ZERO_ROW_HINT_RE = re.compile(r"(?m)^[^\S\n]*\S+(?:[^\S\n]+0+(?:\.0+)?%?){3,}[^\S\n]*$")

def _detect_zero_rows(text: str) -> bool:
    if "0" not in text:
        return False
    if _ZERO_ROW_HINT_RE.search(text) is None:
        return False
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return False

    header = lines[0]
    width = len(header.split())
    if width < 4:
        return False
    if any(_NUMERIC_CELL_RE.match(cell) for cell in header.split()):
        return False

    zero_rows = 0
    data_rows = 0
    for line in lines[1:]:
        data_rows += 1
        if not _numeric_row(line, width):
            return False
        if _zero_row(line, width):
            zero_rows += 1

    if zero_rows < 8:
        return False
    if data_rows == 0:
        return False
    return zero_rows * 2 >= data_rows

def _classify_zero_rows(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    non_empty = [index for index, line in enumerate(lines) if line.strip()]
    if not non_empty:
        return keep, [0] * len(lines), [0] * len(lines)

    width = len(lines[non_empty[0]].split())
    zero_indices = [index for index in non_empty if _zero_row(lines[index], width)]
    for index in zero_indices[1:]:
        keep[index] = False

    return keep, [0] * len(lines), [0] * len(lines)

_PING_REPLY_RE = re.compile(
    r"^\d+ bytes from [^\n]*\bicmp_seq=\d+[^\n]*\btime[=<]([0-9]+(?:\.[0-9]+)?) ?ms$"
)
_PING_HEADER_RE = re.compile(r"^PING \S+")


def _ping_reply_match(line: str) -> re.Match[str] | None:
    if "(DUP!)" in line:
        return None
    return _PING_REPLY_RE.match(line.rstrip())


def _detect_ping(text: str) -> bool:
    if "PING " not in text or "icmp_seq=" not in text:
        return False
    lines = text.splitlines()
    if not any(_PING_HEADER_RE.match(line) for line in lines):
        return False
    return sum(1 for line in lines if _ping_reply_match(line)) >= 8


def _classify_ping(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    reply_times: list[tuple[int, float]] = []
    for index, line in enumerate(lines):
        match = _ping_reply_match(line)
        if not match:
            continue
        try:
            time_ms = float(match.group(1))
        except ValueError:
            continue
        reply_times.append((index, time_ms))
    if not reply_times:
        return keep, [0] * len(lines), [0] * len(lines)

    keep_indices = {index for index, _ in reply_times[:2]}
    keep_indices.add(reply_times[-1][0])
    keep_indices.add(max(reply_times, key=lambda item: item[1])[0])

    for index, _ in reply_times:
        if index not in keep_indices:
            keep[index] = False

    return keep, [0] * len(lines), [0] * len(lines)

# ``{0,64}`` bounds the bar-chrome classes: real progress bars are far
# shorter, and unbounded ``*`` over the ``\s``-inclusive class rescanned
# long runs quadratically at every backtrack position.
_PROGRESS_LINE_RE = re.compile(r"^\s*(?:\[[=#>\-.*\s]{0,64}\d{1,3}(?:\.\d+)?%[=#>\-.*\s]{0,64}\]|(?:Verification|Progress:?|Scanning|Processing)?\s*\d{1,3}(?:\.\d+)?%\s*(?:complete|completed|done)?\.?|(?:Downloading|Installing|Preparing|Extracting|Verifying|Uploading)\b[^%\n]{0,80}?:\s*\d{1,3}(?:\.\d+)?%)\s*$", re.IGNORECASE)

def _progress_line(line: str) -> re.Match[str] | None:
    # Trailing padding is stripped once: ``\s*$`` in the pattern would
    # otherwise backtrack quadratically over a long run of spaces.
    return _PROGRESS_LINE_RE.match(line.rstrip())

def _detect_progress(text: str) -> bool:
    if "%" not in text:
        return False
    return sum(1 for line in text.splitlines() if _progress_line(line)) >= 8

def _classify_progress(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    i = 0
    n = len(lines)
    while i < n:
        if _progress_line(lines[i]):
            start = i
            while i < n and (_progress_line(lines[i]) or lines[i].strip() == ""):
                i += 1

            last = i - 1
            while last >= start and lines[last].strip() == "":
                last -= 1

            for j in range(start, i):
                if _progress_line(lines[j]) and j != last:
                    keep[j] = False
        else:
            i += 1

    return keep, [0] * n, [0] * n

_TRACEROUTE_HEADER_RE = re.compile(r"^\s*(?:traceroute6? to |Tracing route to )")

_TRACEROUTE_TIMEOUT_RE = re.compile(r"^\s*\d+\s+(?:\*\s+){2}\*(?:\s+Request timed out\.)?\s*$")

def _detect_traceroute(text: str) -> bool:
    if "*" not in text:
        return False

    header_seen = False
    timeout_count = 0
    for line in text.splitlines():
        if not header_seen and _TRACEROUTE_HEADER_RE.match(line):
            header_seen = True
        if _TRACEROUTE_TIMEOUT_RE.match(line):
            timeout_count += 1
        if header_seen and timeout_count >= 3:
            return True
    return False

def _classify_traceroute(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    i = 0
    while i < n:
        if _TRACEROUTE_TIMEOUT_RE.match(lines[i]):
            start = i
            while i < n and _TRACEROUTE_TIMEOUT_RE.match(lines[i]):
                i += 1
            end = i - 1
            if end - start + 1 >= 3:
                for j in range(start + 1, end):
                    keep[j] = False
        else:
            i += 1

    return keep, [0] * n, [0] * n

_SCLIENT_PKEY_RE = re.compile(r"^\s+a:PKEY: ")

def _detect_openssl_sclient(text: str) -> bool:
    if "CONNECTED(" not in text:
        return False

    has_connected = False
    has_result = False
    for line in text.splitlines():
        if line.startswith("CONNECTED("):
            has_connected = True
        if "Verify return code:" in line or "Certificate chain" in line:
            has_result = True
        if has_connected and has_result:
            return True

    return False

def _classify_openssl_sclient(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    stripped_lines = [line.strip() for line in lines]

    has_end_after = [False] * n
    seen_end = False
    for i in range(n - 1, -1, -1):
        has_end_after[i] = seen_end
        if stripped_lines[i] == "-----END CERTIFICATE-----":
            seen_end = True

    in_certificate = False
    for i, line in enumerate(lines):
        stripped = stripped_lines[i]
        if stripped == "-----BEGIN CERTIFICATE-----":
            in_certificate = has_end_after[i]
            continue
        if stripped == "-----END CERTIFICATE-----":
            in_certificate = False
            continue

        if in_certificate or _SCLIENT_PKEY_RE.match(line):
            keep[i] = False

    return keep, [0] * n, [0] * n

_IPCONFIG_ADAPTER_RE = re.compile(r"^\S.*\badapter\b.*:\s*$")

_IPCONFIG_DISCONNECTED_RE = re.compile(r"^\s+Media State[ .]*: Media disconnected\s*$")

def _detect_ipconfig(text: str) -> bool:
    if "Windows IP Configuration" not in text:
        return False
    return sum(1 for line in text.splitlines() if _IPCONFIG_ADAPTER_RE.match(line)) >= 4

def _classify_ipconfig(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    headers = [i for i, line in enumerate(lines) if _IPCONFIG_ADAPTER_RE.match(line)]
    disconnected_sections = []
    for position, start in enumerate(headers):
        end = headers[position + 1] if position + 1 < len(headers) else n
        if any(_IPCONFIG_DISCONNECTED_RE.match(line) for line in lines[start:end]):
            disconnected_sections.append((start, end))
    if len(disconnected_sections) < 3:
        return keep, [0] * n, [0] * n
    for start, end in disconnected_sections[1:]:
        for index in range(start + 1, end):
            keep[index] = False
    return keep, [0] * n, [0] * n

_NMAP_PORT_RE = re.compile(r"^\d{1,5}/(?:tcp|udp|sctp)\s+(\S+)\s")

def _detect_nmap(text: str) -> bool:
    if "Nmap scan report for" not in text:
        return False
    return sum(1 for line in text.splitlines() if _NMAP_PORT_RE.match(line)) >= 8

def _classify_nmap(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    i = 0
    while i < n:
        match = _NMAP_PORT_RE.match(lines[i])
        if match is None:
            i += 1
            continue
        state = match.group(1)
        start = i
        while i + 1 < n:
            next_match = _NMAP_PORT_RE.match(lines[i + 1])
            if next_match is not None and next_match.group(1) == state:
                i += 1
            else:
                break
        end = i
        if state != "open" and end - start + 1 >= 6:
            for index in range(start + 1, end):
                keep[index] = False
        i += 1
    return keep, [0] * n, [0] * n

_PSQL_RULE_RE = re.compile(r"^-+(?:\+-+)+\s*$")

def _pg_settings_layout(lines: list[str]) -> tuple[int, int] | None:
    for index in range(min(5, len(lines) - 1)):
        line = lines[index]
        if "|" not in line:
            continue
        cells = [cell.strip().lower() for cell in line.split("|")]
        source_positions = [position for position, cell in enumerate(cells) if cell == "source"]
        if len(source_positions) != 1:
            continue
        if _PSQL_RULE_RE.match(lines[index + 1]):
            return index, source_positions[0]
    return None

def _detect_pg_settings(text: str) -> bool:
    if "source" not in text or "| default" not in text:
        return False
    lines = text.splitlines()
    layout = _pg_settings_layout(lines)
    if layout is None:
        return False
    header_index, source_column = layout
    header = lines[header_index]
    data_rows = [
        line
        for line in lines[header_index + 2 :]
        if "|" in line and line.count("|") == header.count("|")
    ]
    if len(data_rows) < 20:
        return False
    default_rows = 0
    for line in data_rows:
        cells = line.split("|")
        if len(cells) > source_column and cells[source_column].strip() == "default":
            default_rows += 1
    return default_rows * 5 >= len(data_rows) * 3

def _classify_pg_settings(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    layout = _pg_settings_layout(lines)
    if layout is None:
        return keep, [0] * len(lines), [0] * len(lines)
    header_index, source_column = layout
    header = lines[header_index]
    dropped = 0
    for index in range(header_index + 2, len(lines)):
        line = lines[index]
        if "|" not in line or line.count("|") != header.count("|"):
            continue
        cells = line.split("|")
        if len(cells) > source_column and cells[source_column].strip() == "default":
            keep[index] = False
            dropped += 1
    if dropped < 10:
        return [True] * len(lines), [0] * len(lines), [0] * len(lines)
    return keep, [0] * len(lines), [0] * len(lines)
