"""Test-runner orchestration, git/k8s/meta families and the agent-adapter entry point.

Byte-identical strangler S4a relocation from agent_formats: pytest/jest/go/cargo/
dotnet/gradle test-output detection, git status/log families, indexed lists,
status tables, and ``apply_agent_adapters`` — the one entry point compress_context calls.
"""
from __future__ import annotations

import re
from typing import TypedDict, cast

from ..analysis.fingerprints import is_diagnostic_line
from ..foundation.content_cache import _engine_version, content_memo
from ..foundation.gap_kind import call_gap_marker
from ..foundation.scan_cache import _scan_cached
from ..foundation.text import _DIGITS_RE

from .detectors import (
    _grouped_grep_parsed,
    detect_unified_diff,
)
from .diff import (
    AdapterResult,
    GapMarker,
    _matcher_for,
    adapt_unified_diff,
)
from .families_build import (
    _NPM_AUDIT_SEVERITY_RE,
    _classify_ansible,
    _classify_apt_upgradable,
    _classify_bundle_assets,
    _classify_cmake,
    _classify_docker_build,
    _classify_npm_audit,
    _classify_npm_tree,
    _keep_npm_tree_paths,
    _npm_audit_blocks,
    _npm_tree_parents,
    _classify_package_install,
    _classify_pip_install,
    _classify_requirements,
    _classify_rust_build,
    _classify_terraform_plan,
    _detect_ansible,
    _detect_apt_upgradable,
    _detect_bundle_assets,
    _detect_cmake,
    _detect_docker_build,
    _detect_npm_audit,
    _detect_npm_tree,
    _detect_package_install,
    _detect_pip_install,
    _detect_requirements,
    _detect_rust_build,
    _detect_terraform_plan,
    _terraform_plan_blocks,
)
from .families_network import (
    _classify_curl_verbose,
    _classify_ipconfig,
    _classify_nmap,
    _classify_openssl_sclient,
    _classify_pg_settings,
    _classify_ping,
    _classify_progress,
    _classify_rollout_wait,
    _classify_traceroute,
    _classify_zero_rows,
    _detect_curl_verbose,
    _detect_ipconfig,
    _detect_nmap,
    _detect_openssl_sclient,
    _detect_pg_settings,
    _detect_ping,
    _detect_progress,
    _detect_rollout_wait,
    _detect_traceroute,
    _detect_zero_rows,
)
from .families_system import (
    _LINE_CAP,
    _PS_CPU_HIGH,
    _PS_MEM_HIGH,
    _classify_docker_ps,
    _classify_env_dump,
    _classify_lint,
    _classify_macos_log,
    _classify_msi_log,
    _classify_netstat,
    _classify_ps_aux,
    _classify_ps_error,
    _classify_ps_table,
    _classify_slowlog,
    _classify_systemd_blame,
    _slowlog_entry_starts,
    _classify_vmstat,
    _detect_docker_ps,
    _detect_env_dump,
    _detect_lint,
    _detect_macos_log,
    _detect_msi_log,
    _detect_netstat,
    _detect_ps_aux,
    _detect_ps_error,
    _detect_ps_table,
    _detect_slowlog,
    _detect_systemd_blame,
    _detect_vmstat,
)
from .grep import (
    _inlines,
    adapt_grep_lines,
)

# ``.{1,512}?}`` bounds the captured section name: pytest headers are short,
# and an unbounded ``.+?`` let a giant ``=== ... ===`` line feed quadratic
# backtracking into ``_PYTEST_KNOWN_HDR_RE``/``_PYTEST_SUMMARY_RE``.
_PYTEST_HDR_RE = re.compile(r"^={3,} (.{1,512}?) ={3,}$")

_PYTEST_SUMMARY_RE = re.compile(
    r"\b\d+ (?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)\b.*\bin [\d.]+s"
)

_PYTEST_Q_SUMMARY_RE = re.compile(
    r"^\d+ (?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)\b.*\bin [\d.]+s"
)

_PYTEST_PROGRESS_RE = re.compile(r"^\S+\s+([.FEsxX]+)(?:\s+\[\s*\d+%\])?$")

# Bounds sit far above any real ``path::testid STATUS`` line; unbounded
# ``\S+``/``.*`` rescanned long non-space runs quadratically.
_PYTEST_VERBOSE_RE = re.compile(
    r"^\S{1,1024}::\S.{0,2048}\s(PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\b")

_JEST_BLOCK_RE = re.compile(r"^\s*● (?!Console\b)")

_JEST_SUMMARY_RE = re.compile(
    r"^(?:Test Suites|Tests|Snapshots|Time|Ran all test suites|Test Files)\b"
)

_JEST_TICK_RE = re.compile(r"^\s*[✓✔√]\s")

_JEST_SUITE_LINE_RE = re.compile(r"^\s?(PASS|FAIL) {1,2}\S+\.(?:test|spec)\.[cm]?[jt]sx?\b")

_GO_PKG_RE = re.compile(r"^(?:ok|FAIL|\?)\s+\S+(?:\s|$)")

_CARGO_OK_RE = re.compile(r"^test \S.* \.\.\. ok$")

_CARGO_TEST_RE = re.compile(r"^test \S.* \.\.\. (?:ok|FAILED|ignored(?:, .*)?)$")

_CARGO_RUNNING_RE = re.compile(r"^running \d+ tests?$")

_GO_RESULT_RE = re.compile(r"^(?:ok|FAIL)\s+\S+\s+(?:[\d.]+s|\(cached\))")

_PYTEST_START_RE = re.compile(r"^={3,} test session starts ={3,}$")

_PYTEST_FINAL_RE = re.compile(
    r"^={3,} .*\b\d+ (?:passed|failed|errors?|skipped)\b.* in [\d.]+s.* ={3,}$"
)

_GRADLE_TASK_RE = re.compile(r"^> Task :\S+(?:\s+(UP-TO-DATE|NO-SOURCE|FROM-CACHE|SKIPPED))?$")

_GRADLE_END_RE = re.compile(r"^(?:BUILD (?:SUCCESSFUL|FAILED)\b|FAILURE: Build failed|\d+ tests? completed)")

_GRADLE_TEST_RE = re.compile(r"^\S.* > \S.*\b(PASSED|FAILED|SKIPPED)$")

_RSPEC_SUMMARY_RE = re.compile(r"^\d+ examples?, \d+ failures?")

_RSPEC_PROGRESS_RE = re.compile(r"^[.F*]+$")
_RSPEC_ERROR_HEADER_RE = re.compile(
    r"^[A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)*(?:Error|Exception):$"
)
_RSPEC_EXCEPTION_CLASS_RE = re.compile(
    r"^[A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)*:$"
)

_PHPUNIT_HEAD_RE = re.compile(r"^PHPUnit \d[\w.]* by Sebastian Bergmann")

_PHPUNIT_PROGRESS_RE = re.compile(r"^([.FEWRSIND]+)(?:\s+\d+\s*/\s*\d+\s*\(\s*\d+%\))?$")

_DOTNET_SUMMARY_RE = re.compile(r"^\s*(?:Passed|Failed)!\s+-\s+Failed:\s+\d+")

_DOTNET_PASSED_RE = re.compile(r"^\s+Passed \S+")

_K8S_EVENTS_HDR_RE = re.compile(r"^\s*Type\s+Reason\s+Age\s+From\s+Message\s*$")

_K8S_KEEP_TOP = frozenset({
    "Name", "Namespace", "Node", "Status", "Reason", "Message", "Controlled By", "Roles", "Type",
    "Priority Class Name", "IP", "Start Time", "Taints", "Unschedulable", "Non-terminated Pods",
    "Replicas", "Pods Status", "Pods Statuses", "Completions", "Parallelism", "Backoff Limit",
    "Completed At",
})

_K8S_KEEP_CONTAINER = frozenset({
    "Image", "State", "Reason", "Exit Code", "Signal", "Message", "Last State", "Ready", "Restart Count",
    "Started", "Finished", "Command", "Args",
})

_K8S_KEEP_SECTIONS = frozenset({"Conditions", "Capacity", "Allocatable", "Allocated resources", "Addresses"})
_K8S_POSITIVE_COND_TYPES = frozenset({
    "Ready",
    "ContainersReady",
    "Initialized",
    "PodScheduled",
    "PodReadyToStartContainers",
    "PodHasNetwork",
    "Available",
    "Progressing",
    "Complete",
    "Synced",
    "Healthy",
    "Accepted",
    "Programmed",
    "ResolvedRefs",
    "Reconciled",
    "Established",
    "NamesAccepted",
    "Valid",
    "Bound",
    "Attached",
    "Connected",
    "Configured",
    "Scheduled",
    "UpToDate",
})
_K8S_POSITIVE_COND_SUFFIX_RE = re.compile(
    r"(?<!Un)(?<!Not)(?:Ready|Available|Healthy|Synced|Accepted|Programmed"
    r"|Initialized|Scheduled|Complete|Reconciled|Established|Valid)$"
)
_K8S_COND_FAIL_RE = re.compile(
    r"(?:NotReady|Unready|Unavailable|Unschedulable|Unhealthy|NotInitialized|NotFound"
    r"|DeadlineExceeded|TimedOut|BackoffLimitExceeded|BackOff|CrashLoop|OOMKilled"
    r"|ErrImagePull|ImagePullBackOff|Insufficient|Degraded|Evicted)"
    r"|(?<!No)(?:Failed|Error)"
    r"|(?<!\bno )(?<!\bNo )\b(?:unready|unavailable|unschedulable|unhealthy|timed out|timeout"
    r"|failed|failure|error|refused|denied|rejected|exceeded|insufficient|forbidden"
    r"|unauthorized|degraded|invalid|missing|unreachable)\b"
)


def _is_k8s_positive_condition(cond_type: str) -> bool:
    return (
        cond_type in _K8S_POSITIVE_COND_TYPES
        or _K8S_POSITIVE_COND_SUFFIX_RE.search(cond_type) is not None
    )

_SUREFIRE_RUN_RE = re.compile(r"^(?:\[(?:INFO|ERROR|WARNING)\] )?Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: \d+")

_SUREFIRE_RUNNING_RE = re.compile(r"^(?:\[INFO\] )?Running (\S+)$")
_SUREFIRE_IN_RE = re.compile(r" --? in (\S+)$")

_RUNNER_HINT_RE = re.compile(
    r"test result: |Test Suites:|--- (?:PASS|FAIL):|=== RUN |^(?:ok|FAIL)\s|==="
    r"|\d (?:passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?)\b"
    r"|> Task :|Tests run: |\d examples?, |PHPUnit |, Assertions: |Failed:|^Events:"
    r"|LAST SEEN\s+TYPE\s+REASON|NAME\s+READY\s+STATUS\s+RESTARTS|^\s?(?:PASS|FAIL) {1,2}\S+\.(?:test|spec)\.",
    re.MULTILINE,
)

_K8S_GET_EVENTS_HDR_RE = re.compile(r"^(?:NAMESPACE\s+)?LAST SEEN\s+TYPE\s+REASON\s+\S")

_K8S_GET_PODS_HDR_RE = re.compile(r"^(?:NAMESPACE\s+)?NAME\s+READY\s+STATUS\s+RESTARTS\s+AGE\b")

_K8S_GET_PODS_ROW_RE = re.compile(r"^\S+\s+(?:\S+\s+)?\d+/\d+\s+\S+\s+\d+")

_GIT_STATUS_SECTION_RE = re.compile(r"^(?:Changes to be committed|Changes not staged for commit|Untracked files|Unmerged paths):$")

_GIT_STATUS_HINT_RE = re.compile(r'^\s+\(use "git ')

_GIT_STATUS_CONFLICT_RE = re.compile(r"^\t(?:both (?:modified|added|deleted)|deleted by (?:us|them)|added by (?:us|them)):")

_GIT_STATUS_KEEP_PER_SECTION = 3

def _detect_git_status(text: str) -> bool:
    lines = text.splitlines()
    non_blank = [line for line in lines if line.strip()]
    if not any(
        line.startswith(("On branch ", "HEAD detached "))
        for line in non_blank[:3]
    ):
        return False
    if not any(_GIT_STATUS_SECTION_RE.match(line) for line in lines):
        return False
    if sum(1 for line in lines if line.startswith("\t")) < 10:
        return False
    return True

def _classify_git_status(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep: list[bool] = []
    in_section = False
    unmerged_section = False
    entry_count = 0

    for line in lines:
        if _GIT_STATUS_SECTION_RE.match(line):
            in_section = True
            unmerged_section = line == "Unmerged paths:"
            entry_count = 0
            keep.append(True)
            continue

        if _GIT_STATUS_HINT_RE.match(line):
            keep.append(False)
            continue

        if in_section and line.startswith("\t"):
            entry_count += 1
            if (
                unmerged_section
                or _GIT_STATUS_CONFLICT_RE.match(line)
                or entry_count <= _GIT_STATUS_KEEP_PER_SECTION
            ):
                keep.append(True)
            else:
                keep.append(False)
            continue

        keep.append(True)

    return keep, [0] * len(lines), [0] * len(lines)

_PLAYWRIGHT_RUNNING_RE = re.compile(r"^Running \d+ tests? using \d+ workers?\b")

_PLAYWRIGHT_PASS_RE = re.compile(r"^\s*(?:\u2713|\u2714|ok)\s+\d+\s+(?:\[[^\]]+\]\s+\u203a\s+)?\S+:\d+:\d+\s+\u203a")

def _detect_playwright(text: str) -> bool:
    non_blank = [line for line in text.splitlines() if line.strip()]
    if not any(_PLAYWRIGHT_RUNNING_RE.match(line.strip()) for line in non_blank[:20]):
        return False
    return sum(1 for line in text.splitlines() if _PLAYWRIGHT_PASS_RE.match(line)) >= 3

def _classify_playwright(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    for i, line in enumerate(lines):
        if _PLAYWRIGHT_PASS_RE.match(line) and "(retry #" not in line:
            keep[i] = False
    return keep, [0] * len(lines), [0] * len(lines)

_TOP_SUMMARY_RE = re.compile(r"^top - \d{1,2}:\d{2}:\d{2} up ")

_TOP_HEADER_RE = re.compile(r"^\s*PID\s+USER\s+PR\s+NI\s+VIRT\s+RES\s+SHR\s+S\s+%CPU\s+%MEM\s+TIME\+\s+COMMAND\s*$")

def _detect_top(text: str) -> bool:
    lines = text.splitlines()
    first = next((line for line in lines if line.strip()), None)
    if first is None or not _TOP_SUMMARY_RE.match(first):
        return False
    header_idx = next((i for i, line in enumerate(lines) if _TOP_HEADER_RE.match(line)), None)
    if header_idx is None:
        return False
    return sum(1 for line in lines[header_idx + 1:] if line.strip()) >= 10

def _classify_top(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    in_rows = False
    current_rows: list[tuple[int, float, float, str]] = []

    def _finalize(rows: list[tuple[int, float, float, str]]) -> None:
        if not rows:
            return
        max_cpu = max(cpu for _, cpu, _, _ in rows)
        max_mem = max(mem for _, _, mem, _ in rows)
        max_cpu_idx = next(idx for idx, cpu, _, _ in rows if cpu == max_cpu)
        max_mem_idx = next(idx for idx, _, mem, _ in rows if mem == max_mem)
        for idx, cpu, mem, state in rows:
            if (
                cpu >= _PS_CPU_HIGH
                or mem >= _PS_MEM_HIGH
                or state.startswith(("Z", "D"))
                or idx == max_cpu_idx
                or idx == max_mem_idx
            ):
                keep[idx] = True
            else:
                keep[idx] = False

    for i, line in enumerate(lines):
        if _TOP_HEADER_RE.match(line):
            _finalize(current_rows)
            current_rows = []
            in_rows = True
            continue
        if _TOP_SUMMARY_RE.match(line):
            _finalize(current_rows)
            current_rows = []
            in_rows = False
            continue
        if in_rows and line.strip():
            parts = line.split(None, 11)
            if len(parts) == 12:
                try:
                    cpu = float(parts[8])
                    mem = float(parts[9])
                except ValueError:
                    continue
                if not (0 <= cpu < float("inf") and 0 <= mem < float("inf")):
                    return [True] * len(lines), [0] * len(lines), [0] * len(lines)
                current_rows.append((i, cpu, mem, parts[7]))

    _finalize(current_rows)
    return keep, [0] * len(lines), [0] * len(lines)

_INDEXED_ITEM_RE = re.compile(r"^\s+\[\d{1,4}\]: \S")

def _detect_indexed_list(text: str) -> bool:
    if "]: " not in text:
        return False
    run = 0
    for line in text.splitlines():
        if _INDEXED_ITEM_RE.match(line):
            run += 1
            if run >= 8:
                return True
        else:
            run = 0
    return False

def _classify_indexed_list(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    i = 0
    while i < n:
        if _INDEXED_ITEM_RE.match(lines[i]):
            start = i
            while i < n and _INDEXED_ITEM_RE.match(lines[i]):
                i += 1
            end = i
            if end - start >= 8:
                for index in range(start + 2, end - 1):
                    keep[index] = False
        else:
            i += 1
    return keep, [0] * n, [0] * n

def detect_test_runner_uncached(text: str) -> str | None:
    """``"cargo"``, ``"go"``, ``"jest"``, ``"pytest"``, ``"gradle"``, ``"rspec"``,
    ``"phpunit"``, ``"dotnet"``, ``"lint"``, ``"slowlog"``, ``"env_dump"``,
    ``"terraform_plan"``, ``"bundle_assets"``, ``"ansible"``, ``"pip_install"``, ``"rust_build"``, ``"git_status"``, ``"package_install"``, ``"ps_aux"``, ``"docker_ps"``, ``"requirements"``, ``"npm_audit"``, ``"playwright"``, ``"top"``, ``"cmake"``, ``"npm_tree"``, ``"curl_verbose"``, ``"rollout_wait"``, ``"systemd_blame"``, ``"zero_rows"``, ``"ping"``, ``"progress"``, ``"traceroute"``, ``"openssl_sclient"``, ``"ps_table"``, ``"ps_error"``, ``"msi_log"``, ``"netstat"``, ``"ipconfig"``, ``"indexed_list"``, ``"nmap"``, ``"pg_settings"``, ``"macos_log"``, ``"vmstat"``, ``"apt_upgradable"`` or ``"kubectl"`` for recognised output.

    Vitest-style ``Tests  N passed`` output is left to the legacy path.
    One pass over the lines, each capped at ``_LINE_CAP`` characters (a long
    line with many ``N passed`` fragments made the old whole-text regex cubic).
    """
    if _RUNNER_HINT_RE.search(text) is None:
        return _detect_non_runner_format(text)
    running = cargo_result = jest_suites = jest_tests = go = pytest_open = pytest_sum = False
    cargo_test = False
    gradle_task = gradle_end = rspec = phpunit = dotnet = pytest_q = pytest_prog = False
    first = None
    surefire_run = surefire_running = False
    k8s_events = False
    jest_badge = 0
    jest_badge_fail = False
    jest_block = False
    for ln in text.split("\n"):
        if len(ln) > _LINE_CAP:
            continue
        if first is None and ln.strip():
            first = ln
        if ln[:6].lstrip().startswith(("PASS", "FAIL")):
            m = _JEST_SUITE_LINE_RE.match(ln)
            if m:
                jest_badge += 1
                if m.group(1) == "FAIL":
                    jest_badge_fail = True
        if not jest_block and "●" in ln and _JEST_BLOCK_RE.match(ln):
            jest_block = True
        if not gradle_task and ln.startswith("> Task :") and _GRADLE_TASK_RE.match(ln):
            gradle_task = True
        if not gradle_end and (ln[:1] in ("B", "F") or ln[:1].isdigit()) and _GRADLE_END_RE.match(ln):
            gradle_end = True
        if not rspec and ln[:1].isdigit() and _RSPEC_SUMMARY_RE.match(ln):
            rspec = True
        if not phpunit and (ln.startswith("PHPUnit ") and _PHPUNIT_HEAD_RE.match(ln) or ln.startswith("Tests: ") and ", Assertions: " in ln):
            phpunit = True
        if not dotnet and "Failed:" in ln and _DOTNET_SUMMARY_RE.match(ln):
            dotnet = True
        if not pytest_q and ln.lstrip()[:1].isdigit() and _PYTEST_Q_SUMMARY_RE.match(ln.strip()):
            pytest_q = True
        if not pytest_prog and _PYTEST_PROGRESS_RE.match(ln):
            pytest_prog = True
        if not k8s_events and ln.startswith("Events:"):
            k8s_events = True
        if not surefire_run and "Tests run: " in ln and _SUREFIRE_RUN_RE.match(ln):
            surefire_run = True
        if not surefire_running and "Running " in ln and _SUREFIRE_RUNNING_RE.match(ln):
            surefire_running = True
        if not cargo_test and _CARGO_TEST_RE.match(ln):
            cargo_test = True
        if ln.startswith("running ") and _CARGO_RUNNING_RE.match(ln):
            running = True
        elif ln.startswith("test result: "):
            cargo_result = True
        elif ln.startswith("Test Suites:") and ln[12:13] in (" ", "\t"):
            jest_suites = True
        elif ln.startswith("Tests:") and ln[6:7] in (" ", "\t"):
            jest_tests = True
        elif ln.startswith(("--- PASS:", "--- FAIL:", "=== RUN ")) or _GO_RESULT_RE.match(ln):
            go = True
        elif ln.startswith("===="):
            if _PYTEST_START_RE.match(ln):
                pytest_open = True
            elif _PYTEST_FINAL_RE.match(ln):
                pytest_sum = True
    if (running or cargo_test) and cargo_result:
        return "cargo"
    if jest_suites and jest_tests:
        return "jest"
    if jest_badge >= 3 and jest_badge_fail and jest_block:
        return "jest"
    if go:
        return "go"
    if gradle_task and gradle_end:
        return "gradle"
    if surefire_run and surefire_running:
        return "maven"
    if rspec:
        return "rspec"
    if phpunit:
        return "phpunit"
    if dotnet:
        return "dotnet"
    if pytest_open or pytest_sum or (pytest_q and pytest_prog):
        return "pytest"
    if first is not None and first.startswith("Name:") and k8s_events:
        return "kubectl"
    if first is not None and _K8S_GET_EVENTS_HDR_RE.match(first):
        seen = 0
        for ln in text.split("\n", 50):
            if not ln.strip():
                continue
            if seen == 0 and not _K8S_GET_EVENTS_HDR_RE.match(ln):
                break
            seen += 1
            if seen == 3:
                return "kubectl_events"
    if first is not None and _K8S_GET_PODS_HDR_RE.match(first):
        rows = 0
        for ln in text.split("\n", 50):
            if not ln.strip():
                continue
            if rows == 0:
                if not _K8S_GET_PODS_HDR_RE.match(ln):
                    break
                rows = 1
                continue
            if _K8S_GET_PODS_ROW_RE.match(ln):
                rows += 1
                if rows == 3:
                    return "kubectl_pods"
            else:
                break
    return _detect_non_runner_format(text)

def _classify_kubectl_pods(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    header_idx = None
    for i, line in enumerate(lines):
        if line.strip():
            header_idx = i
            break
    if header_idx is None:
        return [False] * n, [0] * n, [0] * n
    keep[header_idx] = True

    healthy = []
    for i, line in enumerate(lines):
        if i == header_idx or not line.strip():
            continue
        if not _K8S_GET_PODS_ROW_RE.match(line):
            keep[i] = True
            continue

        tokens = line.split()
        ready_idx = None
        for j, tok in enumerate(tokens):
            if re.fullmatch(r"\d+/\d+", tok):
                ready_idx = j
                break
        if ready_idx is None or ready_idx + 2 >= len(tokens):
            keep[i] = True
            continue

        ready = tokens[ready_idx]
        status = tokens[ready_idx + 1]
        restarts_token = tokens[ready_idx + 2]
        if not re.fullmatch(r"\d+", restarts_token):
            keep[i] = True
            continue

        try:
            x, y = (int(part) for part in ready.split("/"))
            restarts = int(restarts_token)
        except ValueError:
            keep[i] = True
            continue

        if (
            status not in {"Running", "Completed", "Succeeded"}
            or (status == "Running" and x != y)
            or restarts > 0
        ):
            keep[i] = True
        elif status == "Running" and x == y and restarts == 0:
            healthy.append(i)

    if healthy:
        keep[healthy[0]] = True
        keep[healthy[-1]] = True

    return keep, [0] * n, [0] * n

def _render_kept(
    lines: list[str],
    keep: list[bool],
    tests: list[int],
    suites: list[int],
    gap_marker: GapMarker | None,
    total: int,
    captured: list[int] | None = None,
    other_label: str | None = None,
) -> str:
    out: list[str] = []
    run: list[int] = []

    def flush() -> None:
        if not run:
            return
        n_tests = sum(tests[i] for i in run)
        n_suites = sum(suites[i] for i in run)
        omitted = len("\n".join(lines[i] for i in run))
        if gap_marker is not None:
            dropped = "\n".join(lines[i] for i in run)
            if omitted and dropped.strip():
                gap_kind = (
                    "tests" if n_tests else "suites" if n_suites
                    else "captured" if captured is not None and any(captured[i] for i in run)
                    else "other"
                )
                marker = str(call_gap_marker(gap_marker, omitted, total, gap_kind))
                if _inlines(gap_marker, marker, dropped):
                    out.extend(lines[i] for i in run)
                else:
                    out.append(marker)
        elif n_tests:
            out.append(f"[… {n_tests} passing {'test' if n_tests == 1 else 'tests'} omitted …]")
        elif n_suites:
            out.append(f"[… {n_suites} passing {'suite' if n_suites == 1 else 'suites'} omitted …]")
        elif captured is not None and any(captured[i] for i in run):
            n_captured = sum(1 for i in run if lines[i].strip())
            if n_captured:
                out.append(f"[… {n_captured} captured lines omitted …]")
        elif other_label is not None:
            n_other = sum(1 for i in run if lines[i].strip())
            if n_other:
                out.append(f"[… {n_other} {other_label} omitted …]")
        run.clear()

    for i, ln in enumerate(lines):
        if keep[i]:
            flush()
            out.append(ln)
        else:
            run.append(i)
    flush()
    return "\n".join(out)

_PYTEST_KNOWN_HDR_RE = re.compile(
    r"test session starts|warnings? summary(?: \(final\))?|passes|xfailures|xpasses"
    r"|slowest(?: \d+)? durations|rerun test summary info|short test summary info"
    r"|failures|errors|no tests ran(?: in [\d.]+s(?:\s*\([^)]+\))?)?",
    re.IGNORECASE,
)

_PYTEST_FAILURE_WORD_RE = re.compile(
    r"\b(?:errors?|failed|failures?|traceback|exceptions?|fatal|panic)\b|Error\b",
    re.IGNORECASE,
)

_PYTEST_CAPTURED_HDR_RE = re.compile(
    r"^-{3,} Captured (?:log|stdout|stderr) (?:setup|call|teardown) -{3,}$"
)

_PYTEST_RULE_HDR_RE = re.compile(r"^[=-]{3,}\s.*\s[=-]{3,}$|^[=-]{3,}$")

_PYTEST_TEST_BLOCK_HDR_RE = re.compile(r"^_{3,} .+ _{3,}$")

_PYTEST_LOG_LEVEL_RE = re.compile(r"^(WARNING|ERROR|CRITICAL|FATAL)\b")

def _classify_pytest(lines: list[str]) -> tuple[list[bool], list[int], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    tests = [0] * n
    suites = [0] * n
    captured = [0] * n
    # "" (before the first header, and after the final summary) keeps what it
    # does not recognise: `make`/`tox`/compiler output around a pytest run
    # carries the errors that explain the run ("make: *** [test] Error 1").
    section = ""
    i = 0
    while i < n:
        ln = lines[i]
        m = _PYTEST_HDR_RE.match(ln)
        if m:
            name = m.group(1).lower()
            if _PYTEST_SUMMARY_RE.search(name):
                keep[i] = True
                section = ""
            elif name in {"failures", "errors"} or name.startswith("short test summary"):
                keep[i] = True
                section = "keep"
            elif section == "keep" and not _PYTEST_KNOWN_HDR_RE.fullmatch(name):
                keep[i] = True  # captured output inside a failure block
            else:
                section = "drop"
            i += 1
            continue
        if section == "keep":
            if _PYTEST_CAPTURED_HDR_RE.match(ln):
                keep[i] = True
                j = i + 1
                # A captured section runs to the next rule, test-block header
                # or pytest section header; captured stdout may hold blank
                # lines, so a blank line does not end it.
                while j < n:
                    nxt = lines[j]
                    if (
                        _PYTEST_RULE_HDR_RE.match(nxt)
                        or _PYTEST_TEST_BLOCK_HDR_RE.match(nxt)
                        or _PYTEST_HDR_RE.match(nxt)
                    ):
                        break
                    j += 1
                body_start = i + 1
                body_end = j
                while body_end > body_start and not lines[body_end - 1].strip():
                    body_end -= 1  # trailing blank lines separate the next block
                if body_end - body_start > 6:
                    from ..analysis.fingerprints import error_fingerprints

                    keep_idx = set()
                    for k in (body_start, body_end - 1):  # first and last line
                        if body_start <= k < body_end:
                            keep_idx.add(k)
                    for k in range(body_start, body_end):
                        if k in keep_idx:
                            keep[k] = True
                        else:
                            line = lines[k]
                            if error_fingerprints(line) or _PYTEST_LOG_LEVEL_RE.match(line):
                                keep[k] = True
                            else:
                                keep[k] = False
                                captured[k] = 1
                else:
                    for k in range(body_start, body_end):
                        keep[k] = True
                for k in range(body_end, j):
                    keep[k] = True  # the blank separator lines, as before
                i = j
                continue
            keep[i] = True
            i += 1
            continue
        if _PYTEST_Q_SUMMARY_RE.match(ln.strip()):
            keep[i] = True
            i += 1
            continue
        v = _PYTEST_VERBOSE_RE.match(ln)
        if v:
            if v.group(1) in {"FAILED", "ERROR"}:
                keep[i] = True
            else:
                tests[i] = 1
            i += 1
            continue
        p = _PYTEST_PROGRESS_RE.match(ln)
        if p:
            if "F" in p.group(1) or "E" in p.group(1):
                keep[i] = True  # names the file a failure is in (--tb=no has no block)
            else:
                tests[i] = p.group(1).count(".")
            i += 1
            continue
        if (section == "" and ln.strip()) or (
            section == "drop" and _PYTEST_FAILURE_WORD_RE.search(ln)
        ):
            keep[i] = True
        i += 1
    return keep, tests, suites, captured

def _classify_jest(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    tests = [0] * n
    suites = [0] * n
    in_block = False
    for i, ln in enumerate(lines):
        if _JEST_BLOCK_RE.match(ln):
            in_block = True
            keep[i] = True
        elif ln.lstrip(" ")[:5] in ("PASS ", "FAIL ") and len(ln) - len(ln.lstrip(" ")) <= 1:
            in_block = False
            if ln.lstrip(" ").startswith("FAIL "):
                keep[i] = True
            else:
                suites[i] = 1
        elif _JEST_SUMMARY_RE.match(ln) or ln.startswith(("Summary of all failing", "Snapshot Summary")):
            in_block = False
            keep[i] = True
        elif re.match(r"^\s*● Console\b", ln):
            in_block = False
        elif re.match(r"^\s*› ", ln) or in_block:
            keep[i] = True
        elif _JEST_TICK_RE.match(ln):
            tests[i] = 1
        elif ln.strip() and ln[:1] not in (" ", "\t"):
            # An unindented line outside every block ("npm ERR! Test failed",
            # a build error printed around the run) is not jest's own report.
            keep[i] = True
    return keep, tests, suites

_GO_PKG_OK_RE = re.compile(r"^ok\s+(\S+)\s+(?:[\d.]+s|\(cached\))")

_GO_PKG_NOTEST_RE = re.compile(r"^\?\s+\S+\s+\[no test files\]")

_GO_PKG_FOLD_MIN = 5

_GO_EVENT_RE = re.compile(r"^=== (?:RUN|PAUSE|CONT|NAME)\s+(\S+)")

_GO_RESULT_NAME_RE = re.compile(r"^--- (?:PASS|SKIP|FAIL): (\S+)")

def _go_take_pending(pending: dict[str | None, list[int]], name: str | None) -> list[int]:
    """Remove and return the log lines of ``name`` and its subtests, with the
    lines no ``=== `` line attributed. An unreadable name takes everything."""
    taken: list[int] = []
    for key in list(pending):
        if name is None or key is None or key == name or key.startswith(name + "/"):
            taken.extend(pending.pop(key))
    return taken

def _classify_go(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    fold_pkgs = sum(1 for ln in lines if _GO_PKG_OK_RE.match(ln)) >= _GO_PKG_FOLD_MIN
    keep = [True] * n
    tests = [0] * n
    suites = [0] * n
    # Indented log lines, by the test the last `=== ` line named. With
    # t.Parallel() the output of several tests interleaves, so a `--- PASS:`
    # may only drop the lines of the test it names.
    pending: dict[str | None, list[int]] = {}
    current: str | None = None
    dropping = False  # inside the indented children of a passing/skipped test
    failed = False  # inside the indented children of a failed test
    for i, ln in enumerate(lines):
        indented = ln[:1] in {" ", "\t"}
        if ln.startswith(("--- PASS:", "--- SKIP:")):
            named = _GO_RESULT_NAME_RE.match(ln)
            for j in _go_take_pending(pending, named.group(1) if named else None):
                keep[j] = False  # `t.Log` output of a test that passed
            keep[i] = False
            tests[i] = 1 if ln.startswith("--- PASS:") else 0
            dropping = True
            failed = False
        elif ln.startswith("--- FAIL:"):
            named = _GO_RESULT_NAME_RE.match(ln)
            _go_take_pending(pending, named.group(1) if named else None)
            dropping = False
            failed = True
        elif ln.startswith("=== "):
            keep[i] = False  # RUN / PAUSE / CONT / NAME
            event = _GO_EVENT_RE.match(ln)
            current = event.group(1) if event else None
            dropping = False
            failed = False
        elif ln == "PASS":
            keep[i] = False
            pending = {}
            dropping = False
            failed = False
        elif indented and dropping:
            keep[i] = False
            if ln.lstrip().startswith("--- PASS:"):
                tests[i] = 1
        elif indented and failed:
            # Subtest results under a failed test: the failures stay, a
            # passing sibling is counted like any other passing test.
            if ln.lstrip().startswith(("--- PASS:", "--- SKIP:")):
                keep[i] = False
                tests[i] = 1 if ln.lstrip().startswith("--- PASS:") else 0
        elif indented:
            pending.setdefault(current, []).append(i)
        elif fold_pkgs and _GO_PKG_OK_RE.match(ln):
            m = cast("re.Match[str]", _GO_PKG_OK_RE.match(ln))  # the elif guard already matched
            keep[i] = False
            suites[i] = 1
            pending = {}
            dropping = False
            failed = False
            if i > 0 and keep[i - 1] and lines[i - 1] == f"# {m.group(1)}":
                keep[i - 1] = False
        elif fold_pkgs and _GO_PKG_NOTEST_RE.match(ln):
            keep[i] = False
            pending = {}
            dropping = False
            failed = False
        else:
            pending = {}
            dropping = False
            failed = False
    return keep, tests, suites

_CARGO_PANIC_RE = re.compile(r"^thread '[^']*' (?:\(\d+\) )?panicked at ")

def _classify_cargo(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    tests = [0] * n
    suites = [0] * n
    in_failures = False
    in_error = False  # a compiler/cargo `error...` diagnostic, up to its blank line
    in_panic = False  # a panic report printed between the test rows (`--nocapture`)
    for i, ln in enumerate(lines):
        if in_failures:
            keep[i] = True
            if ln.startswith("test result:"):
                in_failures = False
            continue
        if in_error:
            if ln.strip():
                keep[i] = True
                continue
            in_error = False
        if in_panic:
            if ln.strip() and not ln.startswith("test "):
                keep[i] = True
                continue
            in_panic = False
        if ln == "failures:":
            in_failures = True
            keep[i] = True
        elif ln.startswith(("test result:", "running ", "     Running ", "   Doc-tests ")) or (
            ln.startswith("---- ") and ln.endswith(" ----")
        ):
            keep[i] = True
        elif _CARGO_OK_RE.match(ln):
            tests[i] = 1
        elif ln.startswith("test ") and ln.endswith("FAILED"):
            keep[i] = True
        elif ln.startswith(("error:", "error[")):
            # `error[E0432]: unresolved import`, `error: could not compile`,
            # `error: test failed, to rerun pass ...`: never reduced away.
            keep[i] = True
            in_error = True
        elif ln == "Caused by:":
            # cargo's reason for the `error:` above it, after a blank line:
            # the exit signal of a test binary that crashed.
            keep[i] = True
            in_error = True
        elif _CARGO_PANIC_RE.match(ln):
            keep[i] = True
            in_panic = True
    return keep, tests, suites

def _classify_maven(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    pending_by_cls: dict[str, list[int]] = {}
    pending_stack: list[tuple[str, int]] = []
    consumed: set[int] = set()
    for i, ln in enumerate(lines):
        rm = _SUREFIRE_RUNNING_RE.match(ln)
        if rm:
            cls = rm.group(1)
            pending_by_cls.setdefault(cls, []).append(i)
            pending_stack.append((cls, i))
            continue
        m = _SUREFIRE_RUN_RE.match(ln)
        if m:
            if "Time elapsed" in ln:
                in_m = _SUREFIRE_IN_RE.search(ln)
                run_idx: int | None = None
                if in_m:
                    idxs = pending_by_cls.get(in_m.group(1))
                    if idxs:
                        run_idx = idxs.pop()
                        consumed.add(run_idx)
                else:
                    while pending_stack:
                        cls, idx = pending_stack.pop()
                        if idx not in consumed:
                            consumed.add(idx)
                            idxs = pending_by_cls.get(cls)
                            if idxs and idxs[-1] == idx:
                                idxs.pop()
                            run_idx = idx
                            break
                failures = m.group(2)
                errors = m.group(3)
                if failures == "0" and errors == "0":
                    keep[i] = False
                    tests[i] = int(m.group(1))
                    if run_idx is not None:
                        keep[run_idx] = False
                        suites[run_idx] = 1
            continue
        if ln in ("[INFO]", "[INFO] "):
            keep[i] = False
    return keep, tests, suites

def _classify_gradle(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    for i, ln in enumerate(lines):
        m = _GRADLE_TASK_RE.match(ln)
        if m:
            keep[i] = False
            continue
        m = _GRADLE_TEST_RE.match(ln)
        if m:
            if m.group(1) == "PASSED":
                keep[i] = False
                tests[i] = 1
            elif m.group(1) == "SKIPPED":
                keep[i] = False
    return keep, tests, suites

def _classify_rspec(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    failures = False
    in_error = False
    saw_backtrace = False
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if not failures and stripped == "Failures:":
            failures = True
            in_error = False
            saw_backtrace = False
            continue
        if failures:
            continue
        if (
            stripped.startswith("An error occurred ")
            or stripped.startswith("Failure/Error:")
            or _RSPEC_ERROR_HEADER_RE.match(stripped)
        ):
            in_error = True
            saw_backtrace = False
            continue
        if in_error:
            if not stripped:
                if saw_backtrace:
                    in_error = False
                    saw_backtrace = False
                continue
            if stripped.startswith("# ") or stripped == "#":
                saw_backtrace = True
                continue
            if _RSPEC_PROGRESS_RE.match(ln):
                in_error = False
                saw_backtrace = False
            elif ln.startswith(" ") or (
                not saw_backtrace and _RSPEC_EXCEPTION_CLASS_RE.match(stripped)
            ):
                continue
            else:
                in_error = False
                saw_backtrace = False
        m = _RSPEC_PROGRESS_RE.match(ln)
        if m and "F" not in ln:
            keep[i] = False
            tests[i] = ln.count(".")
        elif (
            ln.startswith(" ")
            and stripped
            and not stripped.startswith("# ")
            and "FAILED" not in ln
            and "PENDING" not in ln
            and "Error" not in ln
        ):
            keep[i] = False
            tests[i] = 1
    return keep, tests, suites

def _classify_phpunit(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    for i, ln in enumerate(lines):
        m = _PHPUNIT_PROGRESS_RE.match(ln)
        if m and not any(g in m.group(1) for g in "FEWR"):
            keep[i] = False
            tests[i] = m.group(1).count(".")
    i = 0
    while i < len(lines):
        if lines[i].strip() == "--- Expected":
            end = i + 1
            while end < len(lines) and lines[end].strip():
                end += 1
            keep_diff = set()
            diff_lines = []
            for j in range(i, end):
                stripped = lines[j].strip()
                if stripped.startswith(("-", "+")):
                    diff_lines.append(j)
                if (
                    stripped == "--- Expected"
                    or stripped == "+++ Actual"
                    or stripped.startswith("@@")
                ):
                    keep_diff.add(j)
            for j in diff_lines:
                keep_diff.add(j)
                if j - 1 >= i:
                    keep_diff.add(j - 1)
                if j + 1 < end:
                    keep_diff.add(j + 1)
            for j in range(i, end):
                if j not in keep_diff:
                    keep[j] = False
            i = end
        else:
            i += 1
    return keep, tests, suites

def _classify_dotnet(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    for i, ln in enumerate(lines):
        if _DOTNET_PASSED_RE.match(ln):
            keep[i] = False
            tests[i] = 1
    return keep, tests, suites

def _is_k8s_separator(stripped: str) -> bool:
    parts = stripped.split()
    return bool(parts) and all(len(part) >= 2 and set(part) == {"-"} for part in parts)

def _is_k8s_header(stripped: str) -> bool:
    if not stripped:
        return False
    first = stripped[0]
    return (
        first.isascii()
        and first.isupper()
        and stripped.endswith(":")
        and ":" not in stripped[:-1]
    )

def _classify_kubectl(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    section = ""
    normal_events = []
    nonnormal_events = []
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if not stripped:
            keep[i] = False
            continue
        if _is_k8s_separator(stripped):
            keep[i] = False
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        base = False
        if indent == 0 and _is_k8s_header(stripped):
            key = stripped[:-1].strip()
            section = key
            base = key in _K8S_KEEP_SECTIONS or key in (
                "Containers", "Init Containers", "Events", "Conditions"
            )
        elif section == "Events":
            first = stripped.split(None, 1)[0]
            if _K8S_EVENTS_HDR_RE.match(ln) or first != "Normal":
                base = True
                if not _K8S_EVENTS_HDR_RE.match(ln) and first != "Normal":
                    nonnormal_events.append(i)
            else:
                normal_events.append(i)
        elif indent == 0:
            key = stripped.split(":", 1)[0].strip()
            base = key in _K8S_KEEP_TOP
            section = ""
        elif section in ("Containers", "Init Containers"):
            key = stripped.split(":", 1)[0].strip() if ":" in stripped else stripped
            base = (indent == 2 and stripped.endswith(":")) or key in _K8S_KEEP_CONTAINER
        elif section in _K8S_KEEP_SECTIONS:
            base = True
        else:
            base = False
        keep[i] = base or is_diagnostic_line(ln)
    for i in normal_events[-2:]:
        keep[i] = True
    if nonnormal_events:
        groups: dict[tuple[str, str, str], list[int]] = {}
        for i in nonnormal_events:
            toks = lines[i].split()
            message = " ".join(toks[4:]) if len(toks) >= 5 else ""
            event_key = (
                toks[0] if toks else "",
                toks[1] if len(toks) > 1 else "",
                _DIGITS_RE.sub("#", message),
            )
            groups.setdefault(event_key, []).append(i)
        for indices in groups.values():
            if len(indices) > 2:
                for i in indices[1:-1]:
                    keep[i] = False
    conditions_sections: list[list[int]] = []
    current_conditions: list[int] | None = None
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if not stripped or _is_k8s_separator(stripped):
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if indent == 0 and _is_k8s_header(stripped):
            if current_conditions is not None:
                conditions_sections.append(current_conditions)
                current_conditions = None
            if stripped[:-1].strip() == "Conditions":
                current_conditions = []
            continue
        if current_conditions is not None:
            if indent == 0 and not _is_k8s_header(stripped):
                conditions_sections.append(current_conditions)
                current_conditions = None
                continue
            current_conditions.append(i)
    if current_conditions is not None:
        conditions_sections.append(current_conditions)

    for section_rows in conditions_sections:
        header_idx = None
        for i in section_rows:
            if lines[i].split(None, 1)[0] == "Type":
                header_idx = i
                break
        data_rows = [
            i
            for i in section_rows
            if i != header_idx and not _is_k8s_separator(lines[i].strip())
        ]
        if len(data_rows) <= 5:
            continue
        if header_idx is not None:
            keep[header_idx] = True
        for i in data_rows:
            toks = lines[i].split()
            first = toks[0] if toks else ""
            status = toks[1] if len(toks) > 1 else ""
            if status in ("True", "False", "Unknown"):
                if (
                    status != "False"
                    or _is_k8s_positive_condition(first)
                    or is_diagnostic_line(lines[i])
                    or (
                        len(toks) > 2
                        and _K8S_COND_FAIL_RE.search(" ".join(toks[2:])[:4096]) is not None
                    )
                ):
                    keep[i] = True
                else:
                    keep[i] = False
            else:
                keep[i] = is_diagnostic_line(lines[i])
    return keep, tests, suites

def _classify_kubectl_events(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = set()
    header_idx = None
    for i, line in enumerate(lines):
        if line.strip():
            header_idx = i
            break
    if header_idx is None:
        return [False] * len(lines), [0] * len(lines), [0] * len(lines)
    header = lines[header_idx]
    keep.add(header_idx)
    type_offset = header.find("TYPE")
    if type_offset < 0:
        type_offset = 0
    nonnormal: dict[tuple[str, str, str], list[int]] = {}
    normal = []
    for i, line in enumerate(lines):
        if i == header_idx or not line.strip():
            continue
        spans = list(re.finditer(r"\S+", line))
        if len(spans) < 3:
            if is_diagnostic_line(line):
                keep.add(i)
            continue
        type_token = None
        covering = [m for m in spans if m.start() <= type_offset < m.end()]
        if covering:
            type_token = covering[0].group()
        else:
            after = [m for m in spans if m.start() >= type_offset]
            if after:
                type_token = after[0].group()
        if type_token not in {"Normal", "Warning"}:
            for m in spans:
                if m.group() in {"Normal", "Warning"}:
                    type_token = m.group()
                    break
        if type_token is None:
            if is_diagnostic_line(line):
                keep.add(i)
            continue
        if type_token == "Normal":
            normal.append(i)
            continue
        if is_diagnostic_line(line):
            keep.add(i)
        type_idx = None
        for j, m in enumerate(spans):
            if m.group() == type_token:
                type_idx = j
                break
        if type_idx is None:
            type_idx = 0
        reason = spans[type_idx + 1].group() if type_idx + 1 < len(spans) else ""
        message = " ".join(m.group() for m in spans[type_idx + 2:])
        key = (type_token, reason, _DIGITS_RE.sub("#", message))
        if key in nonnormal:
            nonnormal[key][1] = i
        else:
            nonnormal[key] = [i, i]
    for first_i, last_i in nonnormal.values():
        keep.add(first_i)
        keep.add(last_i)
    for i in normal[-2:]:
        keep.add(i)
    return [i in keep for i in range(len(lines))], [0] * len(lines), [0] * len(lines)

_STATUS_TABLE_NUM_RE = re.compile(
    r"(\d+(?:\.\d+)?)(KiB|MiB|GiB|TiB|PiB|Ki|Mi|Gi|Ti|Pi|KB|kB|MB|GB|TB|PB|ms|us|µs|μs|ns|B|K|k|M|G|T|P|%|m|s|h|d)?"
)

_STATUS_TABLE_TIME_SCALES = {
    "ns": 1.0,
    "us": 1_000.0,
    "µs": 1_000.0,
    "μs": 1_000.0,
    "ms": 1_000_000.0,
    "s": 1_000_000_000.0,
    "h": 3_600_000_000_000.0,
    "d": 86_400_000_000_000.0,
}

_STATUS_TABLE_BYTE_SCALES = {
    "B": 1.0,
    "K": 1024.0,
    "k": 1024.0,
    "Ki": 1024.0,
    "KiB": 1024.0,
    "KB": 1000.0,
    "kB": 1000.0,
    "M": float(1024 ** 2),
    "Mi": float(1024 ** 2),
    "MiB": float(1024 ** 2),
    "MB": float(1000 ** 2),
    "G": float(1024 ** 3),
    "Gi": float(1024 ** 3),
    "GiB": float(1024 ** 3),
    "GB": float(1000 ** 3),
    "T": float(1024 ** 4),
    "Ti": float(1024 ** 4),
    "TiB": float(1024 ** 4),
    "TB": float(1000 ** 4),
    "P": float(1024 ** 5),
    "Pi": float(1024 ** 5),
    "PiB": float(1024 ** 5),
    "PB": float(1000 ** 5),
}


def _status_table_numeric(value: str) -> tuple[float, str] | None:
    m = _STATUS_TABLE_NUM_RE.fullmatch(value)
    if not m:
        return None
    return float(m.group(1)), m.group(2) or ""


def _status_table_unit_scales(numeric: list[tuple[float, str] | None]) -> dict[str, float] | None:
    units = {item[1] for item in numeric if item is not None and item[1]}
    if not units or units == {"%"}:
        return {"": 1.0, "%": 1.0}
    if units == {"m"}:
        return {"m": 1.0, "": 1000.0}
    if units <= (_STATUS_TABLE_TIME_SCALES.keys() | {"m"}) and (units & _STATUS_TABLE_TIME_SCALES.keys()):
        return {**_STATUS_TABLE_TIME_SCALES, "m": 60_000_000_000.0, "": 1_000_000_000.0}
    if units <= _STATUS_TABLE_BYTE_SCALES.keys():
        return {**_STATUS_TABLE_BYTE_SCALES, "": 1.0}
    return None


def _status_table_median(values: list[float]) -> float:
    values = sorted(values)
    mid = len(values) // 2
    if len(values) % 2:
        return values[mid]
    return (values[mid - 1] + values[mid]) / 2.0

def _detect_status_table(text: str) -> bool:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 16:
        return False
    header = lines[0]
    if "," in header or "\t" in header:
        return False
    tokens = header.split()
    if len(tokens) < 2:
        return False
    if any(re.fullmatch(r"\d+", tok) for tok in tokens):
        return False
    if sum(1 for tok in tokens if tok[:1].isupper()) < 0.8 * len(tokens):
        return False
    rows = lines[1:]
    if len(rows) < 15:
        return False
    counts: dict[int, int] = {}
    for ln in rows:
        c = len(ln.split())
        counts[c] = counts.get(c, 0) + 1
    modal = max(counts, key=lambda c: counts[c])
    if modal < 2 or counts[modal] < 0.9 * len(rows):
        return False
    if _K8S_GET_PODS_HDR_RE.match(header):
        return False
    return True

def _classify_status_table(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    header_idx = None
    for i, ln in enumerate(lines):
        if ln.strip():
            header_idx = i
            break
    if header_idx is None:
        return [False] * n, [0] * n, [0] * n
    keep[header_idx] = True
    rows = [(i, ln) for i, ln in enumerate(lines) if i != header_idx and ln.strip()]
    if not rows:
        return keep, [0] * n, [0] * n
    counts: dict[int, int] = {}
    for _, ln in rows:
        c = len(ln.split())
        counts[c] = counts.get(c, 0) + 1
    modal = max(counts, key=lambda c: counts[c])
    parsed = []
    for i, ln in rows:
        if len(ln.split()) != modal:
            keep[i] = True
            continue
        parsed.append((i, ln.split()))
    if not parsed:
        return keep, [0] * n, [0] * n
    loop_rows = {i for i, tokens in parsed if tokens[0].startswith("/dev/loop")}
    outliers = set()
    for col in range(len(parsed[0][1])):
        values = [tokens[col] for _, tokens in parsed]
        if len(set(values)) <= 5:
            val_counts: dict[str, int] = {}
            for v in values:
                val_counts[v] = val_counts.get(v, 0) + 1
            dominant, freq = max(val_counts.items(), key=lambda kv: kv[1])
            if freq >= 0.75 * len(values):
                for (i, _), v in zip(parsed, values):
                    if v != dominant:
                        outliers.add(i)
        numeric = [_status_table_numeric(v) for v in values]
        if sum(1 for x in numeric if x is not None) >= 0.9 * len(values):
            scales = _status_table_unit_scales(numeric)
            if scales is not None:
                nums = [
                    v * scales[unit]
                    for item in numeric
                    if item is not None
                    for v, unit in (item,)
                ]
                if nums:
                    med = _status_table_median(nums)
                    for (i, _), item in zip(parsed, numeric):
                        if item is None:
                            continue
                        num_val, unit = item
                        norm_v = num_val * scales[unit]
                        # Snap squashfs loop devices are always 100% full; exclude them
                        # from the high-usage outlier rule so real disks remain visible.
                        if (med > 0 and norm_v >= 5 * med) or (unit == "%" and num_val >= 90 and i not in loop_rows):
                            outliers.add(i)
            else:
                for (i, _), item in zip(parsed, numeric):
                    if item is not None and item[1] == "%" and item[0] >= 90 and i not in loop_rows:
                        outliers.add(i)
    if not outliers or len(outliers) > 0.2 * len(rows):
        return [True] * n, [0] * n, [0] * n
    for i in outliers:
        keep[i] = True
    return keep, [0] * n, [0] * n

_GIT_ONELINE_RE = r"^(?:[|/\\ ]*\*[|/\\ ]*)?[0-9a-f]{7,64} \S"

_GIT_COMMIT_RE = r"^commit [0-9a-f]{4,64}\b"

class _GitCommit(TypedDict):
    start: int
    end: int
    subject_idx: int | None
    template: str


def _git_subject_template(subject: str) -> str:
    return _DIGITS_RE.sub("#", subject.lower())

def _detect_git_log(text: str) -> bool:
    lines = text.splitlines()
    nonblank = [line for line in lines if line.strip()]
    if len(nonblank) >= 10:
        matches = sum(1 for line in nonblank if re.match(_GIT_ONELINE_RE, line))
        if matches / len(nonblank) >= 0.9:
            return True
    commit_lines = sum(1 for line in lines if re.match(_GIT_COMMIT_RE, line))
    author_lines = sum(1 for line in lines if line.startswith("Author: "))
    return commit_lines >= 3 and author_lines >= 3

def _classify_git_log(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    is_full = any(re.match(_GIT_COMMIT_RE, line) for line in lines)
    commits: list[_GitCommit] = []

    if is_full:
        starts = [i for i, line in enumerate(lines) if re.match(_GIT_COMMIT_RE, line)]
        for idx, start in enumerate(starts):
            end = starts[idx + 1] if idx + 1 < len(starts) else n
            date_idx = None
            for j in range(start, end):
                if lines[j].startswith("Date:"):
                    date_idx = j
                    break
            search_from = date_idx + 1 if date_idx is not None else start + 1
            subject_idx = None
            for j in range(search_from, end):
                if lines[j].startswith("    ") and lines[j].strip():
                    subject_idx = j
                    break
            subject = lines[subject_idx].strip() if subject_idx is not None else ""
            commits.append({
                "start": start,
                "end": end,
                "subject_idx": subject_idx,
                "template": _git_subject_template(subject),
            })
    else:
        starts = [i for i, line in enumerate(lines) if re.match(_GIT_ONELINE_RE, line)]
        for idx, start in enumerate(starts):
            end = starts[idx + 1] if idx + 1 < len(starts) else n
            m = re.match(r"^(?:[*|/\\ ]+)?[0-9a-f]{7,64} (.*)$", lines[start])
            subject = m.group(1).strip() if m else lines[start].strip()
            commits.append({
                "start": start,
                "end": end,
                "subject_idx": start,
                "template": _git_subject_template(subject),
            })

    if len(commits) < 10:
        return keep, [0] * n, [0] * n

    counts: dict[str, int] = {}
    first: dict[str, _GitCommit] = {}
    for commit in commits:
        template = commit["template"]
        counts[template] = counts.get(template, 0) + 1
        if template not in first:
            first[template] = commit

    routine_templates = {template for template, count in counts.items() if count >= 3}
    if not routine_templates:
        return keep, [0] * n, [0] * n

    keep = [False] * n
    for i in range(commits[0]["start"]):
        keep[i] = True

    for commit in commits:
        if commit['template'] in routine_templates and commit is not first[commit['template']]:
            continue
        for i in range(commit['start'], commit['end']):
            keep[i] = True

    return keep, [0] * n, [0] * n

_NON_RUNNERS = (
    ("lint", _detect_lint, _classify_lint),
    ("slowlog", _detect_slowlog, _classify_slowlog),
    ("env_dump", _detect_env_dump, _classify_env_dump),
    ("terraform_plan", _detect_terraform_plan, _classify_terraform_plan),
    ("bundle_assets", _detect_bundle_assets, _classify_bundle_assets),
    ("ansible", _detect_ansible, _classify_ansible),
    ("pip_install", _detect_pip_install, _classify_pip_install),
    ("rust_build", _detect_rust_build, _classify_rust_build),
    ("git_status", _detect_git_status, _classify_git_status),
    ("package_install", _detect_package_install, _classify_package_install),
    ("ps_aux", _detect_ps_aux, _classify_ps_aux),
    ("docker_ps", _detect_docker_ps, _classify_docker_ps),
    ("requirements", _detect_requirements, _classify_requirements),
    ("npm_audit", _detect_npm_audit, _classify_npm_audit),
    ("playwright", _detect_playwright, _classify_playwright),
    ("top", _detect_top, _classify_top),
    ("cmake", _detect_cmake, _classify_cmake),
    ("npm_tree", _detect_npm_tree, _classify_npm_tree),
    ("curl_verbose", _detect_curl_verbose, _classify_curl_verbose),
    ("rollout_wait", _detect_rollout_wait, _classify_rollout_wait),
    ("systemd_blame", _detect_systemd_blame, _classify_systemd_blame),
    ("zero_rows", _detect_zero_rows, _classify_zero_rows),
    ("ping", _detect_ping, _classify_ping),
    ("progress", _detect_progress, _classify_progress),
    ("traceroute", _detect_traceroute, _classify_traceroute),
    ("openssl_sclient", _detect_openssl_sclient, _classify_openssl_sclient),
    ("ps_table", _detect_ps_table, _classify_ps_table),
    ("ps_error", _detect_ps_error, _classify_ps_error),
    ("msi_log", _detect_msi_log, _classify_msi_log),
    ("netstat", _detect_netstat, _classify_netstat),
    ("ipconfig", _detect_ipconfig, _classify_ipconfig),
    ("indexed_list", _detect_indexed_list, _classify_indexed_list),
    ("nmap", _detect_nmap, _classify_nmap),
    ("pg_settings", _detect_pg_settings, _classify_pg_settings),
    ("macos_log", _detect_macos_log, _classify_macos_log),
    ("vmstat", _detect_vmstat, _classify_vmstat),
    ("apt_upgradable", _detect_apt_upgradable, _classify_apt_upgradable),
    ("git_log", _detect_git_log, _classify_git_log),
    ("docker_build", _detect_docker_build, _classify_docker_build),
    ("status_table", _detect_status_table, _classify_status_table),
)

def _detect_non_runner_format(text: str) -> str | None:
    for name, detect, _classify in _NON_RUNNERS:
        if detect(text):
            return name
    return None

_RUNNERS = {
    "pytest": _classify_pytest,
    "jest": _classify_jest,
    "go": _classify_go,
    "cargo": _classify_cargo,
    "gradle": _classify_gradle,
    "maven": _classify_maven,
    "rspec": _classify_rspec,
    "phpunit": _classify_phpunit,
    "dotnet": _classify_dotnet,
    "kubectl": _classify_kubectl,
    "kubectl_events": _classify_kubectl_events,
    "kubectl_pods": _classify_kubectl_pods,
}
_RUNNERS.update({name: classify for name, _detect, classify in _NON_RUNNERS})

def _strip_object_name_terms(query: str, lines: list[str]) -> str:
    """Return ``query`` without words from the ``Name:`` value.

    This keeps "why is checkout-api crashing" from re-keeping every line
    that mentions pod checkout-api-7d9f8c6b5d-x2k4q.
    """
    name = ""
    for ln in lines[:5]:
        if ln.startswith("Name:"):
            name = ln[5:].strip().lower()
            break
    if not name:
        return query
    words = query.split()
    return " ".join(
        w
        for w in words
        if len(w) < 3 or w.strip("?.,:;!\"'()").lower() not in name
    )

_PYTEST_BANNER_RE = re.compile(r"^([=_])\1{9,} (.+?) \1{9,}$")

_PYTEST_RULE_RE = re.compile(r"^([=_])\1{19,}$")

def _shorten_pytest_banner(line: str) -> str:
    m = _PYTEST_BANNER_RE.match(line)
    if m:
        c = m.group(1)
        title = m.group(2)
        if is_diagnostic_line(line) or re.search(r"(?i)\berror\b", title):
            return line
        return f"{c * 3} {title} {c * 3}"
    m = _PYTEST_RULE_RE.match(line)
    if m:
        return m.group(1) * 3
    return line

@content_memo("detect-test-runner", version=lambda: _engine_version(), cache_strings=True)
def _detect_test_runner_memo(text: str) -> str | None:
    return detect_test_runner_uncached(text)

def detect_test_runner(text: str) -> str | None:
    return _scan_cached("test-runner", text, lambda: _detect_test_runner_memo(text))

def preprocess_test_output(
    text: str,
    query: str = "",
    *,
    gap_marker: GapMarker | None = None,
    force: bool = False,
    total_chars: int | None = None,
) -> str | None:
    """Reduce pytest / jest / go / cargo / gradle / maven / rspec / phpunit / dotnet test output to the failures and summary lines, and `kubectl describe` output to its state, conditions and warning events; passing per-test lines become a count marker.

    ``None`` when the output is not a recognised runner's, or nothing would be
    dropped. A dropped line that mentions the query is kept. ``force`` is the
    ``content_hint="test"`` case; it only matters to callers (a recognised
    runner is processed either way), so detection is never skipped.
    """
    del force
    runner = detect_test_runner(text)
    if runner is None:
        return None
    lines = text.split("\n")
    result = _RUNNERS[runner](lines)
    captured: list[int] | None = None
    if len(result) == 4:
        keep, tests, suites, captured = cast("tuple[list[bool], list[int], list[int], list[int]]", result)  # arity checked
    else:
        keep, tests, suites = cast("tuple[list[bool], list[int], list[int]]", result)  # arity checked
    if runner in ("kubectl", "kubectl_events", "kubectl_pods"):
        drop = {
            i
            for i, (k, line) in enumerate(zip(keep, lines))
            if not k and line.strip() and _is_k8s_separator(line.strip())
        }
        if drop:
            lines = [line for i, line in enumerate(lines) if i not in drop]
            keep = [k for i, k in enumerate(keep) if i not in drop]
            tests = [t for i, t in enumerate(tests) if i not in drop]
            suites = [s for i, s in enumerate(suites) if i not in drop]
            if captured is not None:
                captured = [c for i, c in enumerate(captured) if i not in drop]
    if runner == "kubectl" and query:
        query = _strip_object_name_terms(query, lines)
    matcher = _matcher_for(query)
    requirement_hits = []
    if not matcher.empty:
        dropped = [i for i, ln in enumerate(lines) if not keep[i] and ln.strip()]
        candidates = [
            (i, lines[i])
            for i in dropped
            if not (runner == "npm_audit" and _NPM_AUDIT_SEVERITY_RE.search(lines[i].strip()))
        ]
        # A query word that appears on a large share of the dropped lines
        # ("test" in "test tests::ok_17 ... ok") selects nothing: evaluate the
        # 20% cap per selector so a saturated term is ignored without vetoing
        # selective identifiers in the same query.
        hits = matcher.selective_hits(candidates, len(dropped))
        if runner in ("npm_audit", "slowlog") and hits and len(hits) > 0.2 * len(dropped):
            # The per-selector cap can still union above 20% of lines. Clear
            # that broad union only when it spans a large set of blocks or
            # entries: small reports (e.g. two exact package hits) must keep
            # their multi-term matches as the pre-block-expansion reducer did.
            hit_set = set(hits)
            if runner == "npm_audit":
                matched_units = sum(
                    1
                    for start, end in _npm_audit_blocks(lines)
                    if any(j in hit_set for j in range(start, end))
                )
            else:
                starts = _slowlog_entry_starts(lines)
                matched_units = sum(
                    1
                    for index, start in enumerate(starts)
                    if any(
                        j in hit_set
                        for j in range(
                            start,
                            starts[index + 1] if index + 1 < len(starts) else len(lines),
                        )
                    )
                )
            if len(hits) > 8 and matched_units > 8:
                hits = []
        if hits:
            requirement_hits = hits
            if runner == "npm_tree":
                _keep_npm_tree_paths(keep, _npm_tree_parents(lines), hits)
            else:
                for i in hits:
                    keep[i] = True
    if runner == 'git_log':
        starts = [i for i, line in enumerate(lines) if re.match(_GIT_COMMIT_RE, line)]
        if not starts:
            starts = [i for i, line in enumerate(lines) if re.match(_GIT_ONELINE_RE, line)]
        for index, start in enumerate(starts):
            end = starts[index + 1] if index + 1 < len(starts) else len(lines)
            if any(keep[start:end]):
                keep[start:end] = [True] * (end - start)
    elif runner == "terraform_plan" and requirement_hits:
        hit_idx = 0
        num_hits = len(requirement_hits)
        for block_start, block_end, _, _ in _terraform_plan_blocks(lines):
            while hit_idx < num_hits and requirement_hits[hit_idx] < block_start:
                hit_idx += 1
            if hit_idx < num_hits and requirement_hits[hit_idx] < block_end:
                keep[block_start:block_end] = [True] * (block_end - block_start)
    elif runner == "slowlog" and requirement_hits:
        starts = _slowlog_entry_starts(lines)
        hit_set = set(requirement_hits)
        for index, start in enumerate(starts):
            end = starts[index + 1] if index + 1 < len(starts) else len(lines)
            if any(j in hit_set for j in range(start, end)):
                for j in range(start, end):
                    if lines[j].strip():
                        keep[j] = True
    elif runner == "npm_audit" and requirement_hits:
        hit_set = set(requirement_hits)
        n_lines = len(lines)
        for start, end in _npm_audit_blocks(lines):
            if any(j in hit_set for j in range(start, end)):
                severities = [
                    match.group(1).lower()
                    for line in lines[start:end]
                    if (match := _NPM_AUDIT_SEVERITY_RE.match(line.strip()))
                ]
                if severities == ["low"]:
                    for j in range(start, end):
                        keep[j] = True
                    if end < n_lines and lines[end].strip() == "":
                        keep[end] = True
    if runner == "requirements" and not requirement_hits:
        return None
    if all(keep):
        return None
    out = _render_kept(
        lines,
        keep,
        tests,
        suites,
        gap_marker,
        total_chars or len(text),
        captured=captured,
        other_label=(
            "unchanged diff lines"
            if runner == "phpunit"
            else ("event rows" if runner == "kubectl_events"
                  else ("pod rows" if runner == "kubectl_pods"
                        else ("build lines" if runner == "docker_build"
                              else ("table rows" if runner == "status_table"
                                    else ("nonblank git lines" if runner == "git_log" else "describe lines" if runner == "kubectl" else ("lint lines" if runner == "lint" else ("slow log lines" if runner == "slowlog" else ("env lines" if runner == "env_dump" else ("plan lines" if runner == "terraform_plan" else ("asset lines" if runner == "bundle_assets" else ("host lines" if runner == "ansible" else ("install lines" if runner == "pip_install" else ("rustc warning lines" if runner == "rust_build" else ("gradle tasks" if runner == "gradle" else ("git status entries" if runner == "git_status" else ("package lines" if runner == "package_install" else ("process rows" if runner == "ps_aux" else ("running container rows" if runner == "docker_ps" else ("requirement lines" if runner == "requirements" else ("low-severity advisory lines" if runner == "npm_audit" else ("passed test lines" if runner == "playwright" else ("process rows" if runner == "top" else ("configure check lines" if runner == "cmake" else ("dependency tree lines" if runner == "npm_tree" else ("TLS and header trace lines" if runner == "curl_verbose" else ("rollout progress lines" if runner == "rollout_wait" else ("faster unit lines" if runner == "systemd_blame" else ("all-zero rows" if runner == "zero_rows" else ("ping reply lines" if runner == "ping" else ("progress lines" if runner == "progress" else ("timed-out hops" if runner == "traceroute" else ("certificate body and key lines" if runner == "openssl_sclient" else ("repeated table rows" if runner == "ps_table" else ("repeated progress lines" if runner == "ps_error" else ("successful installer actions" if runner == "msi_log" else ("connection rows" if runner == "netstat" else ("disconnected adapter lines" if runner == "ipconfig" else ("numbered list items" if runner == "indexed_list" else ("non-open port lines" if runner == "nmap" else ("default-valued settings" if runner == "pg_settings" else ("routine log lines" if runner == "macos_log" else ("ordinary sample rows" if runner == "vmstat" else ("non-security package updates" if runner == "apt_upgradable" else None)))))))))))))))))))))))))))))))))))))))))))
        ),
    )
    if runner == "pytest":
        trailing = len(out) - len(out.rstrip("\n"))
        lines = out.splitlines()
        last_nonblank = None
        for index in range(len(lines) - 1, -1, -1):
            if lines[index].strip():
                last_nonblank = index
                break
        if last_nonblank is not None:
            lines = [
                line if index == last_nonblank else _shorten_pytest_banner(line)
                for index, line in enumerate(lines)
            ]
        out = "\n".join(lines)
        if trailing:
            out += "\n" * trailing
    return out if len(out) < len(text) else None

def apply_agent_adapters(
    text: str,
    query: str,
    *,
    hint: str | None = None,
    gap_marker: GapMarker | None = None,
    weak_query: bool = False,
    protected_lines: tuple[str, ...] = (),
) -> tuple[str, dict[str, object] | None]:
    """Run the diff / grep adapter that ``hint`` names or detection finds.

    Returns ``(text, info)``; ``info`` is ``None`` (and ``text`` untouched)
    unless an adapter produced a strictly shorter text. A query with no content
    word at all (``weak_query=True`` and no selector survives: "continue",
    "thanks", "") licenses no cut: only a lossless result is accepted.

    A weak query that does carry words ("where was frobnicate changed?") is
    not filler: the adapter stays in charge (v1.5.0), because the generic block
    scorer would cut a diff mid-hunk and drop the definition line of a
    saturated grep. A diff is cut by whole hunks only (when no hunk mentions a
    weak query its first and last hunk per file are kept); a grep result needs
    at least one match that hits, as before. A distinctive query that hits
    nothing still licenses no cut.
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if hint not in (None, "diff", "grep"):
        return text, None
    result: AdapterResult | None = None
    if hint in (None, "diff") and detect_unified_diff(text):
        result = adapt_unified_diff(text, query, gap_marker=gap_marker)
    elif hint in (None, "grep"):
        result = adapt_grep_lines(
            text,
            query,
            gap_marker=gap_marker,
            protected_lines=protected_lines,
            declared_grep=hint == "grep",
        )
    if result is None:
        return text, None
    if len(result.text) >= len(text):
        if result.preserve_input and result.text == text:
            # Input rows defy safe selection (unparsed grep rows): a generic
            # keep-set could drop a row the query named, so claim the input
            # and keep every block instead of falling through to scoring.
            # ``preserved`` marks this as verbatim preservation, not a
            # completed reduction: no rows were removed, so envelope
            # unwrapping must not count as savings downstream.
            return text, {
                "name": result.format,
                "total_records": result.total_records,
                "kept_records": result.kept_records,
                "reason": result.reason,
                "preserved": True,
            }
        if (
            result.format == "grep"
            and result.text != text
            and _grouped_grep_parsed(text, {}) is not None
        ):
            # A canonical grouped extract whose regrouped body cannot
            # shrink (e.g. a recompacted context-only file that owes its
            # prior omission marker) must not fall through to generic
            # scoring either: kept context rows and omission counts would
            # lose the file heading that names them. Preserve verbatim.
            return text, {
                "name": result.format,
                "total_records": result.total_records,
                "kept_records": result.kept_records,
                "reason": "grouped extract cannot shrink; unchanged",
                "preserved": True,
            }
        return text, None
    if result.kept_records < result.total_records:
        contentless = weak_query and _matcher_for(query).empty
        # An empty/filler query -- or a distinctive one that selects nothing
        # in this output -- licenses no cut (E6): only a lossless regroup
        # (every match kept) may apply. A weak query made of plain words
        # selects nothing by design, so for a diff (never left to the generic
        # scorer) the first/last-hunk orientation cut stands.
        if contentless or (not result.hit and not (weak_query and result.format == "diff")):
            return text, None
    return result.text, {
        "name": result.format,
        "total_records": result.total_records,
        "kept_records": result.kept_records,
        "reason": result.reason,
    }
