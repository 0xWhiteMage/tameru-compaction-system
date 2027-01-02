"""Build/packaging tool output families — strangler S4a relocation from agent_formats.

Byte-identical move: pip/rust/npm/cmake/docker/bundle/apt/ansible/terraform
detectors and classifiers.
"""
from __future__ import annotations

import re
from typing import cast

from ..foundation.regex_cache import cached_compile

_TF_HEADER_RE = re.compile(
    r"^\s*# (\S+) ("
    r"will be (?:created|updated in-place|destroyed|replaced\b|read during apply)"
    r"|(?:is tainted, so (?:it )?)?must be replaced"
    r"|has moved to \S+"
    r")"
)
_TF_DESTRUCTIVE_ACTIONS = frozenset(
    {
        "will be destroyed",
        "must be replaced",
        "will be replaced",
        "is tainted, so must be replaced",
        "is tainted, so it must be replaced",
    }
)

def _detect_terraform_plan(text: str) -> bool:
    if "# " not in text or (" will be " not in text and " must be replaced" not in text):
        return False

    header_count = 0
    has_plan_marker = False
    for line in text.splitlines():
        if _TF_HEADER_RE.match(line):
            header_count += 1
        if not has_plan_marker:
            stripped = line.strip()
            if (
                re.match(r"^Plan: \d+ to add, \d+ to change, \d+ to destroy", stripped)
                or stripped == "Terraform will perform the following actions:"
                or stripped == "OpenTofu will perform the following actions:"
            ):
                has_plan_marker = True

    return header_count >= 6 and has_plan_marker

def _terraform_plan_blocks(lines: list[str]) -> list[tuple[int, int, str, str]]:
    n = len(lines)

    def resource_type(address: str) -> str:
        addr = re.sub(r"^(?:module\.[^.]+)+\.", "", address)
        addr = re.sub(r"\[.{0,256}\]", "", addr)
        return addr.split(".", 1)[0] if "." in addr else addr

    blocks: list[tuple[int, int, str, str]] = []
    start: int | None = None
    action = ""
    rtype = ""

    def close_block(end: int) -> None:
        nonlocal start, action, rtype
        if start is not None:
            blocks.append((start, end, action, rtype))
            start = None
            action = ""
            rtype = ""

    for i, line in enumerate(lines):
        m = _TF_HEADER_RE.match(line)
        if m:
            close_block(i)
            start = i
            action = m.group(2)
            rtype = resource_type(m.group(1))
            continue

        if start is not None and line.lstrip().startswith(
            ("Plan:", "Changes to Outputs:", "Warning:", "Error:", "─")
        ):
            close_block(i)

    close_block(n)
    return blocks


def _classify_terraform_plan(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [True] * n
    blocks = _terraform_plan_blocks(lines)

    groups: dict[tuple[str, str], list[int]] = {}
    for idx, (_, _, block_action, block_type) in enumerate(blocks):
        groups.setdefault((block_action, block_type), []).append(idx)

    keep_block = [False] * len(blocks)
    for (block_action, _), idxs in groups.items():
        if block_action in _TF_DESTRUCTIVE_ACTIONS or len(idxs) <= 3:
            for idx in idxs:
                keep_block[idx] = True
        else:
            keep_block[idxs[0]] = True

    for idx, (block_start, block_end, _, _) in enumerate(blocks):
        if keep_block[idx]:
            for i in range(block_start, block_end):
                keep[i] = True
        else:
            for i in range(block_start, block_end):
                keep[i] = False
            special = [
                i
                for i in range(block_start, block_end)
                if "forces replacement" in lines[i] or "Error" in lines[i]
            ]
            if special:
                keep[block_start] = True
                for i in special:
                    keep[i] = True

    return keep, [0] * n, [0] * n

_VITE_ASSET_RE = re.compile(
    r"^\s*(?P<name>\S+)\s+"
    r"(?P<size>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"\s*(?P<unit>B|kB|MB)\b"
    r"(?:\s*[│|].*)?$"
)

_WEBPACK_ASSET_RE = re.compile(
    r"^\s*asset\s+(?P<name>\S+)\s+"
    r"(?P<size>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"\s*(?P<unit>bytes|KiB|MiB)\b"
    r".*$"
)

_ESBUILD_ASSET_RE = re.compile(
    r"^\s*(?P<name>\S+)\s+"
    r"(?P<size>\d{1,3}(?:,\d{3})*(?:\.\d+)?|\d+(?:\.\d+)?)"
    r"\s*(?P<unit>b|kb|mb|gb)\b"
    r".*$"
)

_BUNDLE_ASSET_REGEXES = (_VITE_ASSET_RE, _WEBPACK_ASSET_RE, _ESBUILD_ASSET_RE)

def _bundle_asset_size(line: str) -> float | None:
    for regex in _BUNDLE_ASSET_REGEXES:
        match = regex.match(line)
        if match is None:
            continue
        try:
            value = float(match.group("size").replace(",", ""))
        except ValueError:
            return None
        unit = match.group("unit")
        if unit in ("B", "bytes", "b"):
            return value / 1024.0
        if unit in ("kB", "KiB", "kb"):
            return value
        if unit in ("MB", "MiB", "mb"):
            return value * 1024.0
        if unit == "gb":
            return value * 1024.0 * 1024.0
    return None

def _detect_bundle_assets(text: str) -> bool:
    if not any(token in text for token in (" kB", "KiB", "MiB", "kb", "mb")):
        return False
    non_blank = 0
    asset_lines = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        non_blank += 1
        if _bundle_asset_size(line) is not None:
            asset_lines += 1
    return non_blank > 0 and asset_lines >= 8 and asset_lines * 2 >= non_blank

_BUNDLE_BUILD_ERROR_RE = re.compile(r"^(?:ERROR in |\s*✘ \[ERROR\]|error during build|Module not found: )|\bcompiled with \d+ errors?\b|\bBuild failed with \d+ errors?\b")

def _classify_bundle_assets(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)
    asset_positions: list[int] = []
    asset_sizes: list[float] = []
    build_error = False
    for index, line in enumerate(lines):
        size = _bundle_asset_size(line)
        if size is None:
            keep[index] = True
            if _BUNDLE_BUILD_ERROR_RE.search(line):
                build_error = True
        else:
            asset_positions.append(index)
            asset_sizes.append(size)
    if asset_positions:
        if build_error:
            keep_positions = set()
        else:
            keep_positions = set(asset_positions[:2])
            largest_positions = sorted(
                range(len(asset_positions)),
                key=lambda position: (-asset_sizes[position], asset_positions[position]),
            )[:3]
            keep_positions.update(asset_positions[position] for position in largest_positions)
        flagged_positions = [
            position
            for position, index in enumerate(asset_positions)
            if "[big]" in lines[index] or "⚠" in lines[index]
        ]
        if len(flagged_positions) > 5:
            flagged_positions = sorted(
                flagged_positions,
                key=lambda position: (-asset_sizes[position], asset_positions[position]),
            )[:5]
        keep_positions.update(asset_positions[position] for position in flagged_positions)
        for index in asset_positions:
            if index in keep_positions:
                keep[index] = True
    return keep, [0] * len(lines), [0] * len(lines)

_ANSIBLE_HEADER_RE = re.compile(r"^(PLAY|TASK|RUNNING HANDLER|PLAY RECAP)\b.*\*{3,}\s*$")

_ANSIBLE_HOST_RE = re.compile(r"^(ok|changed|skipping|included):\s+\[[^\]]+\]")

_ANSIBLE_RECAP_ROW_RE = re.compile(r"^\S+\s+:\s+ok=\d+\s+changed=\d+\s+unreachable=(\d+)\s+failed=(\d+)(?:\s+skipped=\d+)?(?:\s+rescued=(\d+))?")

def _detect_ansible(text: str) -> bool:
    if "PLAY [" not in text and "TASK [" not in text:
        return False
    header_count = 0
    result_count = 0
    recap_count = 0
    for line in text.splitlines():
        if _ANSIBLE_HEADER_RE.match(line):
            header_count += 1
        elif _ANSIBLE_HOST_RE.match(line) or _ANSIBLE_RECAP_ROW_RE.match(line):
            result_count += 1
            if _ANSIBLE_RECAP_ROW_RE.match(line):
                recap_count += 1
    return header_count >= 2 and result_count >= 8 and recap_count >= 5

def _classify_ansible(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    tests = [0] * len(lines)
    suites = [0] * len(lines)
    seen_statuses: set[str] = set()
    in_recap = False
    seen_recap = False

    for i, line in enumerate(lines):
        if _ANSIBLE_HEADER_RE.match(line):
            if line.startswith("PLAY RECAP"):
                in_recap = True
                seen_recap = False
            else:
                in_recap = False
                seen_statuses.clear()
            keep[i] = True
            continue

        host_match = _ANSIBLE_HOST_RE.match(line)
        if host_match and not in_recap:
            if line[host_match.end():].strip():
                continue
            status = host_match.group(1)
            if status in seen_statuses:
                keep[i] = False
            else:
                seen_statuses.add(status)
                keep[i] = True
            continue

        recap_match = _ANSIBLE_RECAP_ROW_RE.match(line)
        if recap_match and in_recap:
            unsuccessful = any(value and value.strip("0") for value in recap_match.groups())
            if not seen_recap or unsuccessful:
                keep[i] = True
            else:
                keep[i] = False
            seen_recap = True
            continue

        keep[i] = True

    return keep, tests, suites

_PIP_BAR_RE = re.compile(r"^\s*[\u2501\u2578\u257a\u2588-\u258f\-]{10,}\s+[\d.]+/[\d.]+\s*[kKMG]?i?B\b")

_PIP_NOISE_RE = re.compile(r"^\s*(?:Downloading |Using cached |Requirement already satisfied: |Obtaining dependency information |  Preparing metadata|Collecting )")

def _pip_requirement_name(requirement: str) -> str:
    match = re.match(r"[A-Za-z0-9._-]+", requirement)
    return match.group(0).lower() if match else ""

def _detect_pip_install(text: str) -> bool:
    if not ("Collecting " in text or "Requirement already satisfied" in text or "Downloading " in text):
        return False

    bar_matched = 0
    anchored = False
    for line in text.splitlines():
        if _PIP_BAR_RE.match(line):
            bar_matched += 1
        if (
            line.startswith("Collecting ")
            or line.startswith("Requirement already satisfied: ")
            or line.startswith("Installing collected packages")
            or line.startswith("Successfully installed")
        ):
            anchored = True

    return bar_matched >= 3 and anchored

def _classify_pip_install(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [False] * len(lines)

    noise_indices = [i for i, line in enumerate(lines) if _PIP_NOISE_RE.match(line)]
    keep_noise = set(noise_indices[:2])
    if noise_indices:
        keep_noise.add(noise_indices[-1])

    error_text = "\n".join(
        line
        for line in lines
        if line.lstrip().startswith("ERROR") or "conflict" in line.lower()
    )

    for i, line in enumerate(lines):
        if _PIP_BAR_RE.match(line):
            continue

        if _PIP_NOISE_RE.match(line):
            if i in keep_noise:
                keep[i] = True
                continue

            stripped = line.lstrip()
            if stripped.startswith("Collecting "):
                name = _pip_requirement_name(stripped[len("Collecting "):])
                if name and re.search(
                    rf"(?<![A-Za-z0-9._-]){re.escape(name)}(?![A-Za-z0-9._-])",
                    error_text,
                    re.IGNORECASE,
                ):
                    keep[i] = True
            continue

        keep[i] = True

    return keep, [0] * len(lines), [0] * len(lines)

_RUST_WARNING_RE = re.compile(r"^warning(?:\[[\w-]+\])?: ")

_RUST_LOCATION_RE = re.compile(r"^\s*--> \S+:\d+:\d+")

_RUST_SUMMARY_RE = re.compile(r"^(?:warning: `[^`]+` \(.+\) generated \d+ warnings?|warning: build failed|error: could not compile|error: aborting due to)")

_RUST_ERROR_RE = re.compile(r"^error(?:\[E\d{4}\])?: ")

def _detect_rust_build(text: str) -> bool:
    warning_count = 0
    location_count = 0
    has_error_or_summary = False
    for line in text.splitlines():
        if _RUST_WARNING_RE.match(line) and not _RUST_SUMMARY_RE.match(line):
            warning_count += 1
        if _RUST_LOCATION_RE.match(line):
            location_count += 1
        if _RUST_ERROR_RE.match(line) or _RUST_SUMMARY_RE.match(line):
            has_error_or_summary = True
    return warning_count >= 3 and location_count >= 3 and has_error_or_summary

def _classify_rust_build(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    i = 0
    while i < len(lines):
        line = lines[i]
        if _RUST_WARNING_RE.match(line) and not _RUST_SUMMARY_RE.match(line):
            keep[i] = False
            i += 1
            while i < len(lines):
                current = lines[i]
                if not current.strip():
                    keep[i] = False
                    i += 1
                    break
                if (
                    _RUST_SUMMARY_RE.match(current)
                    or _RUST_WARNING_RE.match(current)
                    or _RUST_ERROR_RE.match(current)
                ):
                    break
                keep[i] = False
                i += 1
        else:
            i += 1
    return keep, [0] * len(lines), [0] * len(lines)

_PKG_NOISE_RE = re.compile(
    r"^(?:npm WARN (?:deprecated|old lockfile|EBADENGINE) (\S+?)(?:@[^\s:]*)?:?(?:\s|$)"
    r"|warning (\S+?)@[^\s:]+: "
    r"|  - (?:Locking|Installing|Downloading|Upgrading|Updating|Removing) (\S+) \()"
)

_PKG_ANCHOR_RE = re.compile(
    r"^(?:npm (?:ERR!|error|WARN) |yarn (?:install|add) v\d|\[\d/\d\] |Loading composer repositories|Updating dependencies|Installing dependencies)"
)

_PKG_ERROR_HINT_RE = re.compile(r"ERR!|npm error|^error |Problem \d|requires |conflict|could not|Could not|not found|Couldn't", re.IGNORECASE)

def _detect_package_install(text: str) -> bool:
    noise = 0
    anchor = False
    for line in text.splitlines():
        if _PKG_NOISE_RE.match(line):
            noise += 1
        if not anchor and _PKG_ANCHOR_RE.match(line):
            anchor = True
        if noise >= 5 and anchor:
            return True
    return False

def _classify_package_install(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    error_text = "\n".join(line for line in lines if _PKG_ERROR_HINT_RE.search(line))
    keep: list[bool] = []
    for line in lines:
        match = _PKG_NOISE_RE.match(line)
        if match:
            name = next((group for group in match.groups() if group is not None), "")
            if name and cached_compile(
                rf"(?<![A-Za-z0-9._/-]){re.escape(name)}(?![A-Za-z0-9._-])"
            ).search(error_text):
                keep.append(True)
            else:
                keep.append(False)
        else:
            keep.append(True)

    return keep, [0] * len(lines), [0] * len(lines)

_REQUIREMENT_LINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?\s*(?:===|==|>=|<=|~=|!=|>|<|@)\s*\S+(?:\s*;.*)?$")

def _detect_requirements(text: str) -> bool:
    non_blank = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if len(non_blank) < 15:
        return False
    matches = sum(1 for line in non_blank if _REQUIREMENT_LINE_RE.match(line))
    return matches * 10 >= 9 * len(non_blank)

def _classify_requirements(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [not _REQUIREMENT_LINE_RE.match(line.strip()) for line in lines]
    return keep, [0] * len(lines), [0] * len(lines)

_NPM_AUDIT_SEVERITY_RE = re.compile(r"^Severity: (low|moderate|high|critical)\b", re.IGNORECASE)

def _detect_npm_audit(text: str) -> bool:
    if "# npm audit report" not in text:
        return False
    return sum(1 for line in text.splitlines() if _NPM_AUDIT_SEVERITY_RE.match(line.strip())) >= 3

def _npm_audit_blocks(lines: list[str]) -> list[tuple[int, int]]:
    blocks: list[tuple[int, int]] = []
    i = 0
    n = len(lines)
    while i < n:
        if lines[i].strip() == "":
            i += 1
            continue
        start = i
        while i < n and lines[i].strip() != "":
            i += 1
        blocks.append((start, i))
    return blocks


def _classify_npm_audit(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [True] * len(lines)
    first_header_seen = False
    n = len(lines)

    for start, end in _npm_audit_blocks(lines):
        block = lines[start:end]

        severities = [
            match.group(1).lower()
            for line in block
            if (match := _NPM_AUDIT_SEVERITY_RE.match(line.strip()))
        ]
        is_low_block = severities == ["low"]

        if is_low_block:
            for idx in range(start, end):
                keep[idx] = False
            if end < n and lines[end].strip() == "":
                keep[end] = False

        for idx, line in enumerate(block, start=start):
            if line.strip() == "# npm audit report":
                if first_header_seen:
                    keep[idx] = False
                    if idx + 1 < n and lines[idx + 1].strip() == "":
                        keep[idx + 1] = False
                else:
                    first_header_seen = True
                    keep[idx] = True

    return keep, [0] * len(lines), [0] * len(lines)

_CMAKE_PROBE_OK_RE = re.compile(r"^-- (?:(?:Looking for|Performing Test|Check(?:ing)? (?:for|if|whether|size of)|Detecting) .+ - (?:found|done|Success|works|yes|skipped)|Found [^:\n]+: .+|The (?:C|CXX|Fortran|CUDA) compiler identification is .+)\s*$")

_CMAKE_SIGNATURE_RE = re.compile(r"^(?:-- Configuring (?:done|incomplete)|-- Generating done|-- Build files have been written to|CMake (?:Error|Warning)\b|-- The (?:C|CXX) compiler identification is )")

def _detect_cmake(text: str) -> bool:
    lines = text.splitlines()
    return (
        sum(1 for line in lines if _CMAKE_PROBE_OK_RE.match(line)) >= 8
        and any(_CMAKE_SIGNATURE_RE.match(line) for line in lines)
    )

_CMAKE_COMPILER_ID_RE = re.compile(r"^-- The (?:C|CXX|Fortran|CUDA) compiler identification is ")

def _classify_cmake(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    keep = [not _CMAKE_PROBE_OK_RE.match(line) for line in lines]
    for i, line in enumerate(lines):
        if _CMAKE_COMPILER_ID_RE.match(line):
            keep[i] = True
    return keep, [0] * len(lines), [0] * len(lines)

_NPM_TREE_LINE_RE = re.compile(r"^[│|\s]*(?:[├└]─[─┬]|[+\`]-[-+]) ")

_NPM_TREE_ROOT_RE = re.compile(r"^\S+@\S+(?: \S.*)?$")

_NPM_TREE_PROBLEM_RE = re.compile(r"UNMET (?:OPTIONAL |PEER )?DEPENDENCY|\binvalid\b|\bextraneous\b|\bmissing\b|npm (?:ERR!|error)")

def _detect_npm_tree(text: str) -> bool:
    if "@" not in text or not ("├" in text or "└" in text or "+-" in text or "`-" in text):
        return False
    lines = text.splitlines()
    root_index = None
    for i, line in enumerate(lines):
        if line.strip():
            root_index = i
            break
    if root_index is None:
        return False

    root = lines[root_index]
    if not _NPM_TREE_ROOT_RE.match(root) or _NPM_TREE_LINE_RE.match(root):
        return False

    after = lines[root_index + 1 :]
    non_empty_after = [line for line in after if line.strip()]
    tree_after = [line for line in after if _NPM_TREE_LINE_RE.match(line)]

    if len(tree_after) < 8:
        return False
    if not non_empty_after:
        return False
    return len(tree_after) * 5 >= len(non_empty_after) * 3

def _npm_tree_parents(lines: list[str]) -> dict[int, int | None]:
    """Map each tree line's index to its parent's, ``None`` at the top level."""

    def _prefix(line: str) -> str:
        for i, ch in enumerate(line):
            if ch in "├└+`":
                return line[:i]
        return line

    ancestors: list[tuple[int, int]] = []
    parents: dict[int, int | None] = {}
    for i, line in enumerate(lines):
        if _NPM_TREE_LINE_RE.match(line):
            depth = len(_prefix(line))
            while ancestors and ancestors[-1][0] >= depth:
                ancestors.pop()
            parents[i] = ancestors[-1][1] if ancestors else None
            ancestors.append((depth, i))
    return parents


def _keep_npm_tree_paths(keep: list[bool], parents: dict[int, int | None], indices: list[int]) -> None:
    """Keep each tree line in ``indices`` and the dependency chain above it."""
    for index in indices:
        keep[index] = True
        parent = parents.get(index)
        while parent is not None and not keep[parent]:
            keep[parent] = True
            parent = parents[parent]


def _classify_npm_tree(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    parents = _npm_tree_parents(lines)
    keep = [i not in parents for i in range(len(lines))]
    first_tree = next(iter(parents), None)
    if first_tree is not None:
        keep[first_tree] = True
    _keep_npm_tree_paths(keep, parents, [i for i in parents if _NPM_TREE_PROBLEM_RE.search(lines[i])])
    return keep, [0] * len(lines), [0] * len(lines)

_APT_UPGRADABLE_RE = re.compile(
    # ``\S{1,128}``/``[^\]]{1,256}`` bounds: package specs and version lists
    # are far shorter, and unbounded runs rescanned quadratically.
    r"^(\S{1,128})/(\S{1,128}) \S{1,128} \S{1,128} "
    r"\[upgradable from: [^\]]{1,256}\]\s*$")

def _detect_apt_upgradable(text: str) -> bool:
    if "[upgradable from: " not in text:
        return False
    return sum(1 for line in text.splitlines() if _APT_UPGRADABLE_RE.match(line)) >= 10

def _classify_apt_upgradable(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    index = 0
    while index < n:
        match = _APT_UPGRADABLE_RE.match(lines[index])
        if match is None:
            keep[index] = True
            index += 1
            continue
        if "-security" in match.group(2):
            keep[index] = True
            index += 1
            continue
        start = index
        while index < n:
            run_match = _APT_UPGRADABLE_RE.match(lines[index])
            if run_match is not None and "-security" not in run_match.group(2):
                index += 1
            else:
                break
        if index - start < 6:
            for run_index in range(start, index):
                keep[run_index] = True
        else:
            keep[start] = True
            keep[index - 1] = True
    return keep, [0] * n, [0] * n

_DOCKER_CLASSIC_STEP_RE = re.compile(r"^Step \d+/\d+ : ")

_DOCKER_BUILDKIT_LINE_RE = re.compile(r"^#(\d+) ")

_DOCKER_BUILDKIT_STAGE_RE = re.compile(r"^#\d+ \[")

_DOCKER_FAIL_RE = re.compile(
    r"\bERROR\b|\berror:|returned a non-zero code|"
    r"did not complete successfully|exit code: [1-9]"
)

_DOCKER_IMAGE_RE = re.compile(
    r"writing image sha256:|naming to |Successfully built |"
    r"Successfully tagged |exporting to image"
)

def _docker_is_diagnostic(line: str) -> bool:
    fn = globals().get("is_diagnostic_line")
    return bool(fn(line)) if fn else False

def _docker_line_fails(line: str) -> bool:
    return bool(_DOCKER_FAIL_RE.search(line) or _docker_is_diagnostic(line))

def _detect_docker_build(text: str) -> bool:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 8:
        return False
    if sum(1 for ln in lines if _DOCKER_CLASSIC_STEP_RE.match(ln)) >= 3:
        return True
    if sum(1 for ln in lines if _DOCKER_BUILDKIT_LINE_RE.match(ln)) >= 5:
        if sum(1 for ln in lines if _DOCKER_BUILDKIT_STAGE_RE.match(ln)) >= 2:
            return True
    return False

def _classify_docker_build(lines: list[str]) -> tuple[list[bool], list[int], list[int]]:
    n = len(lines)
    keep = [False] * n
    classic_starts = [i for i, ln in enumerate(lines) if _DOCKER_CLASSIC_STEP_RE.match(ln)]
    if classic_starts:
        first = classic_starts[0]
        last = classic_starts[-1]
        for i in range(first):
            keep[i] = True
        keep[first] = True
        for i in range(last, n):
            keep[i] = True
        for pos, start in enumerate(classic_starts):
            end = classic_starts[pos + 1] if pos + 1 < len(classic_starts) else n
            if any(_docker_line_fails(lines[j]) for j in range(start, end)):
                for j in range(start, end):
                    keep[j] = True
        for i, ln in enumerate(lines):
            if _DOCKER_IMAGE_RE.search(ln) or _docker_line_fails(ln):
                keep[i] = True
        return keep, [0] * n, [0] * n

    first_idx = None
    current = None
    step_first: dict[int, int] = {}
    step_lines: dict[int, list[int]] = {}
    for i, ln in enumerate(lines):
        m = _DOCKER_BUILDKIT_LINE_RE.match(ln)
        if m:
            num = int(m.group(1))
            if first_idx is None:
                first_idx = i
            if num != current:
                current = num
                step_first.setdefault(num, i)
            step_lines.setdefault(num, []).append(i)
        elif current is not None:
            step_lines.setdefault(current, []).append(i)
    if first_idx is None:
        return [True] * n, [0] * n, [0] * n
    last_start = step_first.get(cast(int, current), first_idx)  # first_idx set implies a step was seen
    for i in range(first_idx):
        keep[i] = True
    keep[first_idx] = True
    for i in range(last_start, n):
        keep[i] = True
    for idxs in step_lines.values():
        if any(_docker_line_fails(lines[j]) for j in idxs):
            for j in idxs:
                keep[j] = True
    for i, ln in enumerate(lines):
        if _DOCKER_IMAGE_RE.search(ln) or _docker_line_fails(ln):
            keep[i] = True
    return keep, [0] * n, [0] * n
