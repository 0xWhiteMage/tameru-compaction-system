"""Bounded, extractive format adapters for industrial compaction."""
from __future__ import annotations

import bisect
import csv
import io
import json
import math
import re
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from typing import Callable, Mapping

from .agent_formats import (
    code_vetoes_yaml,
    looks_like_stack_trace,
    detect_grep_lines,
    looks_like_diagnostics,
    detect_test_runner,
    detect_unified_diff,
    is_numbered_code,
    looks_like_code,
    rejects_table,
)
from .contract_gates import GENERIC_WORDS, distinctive_query_terms
from .gap_kind import call_gap_marker
from .markers import ROW_OMISSION_RE
from .regex_cache import cached_compile
from .coverage_reports import select_lcov
from .junit_reports import select_junit
from .structured_reports import _json_hex_array_shape, _json_literal_array_shape, _json_nonfinite_array_shape, _json_numeric_array_shape, _unique_object, select_report
from .unicode_profile import _sample_nonblank_lines, graphemes, matching_shadow, search_units


@dataclass(frozen=True)
class FormatLimits:
    max_records: int = 100_000
    max_record_chars: int = 1_000_000
    max_fields: int = 4_096

    def __post_init__(self) -> None:
        # Same domain as IndustrialLimits: a bool or non-int would either
        # crash a comparison mid-parse or silently lift a bound.
        for name, value in asdict(self).items():
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive integer, got {value!r}")


def _coerce_limits(limits: "FormatLimits | Mapping | None") -> "FormatLimits | None":
    """A kwargs dict spells the same limits object; any other type is a caller bug."""
    if isinstance(limits, Mapping):
        return FormatLimits(**limits)
    if limits is not None and not isinstance(limits, FormatLimits):
        raise TypeError(
            f"limits must be a FormatLimits instance or dict, got {type(limits).__name__}"
        )
    return limits


@dataclass(frozen=True)
class FormatResult:
    format: str
    applied: bool
    text: str
    total_records: int = 0
    kept_records: int = 0
    structurally_valid: bool = True
    reason: str = ""
    preserve_original: bool = False

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        if not self.preserve_original:
            # Keep the established serialized shape byte-compatible; the
            # explicit marker is additive only when preservation is requested.
            data.pop("preserve_original")
        return data


def _decline(
    text: str,
    format_name: str,
    reason: str,
    *,
    total_records: int = 0,
    structurally_valid: bool = True,
    preserve_original: bool = False,
) -> FormatResult:
    return FormatResult(
        format=format_name,
        applied=False,
        text=text,
        total_records=total_records,
        structurally_valid=structurally_valid,
        preserve_original=preserve_original,
        reason=reason,
    )


def _record_limit_result(
    text: str, format_name: str, records: list[str], limits: FormatLimits | None
) -> FormatResult | None:
    limits = limits or FormatLimits()
    if len(records) > limits.max_records:
        return _decline(text, format_name, "record limit exceeded", total_records=len(records))
    if any(len(record) > limits.max_record_chars for record in records):
        return _decline(text, format_name, "record size limit exceeded", total_records=len(records))
    return None


# v1.4.0 (E6): conversational filler. A reply made only of these words names
# nothing in the document, so it must behave like an empty query everywhere —
# including here, where the plain-word fallback below would otherwise turn
# "continue" into a row selector ("98% saved, 1 CSV row kept").
# compress_context.py extends its next-chat stoplist from this set.
FILLER_WORDS = frozenset(
    {
        "continue", "thanks", "thank", "ahead", "proceed", "okay", "ok",
        "sure", "lgtm", "sounds", "good", "great", "yes", "yeah", "yep",
        "cool", "done", "again", "retry", "going", "carry", "nice",
        "perfect", "please", "alright", "fine", "thx", "yup", "go", "fix",
    }
)


# v1.4.1: a command-line option copied into the query with the command
# (``rg -n NAME src``, ``git log --stat``) names no content. As a "strong"
# selector it used to crowd out the searched name itself, so a grep result
# whose every line matched NAME was matched by ``-n`` alone: no hit, no cut.
_CLI_FLAG_RE = re.compile(r"^-{1,2}[A-Za-z][A-Za-z0-9-]*$")


def _query_selectors(query: str) -> tuple[str, ...]:
    candidates = list(distinctive_query_terms(query or ""))
    candidates.extend(search_units(query or ""))
    seen: set[str] = set()
    selectors: list[str] = []
    for raw in candidates:
        value = matching_shadow(raw).strip()
        if (
            not value
            or value.startswith("script:")
            or _CLI_FLAG_RE.match(value)
            or value in GENERIC_WORDS
            or value in seen
        ):
            continue
        if len(value) < 2 and value.isascii():
            continue
        seen.add(value)
        selectors.append(value)
        if len(selectors) >= 128:
            break
    if selectors and all(value in FILLER_WORDS for value in selectors):
        # Filler-only query: no plain-word fallback (E6). Mixed queries keep
        # their filler words ("which tasks are done" still selects "done").
        return ()
    strong = [
        value
        for value in selectors
        if any(char.isdigit() for char in value)
        or any(separator in value for separator in "._:/-")
        or any(ord(char) > 127 for char in value)
    ]
    return tuple(strong or selectors)


def _query_union_selectors(parts: tuple[str, ...]) -> tuple[str, ...]:
    """Union selectors across independent query strings.

    ``_query_selectors`` prefers strong selectors within one task so ordinary
    nouns do not dilute an exact identifier. Planned tasks are independent
    objectives, though: a weak term in a task with no stronger selector still
    counts beside an exact identifier from another task.
    """
    selectors: list[str] = []
    seen: set[str] = set()
    for part in parts:
        for value in _query_selectors(part):
            if value not in seen:
                seen.add(value)
                selectors.append(value)
            if len(selectors) > 128:
                # One past the cap is enough for the caller to fail open;
                # continuing would hide later tasks behind a truncated but
                # apparently successful selection.
                return tuple(selectors)
    return tuple(selectors)


# Prometheus text exposition: '# HELP' / '# TYPE' are metadata, not Markdown headings.
_PROM_TYPE_LINE_RE = re.compile(r"(?m)^# TYPE [A-Za-z_:][\w:]* (?:counter|gauge|histogram|summary|untyped)\s*$")


def _contains_selector(text: str, selectors: tuple[str, ...]) -> bool:
    shadow = matching_shadow(text)
    for selector in selectors:
        escaped = re.escape(selector)
        if selector[:1].isascii() and selector[-1:].isascii():
            pattern = cached_compile(rf"(?<![\w]){escaped}(?![\w])", re.IGNORECASE)
            if pattern.search(shadow):
                return True
        elif selector in shadow:
            return True
    return False


def _json_loads(value: str):
    try:
        return json.loads(value)
    except (ValueError, RecursionError):
        # ValueError covers JSONDecodeError AND CPython's 4300-digit int limit:
        # a line that is a 20k-digit number (`python -c "print(2**100000)"`)
        # is not JSON for our purposes, and must not crash detection.
        return None


def _with_gaps(
    units: list[str],
    keep: list[bool],
    sep: str,
    gap_marker: Callable[[int, int], str] | None,
    total_chars: int,
) -> list[str]:
    """``units`` that are kept, with ONE marker per contiguous omitted run
    (leading and trailing runs included). All-blank runs carry nothing and get
    no marker. ``gap_marker(omitted_chars, total_chars)``. A caller marker that
    is not shorter than the omitted run is replaced by the run verbatim only
    when the marker opts in via ``inline_short``; otherwise the marker is
    always used."""
    out: list[str] = []
    run: list[str] = []

    def flush() -> None:
        nonlocal run
        if not run:
            return
        dropped = sep.join(run)
        if dropped.strip():
            if gap_marker is not None:
                marker = str(call_gap_marker(gap_marker, len(dropped), total_chars, "rows"))
                if (
                    getattr(gap_marker, "inline_short", False)
                    and len(marker) >= len(dropped)
                ):
                    out.extend(run)
                else:
                    out.append(marker)
        run = []

    for unit, kept in zip(units, keep):
        if kept:
            flush()
            out.append(unit)
        else:
            run.append(unit)
    flush()
    return out


def _jsonl_candidate_line(line: str, parsed: bool) -> bool:
    stripped = line.lstrip()
    if stripped.startswith("{"):
        return True
    if not stripped.startswith("["):
        return False
    if parsed:
        return True
    rest = stripped[1:].lstrip()
    if not rest:
        return True
    if rest[0] in '{["\'' or rest.startswith(("true", "false", "null")):
        return True
    if (_json_nonfinite_array_shape(rest) or _json_literal_array_shape(rest)
            or _json_hex_array_shape(rest)):
        return True
    return _json_numeric_array_shape(rest)


def _looks_ndjson(text: str) -> bool:
    lines = _sample_nonblank_lines(text, 32)
    if len(lines) < 2:
        return False
    sampled = lines[:32]
    parsed_flags = [_json_loads(line) is not None for line in sampled]
    candidates = sum(_jsonl_candidate_line(line, parsed) for line, parsed in zip(sampled, parsed_flags))
    parsed = sum(parsed_flags)
    sample = min(len(lines), 32)
    return candidates >= max(2, sample // 2) and parsed >= 1


def _line_separator(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


_RECORD_SPECIAL_RE = re.compile('["\r\n]')


def _split_delimited_records(text: str, delimiter: str | None = None) -> list[str] | None:
    # Perf (v1.5.0): jump from one quote / line break to the next instead of
    # stepping through every character; the records are identical.
    records: list[str] = []
    start = 0
    index = 0
    in_quotes = False
    length = len(text)
    search = _RECORD_SPECIAL_RE.search
    while True:
        found = search(text, index)
        if found is None:
            break
        index = found.start()
        char = text[index]
        if char == '"':
            if in_quotes and index + 1 < length and text[index + 1] == '"':
                index += 2
                continue
            if in_quotes or delimiter is None or index == start or text[index - 1] == delimiter:
                in_quotes = not in_quotes
            index += 1
            continue
        if not in_quotes:
            records.append(text[start:index])
            if char == "\r" and index + 1 < length and text[index + 1] == "\n":
                index += 1
            start = index + 1
        index += 1
    if in_quotes:
        return None
    if start < length:
        records.append(text[start:])
    elif text.endswith(("\n", "\r")):
        records.append("")
    while records and not records[-1]:
        records.pop()
    return records


def _parse_delimited_record(record: str, delimiter: str, limits: FormatLimits) -> list[str] | None:
    if len(record) > limits.max_record_chars:
        return None
    try:
        rows = list(csv.reader(io.StringIO(record), delimiter=delimiter, strict=True))
    except (csv.Error, UnicodeError):
        return None
    if len(rows) != 1 or len(rows[0]) > limits.max_fields:
        return None
    return rows[0]


def _detect_delimiter(text: str) -> str | None:
    has_quotes = '"' in text
    shared_records = None
    for delimiter in ("\t", ","):
        if delimiter not in text:
            continue
        if has_quotes:
            records = _split_delimited_records(text, delimiter)
        else:
            if shared_records is None:
                shared_records = _split_delimited_records(text)
            records = shared_records
        if not records or len(records) < 2:
            continue
        n = len(records)
        idx = sorted(set(range(min(8, n))) | set(range(max(0, n - 8), n)) | {i * n // 17 for i in range(1, 17)})
        sample = [records[i] for i in idx]
        parsed = [_parse_delimited_record(record, delimiter, FormatLimits()) for record in sample]
        if any(row is None for row in parsed):
            continue
        widths = [
            len(row or [])
            for record, row in zip(sample, parsed)
            if not ROW_OMISSION_RE.fullmatch(record)
        ]
        if widths and min(widths) >= 2 and len(set(widths)) == 1:
            return delimiter
    return None


def _looks_vertical(text: str) -> bool:
    if _VERTICAL_MARKUP_RE.search(text):
        return True
    lines = [line for line in text.splitlines() if line.strip()][:128]
    if len(lines) < 6:
        return False
    short = sum(
        (len(line.strip()) if line.isascii() else len(graphemes(line.strip()))) <= 2
        for line in lines
    )
    return short / len(lines) >= 0.8


# 1.10.0 (E7): YAML forbids tabs in indentation. A tab-indented line that is neither a mapping entry nor a sequence
# item (a whitespace-aligned table row, as in `zpool status`) means the text is not YAML, and the subtree adapter
# would delete rows it cannot parse.
_TAB_NOT_YAML_RE = re.compile(r"(?m)^[ ]*\t[ \t]*(?![-?][ \t])(?![^\s:#][^:\n]{0,120}:(?:[ \t]|$))\S")

_XML_DECLARATION_RE = re.compile(r"<!DOCTYPE|<!ENTITY", re.IGNORECASE | re.ASCII)


_YAML_BLOCK_START_RE = re.compile(r"^(?P<indent>[ \t]*)(?:[^\s:#][^:\n]*:[ \t]*|-[ \t]+(?:[&!][^\s#]+[ \t]+)*)[|>](?:[+-]?[0-9]?|[0-9][+-])(?:[ \t]*(?:#.*)?)$")


def _split_ascii_lines(text: str) -> list[str]:
    """Split on LF, CRLF, or bare CR without treating Unicode separators as breaks."""
    if not text:
        return []
    lines = re.split(r"\r\n|\r|\n", text)
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _mask_yaml_block_scalar_lines(lines: list[str]) -> list[str]:
    """Input lines with YAML block-scalar contents blanked, preserving indexes."""
    masked: list[str] = []
    scalar_indent: int | None = None
    toml_context = False
    toml_string: str | None = None
    for line in lines:
        yaml_content = False
        if scalar_indent is not None:
            if line.strip():
                indent = len(line) - len(line.lstrip(" \t"))
                if indent <= scalar_indent:
                    scalar_indent = None
                else:
                    yaml_content = True
            else:
                yaml_content = True
        if yaml_content:
            masked.append("")
            continue
        if toml_string is None:
            match = _YAML_BLOCK_START_RE.match(line)
            if match is not None:
                scalar_indent = len(match.group("indent"))
        masked.append(line)
        stripped = line.strip()
        if (
            _TOML_ASSIGNMENT_START_RE.match(line) is not None
            or re.match(r"^(?:\[\[[^\[\]\n]+\]\]|\[[^\[\]\n]+\])\s*(?:#.*)?$", stripped)
        ):
            toml_context = True
        if toml_context:
            toml_string = _advance_multiline_state(line, toml_string)
    return masked


def detect_format(text: str) -> str:
    value = str(text or "")
    stripped = value.lstrip()
    if re.search(r"<!doctype\s+html|<html\b", stripped[:512], re.IGNORECASE):
        return "html"
    if stripped.startswith("<") and stripped.rstrip().endswith(">"):
        if _XML_DECLARATION_RE.search(stripped):
            return "xml"
        try:
            ET.fromstring(stripped)
        except (ET.ParseError, RecursionError, UnicodeError):
            pass
        else:
            return "xml"
    if _looks_ndjson(value):
        return "ndjson"
    if stripped[:1] in {"{", "["} and _json_loads(stripped) is not None:
        return "json"
    # v1.4.0 (E4): agent outputs that are NOT tables run before the table
    # detectors — a numbered read is a two-column TSV, Python is "YAML".
    if detect_unified_diff(value):
        return "diff"
    if detect_grep_lines(value):
        return "grep"
    if is_numbered_code(value):
        return "numbered_code"
    if detect_test_runner(value):
        return "test_output"  # pytest/jest/go/cargo: not YAML ("failures:")
    is_code = looks_like_code(value)
    if is_code:
        return "code"
    if _looks_pipe_table(value):
        return "markdown_table"
    delimiter = _detect_delimiter(value)
    if delimiter and looks_like_diagnostics(value):
        delimiter = None  # compiler/test/runtime diagnostics, not a table
    if delimiter and rejects_table(value, stable_columns=False):
        delimiter = None  # code with commas/tabs, not a table
    if delimiter == "\t":
        return "tsv"
    if delimiter == ",":
        return "csv"
    # ``^\s*`` in a multiline pattern also eats newlines, so a run of blank
    # lines was rescanned from every line start (quadratic): same-line
    # whitespace only, which finds the same lines.
    if len(re.findall(r"(?im)^[^\S\n]*(?:CREATE|INSERT|UPDATE|DELETE|SELECT|ALTER|DROP|WITH)\b", value)) >= 2:
        return "sql"
    unfenced_value = "\n".join(_mask_markdown_fenced_lines(_mask_yaml_block_scalar_lines(_split_ascii_lines(value))))
    unfenced_lines = _split_ascii_lines(unfenced_value)
    markdown_heading = False
    for index, line in enumerate(unfenced_lines):
        if re.match(r"^#{1,6}\s+", line):
            following = unfenced_lines[index + 1] if index + 1 < len(unfenced_lines) else ""
            if not re.match(r"^\s*\[", following):
                markdown_heading = True
                break
    array_header_count = len(re.findall(r"(?im)^\[\[[^\[\]\n]+\]\]\s*(?:#.*)?$" if markdown_heading else r"(?im)^[^\S\n]*\[\[[^\[\]\n]+\]\]\s*(?:#.*)?$", unfenced_value))
    table_header_count = len(re.findall(r"(?im)^\[[^\[\]\n]+\]\s*(?:#.*)?$" if markdown_heading else r"(?im)^[^\S\n]*\[[^\[\]\n]+\]\s*(?:#.*)?$", unfenced_value))
    if (
        array_header_count + table_header_count >= 2
        and re.search(
            r"(?m)^[^\S\n]*(?:[A-Za-z_][\w.-]*|\"[^\"\n]+\"|'[^'\n]+')\s*=",
            unfenced_value,
        )
    ):
        return "ini"
    if _PROM_TYPE_LINE_RE.search(value) and re.search(r"(?m)^# HELP ", value):
        return "text"
    markdown = bool(re.search(r"(?m)^#{1,6}\s+|^```|^~~~", value))
    yaml_parent = re.search(
        r"(?m)^[^\s:#][^:\n]{0,120}:\s*$",
        value,
    )
    yaml_child = re.search(
        r"(?m)^[ \t]+(?:[-?][ \t]+)?[^\s:#][^:\n]{0,120}:\s*(?:\S.*)?$",
        value,
    )
    if (
        yaml_parent
        and yaml_child
        and not code_vetoes_yaml(value)
        and not looks_like_diagnostics(value)
        and not looks_like_stack_trace(value)
        # A heading-shaped YAML comment must not hide anchor/alias dependencies.
        and (not markdown or yaml_requires_original(value))
        and not _TAB_NOT_YAML_RE.search(value)
    ):
        return "yaml"
    if markdown:
        return "markdown"
    if _looks_vertical(value):
        return "vertical"
    return "text"


_VERTICAL_MARKUP_RE = re.compile(r"writing-mode\s*:", re.IGNORECASE)
_YAML_REFERENCE_RE = re.compile(r'(?:^|[\s,:\[{])(?:&|\*)[^\s,\[\]{}]+', re.MULTILINE)


def yaml_requires_original(text: str) -> bool:
    """Conservative anchor/alias guard: YAML references need the original
    document, so a partial render declines instead of inventing closure."""
    return bool(_YAML_REFERENCE_RE.search(text or ""))


def _adapt_ndjson(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) > limits.max_records:
        return _decline(text, "ndjson", "record limit exceeded", total_records=len(lines))
    kept: list[str] = []
    flags: list[bool] = []

    def checked_object(pairs):
        return _unique_object(pairs, limits.max_fields)

    def reject_constant(value):
        raise ValueError("non-finite JSON constant")

    for line in lines:
        try:
            if len(line) > limits.max_record_chars:
                raise ValueError("record size limit exceeded")
            if json.loads(line, object_pairs_hook=checked_object, parse_constant=reject_constant) is None:
                raise ValueError("null record is not selectable")
        except (ValueError, RecursionError):
            return _decline(
                text,
                "ndjson",
                "malformed JSON record",
                total_records=len(lines),
                structurally_valid=False,
            )
        hit = _contains_selector(line, selectors)
        flags.append(hit)
        if hit:
            kept.append(line)
    if not kept or len(kept) == len(lines):
        return _decline(text, "ndjson", "no selective record match", total_records=len(lines))
    out_lines = kept if gap_marker is None else _with_gaps(lines, flags, "\n", gap_marker, len(text))
    return FormatResult(
        format="ndjson",
        applied=True,
        text=_line_separator(text).join(out_lines),
        total_records=len(lines),
        kept_records=len(kept),
        reason="exact matching NDJSON records",
    )


def _adapt_delimited(
    text: str,
    selectors: tuple[str, ...],
    limits: FormatLimits,
    delimiter: str,
    format_name: str,
    gap_marker: Callable[[int, int], str] | None = None,
) -> FormatResult:
    records = _split_delimited_records(text, delimiter)
    if records is None:
        return _decline(text, format_name, "unmatched quote", structurally_valid=False)
    if len(records) - 1 > limits.max_records:
        return _decline(text, format_name, "record limit exceeded", total_records=max(0, len(records) - 1))
    parsed = [_parse_delimited_record(record, delimiter, limits) for record in records]
    if not parsed or any(row is None for row in parsed):
        return _decline(text, format_name, "invalid delimited record", structurally_valid=False)
    gap_rows = [bool(ROW_OMISSION_RE.fullmatch(record)) for record in records]
    width_rows = [row for row, is_gap in zip(parsed, gap_rows) if not is_gap]
    width = len(width_rows[0] or []) if width_rows else 0
    if width < 2 or any(len(row or []) != width for row in width_rows[1:]):
        return _decline(text, format_name, "inconsistent field count", structurally_valid=False)
    data_rows = [not is_gap for is_gap in gap_rows[1:]]
    flags = [
        is_gap or _contains_selector("\t".join(row or []), selectors)
        for row, is_gap in zip(parsed[1:], gap_rows[1:])
    ]
    kept = [record for record, hit in zip(records[1:], flags) if hit]
    kept_data = sum(1 for hit, is_data in zip(flags, data_rows) if hit and is_data)
    total = sum(data_rows)
    if not kept_data or kept_data == total:
        return _decline(text, format_name, "no selective record match", total_records=total)
    if gap_marker is None:
        result_records = [records[0], *kept]
    else:
        result_records = [
            records[0],
            *_with_gaps(records[1:], flags, "\n", gap_marker, len(text)),
        ]
    return FormatResult(
        format=format_name,
        applied=True,
        text=_line_separator(text).join(result_records),
        total_records=total,
        kept_records=kept_data,
        reason="header plus exact matching records",
    )


_OUTLIER_NUMBER_RE = re.compile(r"^-?\d+(\.\d+)?%?$")


def _adapt_delimited_outliers(
    text: str,
    query: str,
    limits: FormatLimits,
    delimiter: str,
    format_name: str,
    gap_marker: Callable[[int, int], str] | None = None,
) -> FormatResult:
    records = _split_delimited_records(text, delimiter)
    if records is None:
        return _decline(text, format_name, "unmatched quote", structurally_valid=False)
    if len(records) - 1 > limits.max_records:
        return _decline(text, format_name, "record limit exceeded", total_records=max(0, len(records) - 1))
    parsed = [_parse_delimited_record(record, delimiter, limits) for record in records]
    if not parsed or any(row is None for row in parsed):
        return _decline(text, format_name, "invalid delimited record", structurally_valid=False)
    gap_rows = [bool(ROW_OMISSION_RE.fullmatch(record)) for record in records]
    width_rows = [row for row, is_gap in zip(parsed, gap_rows) if not is_gap]
    width = len(width_rows[0] or []) if width_rows else 0
    if width < 2 or any(len(row or []) != width for row in width_rows[1:]):
        return _decline(text, format_name, "inconsistent field count", structurally_valid=False)

    indexed_data_rows = [
        (index, row)
        for index, (row, is_gap) in enumerate(zip(parsed[1:], gap_rows[1:]))
        if row is not None and not is_gap
    ]
    data_rows = [row for _, row in indexed_data_rows]
    total = len(data_rows)
    kept_indices, reason = _select_table_outliers(text, query, delimiter, data_rows)
    if not kept_indices:
        return _decline(text, format_name, reason, total_records=total)

    if gap_marker is None:
        kept_data_indices = set(kept_indices)
        kept_record_positions = {
            record_index
            for data_index, (record_index, _) in enumerate(indexed_data_rows)
            if data_index in kept_data_indices
        }
        kept_records = [
            record
            for index, (record, is_gap) in enumerate(zip(records[1:], gap_rows[1:]))
            if is_gap or index in kept_record_positions
        ]
        omitted = total - len(kept_indices)
        result_records = [
            records[0],
            *kept_records,
            f"... {omitted} of {total} rows omitted",
        ]
    else:
        keep_flags = [is_gap for is_gap in gap_rows[1:]]
        kept_data_indices = set(kept_indices)
        for data_index, (record_index, _) in enumerate(indexed_data_rows):
            if data_index in kept_data_indices:
                keep_flags[record_index] = True
        result_records = [
            records[0],
            *_with_gaps(records[1:], keep_flags, "\n", gap_marker, len(text)),
        ]

    return FormatResult(
        format=format_name,
        applied=True,
        text=_line_separator(text).join(result_records),
        total_records=total,
        kept_records=len(kept_indices),
        reason="header plus outlier and matching records",
    )


def _select_table_outliers(
    text: str, query: str, delimiter: str, data_rows: list[list[str]],
) -> tuple[list[int], str]:
    total = len(data_rows)
    if total < 20:
        return [], "too few records for outliers"

    outlier_flags = [False] * total
    width = len(data_rows[0])

    for col in range(width):
        values = [row[col] if row and col < len(row) else "" for row in data_rows]
        counts: dict[str, int] = {}
        for value in values:
            counts[value] = counts.get(value, 0) + 1
            if len(counts) > 5:
                break
        if counts and len(counts) <= 5:
            most_common_value, most_common_count = max(counts.items(), key=lambda item: item[1])
            if most_common_count * 100 >= total * 75:
                for index, value in enumerate(values):
                    if value != most_common_value:
                        outlier_flags[index] = True

        parsed_values: list[tuple[int, str, float]] = []
        for row_index, value in enumerate(values):
            if _OUTLIER_NUMBER_RE.fullmatch(value):
                number_text = value[:-1] if value.endswith("%") else value
                try:
                    number = float(number_text)
                except ValueError:
                    continue
                if not math.isfinite(number):
                    return [], "numeric field exceeds finite range"
                parsed_values.append((row_index, value, number))
        if len(parsed_values) * 10 < total * 9:
            continue
        numbers = sorted(number for _, _, number in parsed_values)
        if not numbers:
            continue
        midpoint = len(numbers) // 2
        if len(numbers) % 2:
            median = numbers[midpoint]
        else:
            median = (numbers[midpoint - 1] + numbers[midpoint]) / 2
        if median > 0:
            threshold = 5 * median
            for row_index, _, number in parsed_values:
                if number >= threshold:
                    outlier_flags[row_index] = True
        for row_index, value, number in parsed_values:
            if value.endswith("%") and number >= 90:
                outlier_flags[row_index] = True

    filler_words = set(FILLER_WORDS)
    generic_words = set(GENERIC_WORDS)
    stop_words = {
        "which", "what", "where", "when", "why", "how",
        "the", "was", "were", "are", "is", "did", "does",
    }
    guard_words: set[str] = set()
    query_words: set[str] = set()
    for word in re.findall(r"[a-z]{3,}", (query or "").lower()):
        if word in stop_words or word in filler_words:
            continue
        guard_words.add(word)
        if word not in generic_words:
            query_words.add(word)
        for suffix in ("ing", "ed", "s"):
            if word.endswith(suffix) and len(word) - len(suffix) >= 3:
                stem = word[: -len(suffix)]
                if stem in stop_words or stem in filler_words:
                    continue
                guard_words.add(stem)
                if word not in generic_words and stem not in generic_words:
                    query_words.add(stem)

    lower_text = text.lower()
    if guard_words and not any(word in lower_text for word in guard_words):
        return [], "query unrelated to table"

    query_flags = [False] * total
    if query_words:
        lower_rows = [delimiter.join(row or []).lower() for row in data_rows]
        for word in query_words:
            matches = [index for index, row in enumerate(lower_rows) if word in row]
            if len(matches) * 5 <= total:
                for index in matches:
                    query_flags[index] = True

    kept_indices = [
        index for index in range(total) if outlier_flags[index] or query_flags[index]
    ]
    if not kept_indices:
        return [], "no outliers"
    if len(kept_indices) * 5 > total:
        return [], "too many outliers"
    return kept_indices, ""


def _selector_is_distinctive(selector: str) -> bool:
    return any(ch.isdigit() or ch in "._:/-" or ord(ch) > 127 for ch in selector)


def _adapt_markdown(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    lines = text.splitlines()
    sections: list[tuple[list[tuple[int, str]], list[str], int]] = []
    ancestors: dict[int, tuple[int, str]] = {}
    current_ancestors: list[tuple[int, str]] = []
    current: list[str] = []
    current_start = 0
    in_fence = False
    fence_marker = ""

    def flush() -> None:
        nonlocal current
        if current:
            sections.append((list(current_ancestors), current, current_start))
            current = []

    for index, line in enumerate(lines):
        fence = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if fence:
            marker, rest = fence.groups()
            if not in_fence:
                if marker[0] != "`" or "`" not in rest:
                    in_fence = True
                    fence_marker = marker
            elif marker[0] == fence_marker[0] and len(marker) >= len(fence_marker) and not rest.strip():
                in_fence = False
            current.append(line)
            continue
        heading = None if in_fence else re.match(r"^(#{1,6})\s+", line)
        if heading:
            flush()
            level = len(heading.group(1))
            ancestors = {depth: value for depth, value in ancestors.items() if depth < level}
            current_ancestors = [ancestors[depth] for depth in sorted(ancestors)]
            ancestors[level] = (index, line)
            current = [line]
            current_start = index
        else:
            current.append(line)
    flush()
    if in_fence:
        return _decline(text, "markdown", "unterminated code fence", structurally_valid=False)
    records = ["\n".join(body) for _, body, _ in sections]
    limited = _record_limit_result(text, "markdown", records, limits)
    if limited is not None:
        return limited
    flags = [_contains_selector(record, selectors) for record in records]
    selected = [section for section, hit in zip(sections, flags) if hit]
    if not selected or len(selected) == len(sections):
        return _decline(text, "markdown", "no selective section match", total_records=len(sections))
    output: list[str] = []
    seen_headings: set[int] = set()
    run_start = 0  # first section not yet emitted or accounted for as omitted
    selected_ids = [i for i, hit in enumerate(flags) if hit]
    for position, (parents, body, start) in zip(selected_ids, selected):
        if gap_marker is not None and position > run_start:
            dropped = "\n".join("\n".join(sections[i][1]) for i in range(run_start, position))
            if dropped.strip():
                output.append(str(call_gap_marker(gap_marker, len(dropped), len(text), "other")))
        run_start = position + 1
        for heading_id, heading in parents:
            if heading_id not in seen_headings:
                output.append(heading)
                seen_headings.add(heading_id)
        if output and output[-1].strip() and body and body[0].strip():
            output.append("")
        output.extend(body)
        if body and body[0].startswith("#"):
            seen_headings.add(start)
    if gap_marker is not None and run_start < len(sections):
        dropped = "\n".join("\n".join(sections[i][1]) for i in range(run_start, len(sections)))
        if dropped.strip():
            output.append(str(call_gap_marker(gap_marker, len(dropped), len(text), "other")))
    return FormatResult(
        format="markdown",
        applied=True,
        text="\n".join(output).strip("\n"),
        total_records=len(sections),
        kept_records=len(selected),
        reason="matching sections with ancestor headings",
    )


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


_YAML_DOCUMENT_START_RE = re.compile(r"^---(?:[ \t]|$)")
_YAML_EMPTY_START_RE = re.compile(r"^---(?:[ \t]+(?:#.*)?)?$")
_YAML_BLOCK_SCALAR_RE = re.compile(
    r"(?m)(?:^[ \t]*|[:?\-][ \t]+)[|>](?:[1-9][+-]?|[+-][1-9]?)?(?:[ \t]+#[^\n]*)?[ \t\r]*$"
)
_YAML_MAPPING_COMMENT_RE = re.compile(r"""^[ ]*(?:-[ \t]+)?[^ \t#:'"\[\]{}][^:#'"\[\]{}]*:[ \t]+#""")


def _ends_yaml_mapping_key(line: str) -> bool:
    return line.rstrip().endswith(":") or bool(_YAML_MAPPING_COMMENT_RE.match(line))


def _adapt_yaml_documents(
    text: str, selectors: tuple[str, ...], limits: FormatLimits,
    gap_marker: Callable[[int, int], str] | None = None,
) -> FormatResult:
    lines = text.splitlines()
    if any(line.startswith("%") for line in lines):
        return _decline(text, "yaml", "document directives require the original stream")
    starts = [0]
    starts.extend(i for i, line in enumerate(lines) if i and _YAML_DOCUMENT_START_RE.match(line))
    bounds = [(start, starts[i + 1] if i + 1 < len(starts) else len(lines))
              for i, start in enumerate(starts)]
    bounds = [(start, end) for start, end in bounds
              if any(line.strip() and not _YAML_EMPTY_START_RE.fullmatch(line) for line in lines[start:end])]
    if len(bounds) > limits.max_records:
        return _decline(text, "yaml", "document count exceeds format limit", total_records=len(bounds))
    documents = ["\n".join(lines[start:end]) for start, end in bounds]
    if any(len(document) > limits.max_record_chars for document in documents):
        return _decline(text, "yaml", "document size exceeds format limit", total_records=len(bounds))
    selected: set[int] = set()
    for selector in selectors:
        matches = {i for i, document in enumerate(documents)
                   if _contains_selector(document, (selector,))}
        if 0 < len(matches) < len(documents):
            selected.update(matches)
    if not selected or len(selected) == len(documents):
        return _decline(text, "yaml", "no selective document match", total_records=len(bounds))
    flags = [False] * len(lines)
    for i in selected:
        start, end = bounds[i]
        flags[start:end] = [True] * (end - start)
    output = "\n".join(
        [line for line, keep in zip(lines, flags) if keep]
        if gap_marker is None else _with_gaps(lines, flags, "\n", gap_marker, len(text))
    ).strip("\n")
    return FormatResult(
        format="yaml", applied=True, text=output,
        total_records=len(documents), kept_records=len(selected),
        reason="matching complete documents",
    )


def _adapt_yaml(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    """Keep each matching subtree with its parent keys.

    1.10.0: the per-match backward scans (list anchor, parent key), the prefix scan of ancestor keys and the
    forward subtree scan were O(lines) per match, so a large text with many matches was quadratic (600K chars:
    over two minutes). The same selection is now computed from monotone stacks and a next-line table, in
    O(lines + matches); ``tests/test_perf_regressions.py`` pins it against the previous
    implementation on randomised documents."""
    if _YAML_BLOCK_SCALAR_RE.search(text):
        return _decline(text, "yaml", "block scalars require whole-document selection")
    lines = text.splitlines()
    n = len(lines)
    nonblank = [index for index, line in enumerate(lines) if line.strip()]
    limited = _record_limit_result(text, "yaml", [lines[index] for index in nonblank], limits)
    if limited is not None:
        return limited
    indents = [_indent(line) for line in lines]
    # content lines (what the scans look at): non-blank and not a comment.
    # Comments cannot anchor a structural record by themselves; if one is the
    # only hit, the adapter declines instead of emitting a fragment without it.
    content = [index for index in nonblank if not lines[index].lstrip().startswith("#")]
    matches = [index for index in content if _contains_selector(lines[index], selectors)]
    has_document_separator = any(line.rstrip() == "---" for line in lines)
    is_list = {index: re.match(r"^\s*-\s+", lines[index]) is not None for index in content}
    is_colon = {index: _ends_yaml_mapping_key(lines[index]) for index in content}
    same_indent_parent: dict[int, int] = {}
    active_colons: dict[int, int] = {}
    active_depths: list[int] = []
    for index in content:
        depth = indents[index]
        while active_depths and active_depths[-1] > depth:
            del active_colons[active_depths.pop()]
        same_indent_parent[index] = active_colons.get(depth, -1)
        if is_colon[index] and not is_list[index]:
            if not active_depths or active_depths[-1] != depth:
                active_depths.append(depth)
            active_colons[depth] = index
    colon_nonblank = [index for index in nonblank
                     if is_colon.get(index) or (index not in is_colon and lines[index].rstrip().endswith(":"))]
    separators = [index for index, line in enumerate(lines) if line.rstrip() == "---"] if has_document_separator else []
    # next nonblank line (strictly after i) whose indent is <= indents[i]; n when none
    next_le = [n] * n
    stack: list[int] = []
    for index in reversed(content):
        # YAML comments are annotations, not structure: their indentation does
        # not end the record around them. Blank lines are already excluded.
        while stack and indents[stack[-1]] > indents[index]:
            stack.pop()
        next_le[index] = stack[-1] if stack else n
        stack.append(index)

    list_owner = [-1] * n
    list_root: dict[int, int] = {}
    active_lists: list[int] = []
    active_list_indents: list[int] = []

    def pop_active_list() -> None:
        active_lists.pop()
        active_list_indents.pop()

    for index in content:
        depth = indents[index]
        while active_lists and next_le[active_lists[-1]] <= index:
            pop_active_list()
        if is_list[index]:
            while active_list_indents and active_list_indents[-1] >= depth:
                pop_active_list()
            while active_lists and next_le[active_lists[-1]] <= index:
                pop_active_list()
            list_root[index] = active_lists[0] if active_lists else index
            list_owner[index] = index
            active_lists.append(index)
            active_list_indents.append(depth)
        else:
            owner_pos = bisect.bisect_right(active_list_indents, depth) - 1
            if owner_pos >= 0:
                list_owner[index] = active_lists[owner_pos]

    selected: set[int] = set()
    same_indent_parents: set[int] = set()
    spans: list[tuple[int, int]] = []
    prefix_anchor: dict[int, int] = {}  # anchor indent -> largest anchor seen (its ancestor keys are a prefix)
    colon_stack: list[int] = []         # content colon lines, strictly increasing indent bottom -> top
    colon_indents: list[int] = []
    cpos = 0                            # next entry of `content` not yet pushed on the colon stack
    for match in matches:
        match_indent = indents[match]
        while cpos < len(content) and content[cpos] < match:
            line_index = content[cpos]
            cpos += 1
            if is_colon[line_index]:
                d = indents[line_index]
                while colon_indents and colon_indents[-1] >= d:
                    colon_indents.pop()
                    colon_stack.pop()
                colon_stack.append(line_index)
                colon_indents.append(d)
        anchor = match
        list_anchor_found = False
        owner = list_owner[match]
        if owner >= 0:
            # A nested-list hit is evidence inside the enclosing sequence record,
            # not a standalone fragment. ``list_root`` is precomputed from the
            # active indentation spans, keeping the lookup bounded while avoiding
            # unrelated earlier items whose spans already ended.
            anchor = list_root.get(owner, owner)
            list_anchor_found = True
        if not list_anchor_found:
            # nearest content colon line before the match with indent < match_indent
            k = bisect.bisect_left(colon_indents, match_indent) - 1
            if k >= 0:
                anchor = colon_stack[k]
        anchor_indent = indents[anchor]
        if anchor_indent == 0 and has_document_separator:
            at = bisect.bisect_left(separators, match)
            doc_start = separators[at - 1] + 1 if at > 0 else 0
            at = bisect.bisect_right(separators, match)
            doc_end = separators[at] if at < len(separators) else n
            if doc_end - doc_start <= 60:
                selected.update(range(doc_start, doc_end))
                continue
        if is_list.get(anchor):
            parent = same_indent_parent.get(anchor, -1)
            if parent >= 0:
                # YAML permits an indentationless sequence as a mapping value:
                # the parent key can have the same indent as its ``-`` rows.
                # Keep that key, or the selected rows read as a root sequence.
                same_indent_parents.add(parent)
        if prefix_anchor.get(anchor_indent, -1) < anchor:
            prefix_anchor[anchor_indent] = anchor
        spans.append((anchor, max(anchor + 1, next_le[anchor])))
    if prefix_anchor:
        anchor_indents = sorted(prefix_anchor)
        latest = [prefix_anchor[depth] for depth in anchor_indents]
        for position in range(len(latest) - 2, -1, -1):
            latest[position] = max(latest[position], latest[position + 1])
        for index in colon_nonblank:
            if index >= latest[0]:
                break
            deeper = bisect.bisect_right(anchor_indents, indents[index])
            if deeper < len(latest) and index < latest[deeper]:
                selected.add(index)
    selected.update(same_indent_parents)
    spans.sort()
    merged_end = -1
    for start, end in spans:
        start = max(start, merged_end)
        if end > start:
            selected.update(range(start, end))
            merged_end = end
    if not selected or len(selected) >= len(lines):
        return _decline(text, "yaml", "no selective subtree match", total_records=len(nonblank))
    if gap_marker is None:
        output = "\n".join(lines[index] for index in sorted(selected)).strip("\n")
    else:
        flags = [index in selected for index in range(len(lines))]
        output = "\n".join(_with_gaps(lines, flags, "\n", gap_marker, len(text))).strip("\n")
    return FormatResult(
        format="yaml",
        applied=True,
        text=output,
        total_records=len(nonblank),
        kept_records=sum(bool(lines[index].strip()) for index in selected),
        reason="matching subtree with parent keys",
    )


def _adapt_yaml_documents_outliers(text, gap_marker, limits: FormatLimits) -> FormatResult:
    if _YAML_BLOCK_SCALAR_RE.search(text):
        return _decline(text, "yaml", "block scalars cannot be compared line by line")
    lines = text.splitlines()
    if any(line.startswith("%") for line in lines):
        return _decline(text, "yaml", "document directives require the original stream")
    starts = [0]
    for idx, line in enumerate(lines):
        if _YAML_DOCUMENT_START_RE.match(line) and starts[-1] != idx:
            starts.append(idx)

    docs = []
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else len(lines)
        nonblank = [
            line
            for line in lines[start:end]
            if line.strip() and not _YAML_EMPTY_START_RE.fullmatch(line)
        ]
        if nonblank:
            docs.append({"start": start, "end": end, "nonblank": nonblank})

    total_docs = len(docs)
    limited = _record_limit_result(
        text, "yaml", ["\n".join(lines[doc["start"]:doc["end"]]) for doc in docs], limits
    )
    if limited is not None:
        return limited
    if total_docs < 5:
        return _decline(
            text,
            "yaml",
            "fewer than 5 non-empty documents",
            total_records=total_docs,
        )
    for doc in docs:
        if len(doc["nonblank"]) > 60:
            return _decline(
                text,
                "yaml",
                "document has more than 60 non-blank lines",
                total_records=total_docs,
            )

    def _template_and_values(nonblank_lines):
        template = []
        values = []
        for line in nonblank_lines:
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if ":" in stripped:
                key, _, rest = stripped.partition(":")
                template.append((indent, key))
                values.append(rest.strip())
            else:
                template.append((indent, "<item>"))
                values.append(line.lstrip())
        return tuple(template), values

    for doc in docs:
        doc["template"], doc["values"] = _template_and_values(doc["nonblank"])

    groups = {}
    for idx, doc in enumerate(docs):
        groups.setdefault(doc["template"], []).append(idx)

    repeated = {
        template: idxs for template, idxs in groups.items() if len(idxs) >= 4
    }
    if not repeated:
        return _decline(
            text,
            "yaml",
            "no repeated document template",
            total_records=total_docs,
        )

    keep = [False] * total_docs
    for template, idxs in groups.items():
        if len(idxs) < 4:
            for idx in idxs:
                keep[idx] = True
            continue

        keep[idxs[0]] = True
        group_size = len(idxs)
        positions = len(docs[idxs[0]]["template"])
        dominant = {}
        for pos in range(positions):
            counts = {}
            for idx in idxs:
                value = docs[idx]["values"][pos]
                counts[value] = counts.get(value, 0) + 1
            if len(counts) == group_size:
                continue
            best_value = None
            best_count = 0
            for value, count in counts.items():
                if count > best_count:
                    best_value = value
                    best_count = count
            if best_count * 5 >= group_size * 3:
                dominant[pos] = best_value

        for idx in idxs[1:]:
            for pos, value in dominant.items():
                if docs[idx]["values"][pos] != value:
                    keep[idx] = True
                    break

    kept_count = sum(keep)
    if kept_count * 5 >= total_docs * 4:
        return _decline(
            text,
            "yaml",
            "kept documents are too common",
            total_records=total_docs,
        )

    flags = [False] * len(lines)
    for idx, is_kept in enumerate(keep):
        if not is_kept:
            continue
        for line_idx in range(docs[idx]["start"], docs[idx]["end"]):
            flags[line_idx] = True

    if gap_marker is None:
        output = "\n".join(
            lines[idx] for idx, flag in enumerate(flags) if flag
        ).strip("\n")
    else:
        output = "\n".join(
            _with_gaps(lines, flags, "\n", gap_marker, len(text))
        ).strip("\n")

    return FormatResult(
        format="yaml",
        applied=True,
        text=output,
        total_records=total_docs,
        kept_records=kept_count,
        reason="repeated documents folded, outlier documents kept",
    )

def _adapt_xml(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    if _XML_DECLARATION_RE.search(text):
        return _decline(text, "xml", "DTD/entity declarations are not processed", structurally_valid=False)
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 3:
        return _decline(text, "xml", "no line-oriented child records")
    children = lines[1:-1]
    limited = _record_limit_result(text, "xml", children, limits)
    if limited is not None:
        return limited
    try:
        ET.fromstring(text)
    except (ET.ParseError, UnicodeError, RecursionError):
        return _decline(text, "xml", "malformed XML; original preserved", structurally_valid=False)
    root = re.match(r"^\s*<([A-Za-z_][\w.:-]*)(?:\s[^>]*)?>\s*$", lines[0])
    if root is None or not re.match(rf"^\s*</{re.escape(root.group(1))}>\s*$", lines[-1]):
        return _decline(text, "xml", "root is not line-oriented")
    for child in children:
        try:
            ET.fromstring(child)
        except UnicodeError:
            return _decline(text, "xml", "malformed Unicode in XML; original preserved",
                            structurally_valid=False)
        except (ET.ParseError, RecursionError):
            return _decline(text, "xml", "child spans multiple lines", structurally_valid=True)
    flags = [_contains_selector(child, selectors) for child in children]
    kept = [child for child, hit in zip(children, flags) if hit]
    if not kept or len(kept) == len(children):
        return _decline(text, "xml", "no selective child match", total_records=len(children))
    body = kept if gap_marker is None else _with_gaps(children, flags, "\n", gap_marker, len(text))
    return FormatResult(
        format="xml",
        applied=True,
        text="\n".join([lines[0], *body, lines[-1]]),
        total_records=len(children),
        kept_records=len(kept),
        reason="balanced root plus exact child elements",
    )


_SQL_DOLLAR_TAG_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$")
_NEUTRAL_MARKER_RE = re.compile(
    r"［(?:…(?: [^\n\x22［］]{1,120} omitted …)?|tameru:[^\n\x22［］]{1,200}|"
    r"CC-Retrieve: [0-9a-f]{24})］|《[^\n\x22［《》]{1,200}》"
)
_SQL_CLIENT_LINE_RE = re.compile(
    r"(?:go(?:[ \t]+[1-9][0-9]*)?[ \t]*(?:--[^\r\n]*)?|delimiter[ \t]+[^ \t\r\n]+[^\r\n]*)(?=[\r\n]|$)",
    re.IGNORECASE,
)


def _split_sql_statements(text: str) -> list[str] | None:
    statements: list[str] = []
    start = 0
    index = 0
    quote = ""
    line_comment = False
    block_comment = False
    while index < len(text):
        if line_comment:
            if text[index] in "\r\n":
                line_comment = False
            index += 1
            continue
        if block_comment:
            if text.startswith("/*", index):
                return None  # SQL dialects disagree on nested block comments.
            if text.startswith("*/", index):
                block_comment = False
                index += 2
            else:
                index += 1
            continue
        if quote:
            char = text[index]
            if char == quote:
                if index + 1 < len(text) and text[index + 1] == quote:
                    index += 2
                    continue
                quote = ""
            elif char == "\\" and quote not in {"]", "］"} and index + 1 < len(text):
                index += 2
                continue
            index += 1
            continue
        if text.startswith("--", index):
            line_comment = True
            index += 2
            continue
        if text.startswith("/*", index):
            if text.startswith(("/*!", "/*M!"), index):
                return None  # MySQL and MariaDB executable comments are not trivia.
            block_comment = True
            index += 2
            continue
        char = text[index]
        if char in "gGdD" and _SQL_CLIENT_LINE_RE.match(text, index):
            before = index
            while before and text[before - 1] in " \t":
                before -= 1
            if not before or text[before - 1] in "\r\n":
                return None  # Client-side boundaries are not SQL statements.
        if char == "\\":
            return None  # An unquoted backslash may start a client metacommand.
        if char in {"［", "《"}:
            # Marker neutralization rewrites forged spans to ``［…］`` /
            # ``《…》``; skip a span atomically so a ``;`` inside it cannot
            # cut a statement. A bare one outside those shapes is a real
            # bracketed identifier — quote it like ``[…]``.
            marker = _NEUTRAL_MARKER_RE.match(text, index)
            if marker:
                index = marker.end()
                continue
            quote = "］" if char == "［" else "》"
            index += 1
            continue
        if char in {"'", '"', "`", "["}:
            quote = "]" if char == "[" else char
            index += 1
            continue
        if char == "$":
            match = _SQL_DOLLAR_TAG_RE.match(text, index)
            if match:
                tag = match.group(0)
                close = text.find(tag, match.end())
                if close < 0:
                    return None
                index = close + len(tag)
                continue
        if char == ";":
            statement = text[start : index + 1].strip()
            if statement:
                statements.append(statement)
            start = index + 1
        index += 1
    if quote or block_comment:
        return None
    tail = text[start:].strip()
    if tail:
        statements.append(tail)
    return statements


def _adapt_sql(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    statements = _split_sql_statements(text)
    if statements is None:
        return _decline(text, "sql", "unsafe SQL statement boundaries", structurally_valid=False)
    if len(statements) > limits.max_records:
        return _decline(text, "sql", "record limit exceeded", total_records=len(statements))
    if any(len(statement) > limits.max_record_chars for statement in statements):
        return _decline(text, "sql", "statement size limit exceeded")
    flags = [_contains_selector(statement, selectors) for statement in statements]
    kept = [statement for statement, hit in zip(statements, flags) if hit]
    if not kept or len(kept) == len(statements):
        return _decline(text, "sql", "no selective statement match", total_records=len(statements))
    body = kept if gap_marker is None else _with_gaps(statements, flags, "\n", gap_marker, len(text))
    return FormatResult(
        format="sql",
        applied=True,
        text="\n".join(body),
        total_records=len(statements),
        kept_records=len(kept),
        reason="exact matching SQL statements",
    )


_TOML_SIMPLE_KEY_PART = r"[A-Za-z0-9_-]+(?:\s*\.\s*[A-Za-z0-9_-]+)*"
_TOML_ARRAY_HEAD_RE = re.compile(
    rf"^\s*\[\[\s*({_TOML_SIMPLE_KEY_PART})\s*\]\]\s*(?:#.*)?$"
)
_TOML_TABLE_HEAD_RE = re.compile(
    rf"^\s*\[\s*({_TOML_SIMPLE_KEY_PART})\s*\]\s*(?:#.*)?$"
)
_TOML_SECTIONISH_RE = re.compile(r"^\s*\[+\s*[^\n\]]+")


def _odd_backslashes(ln: str, pos: int) -> bool:
    """``True`` when an odd run of ``\\`` precedes ``pos`` — the delimiter
    at ``pos`` is escaped (a backslash-quoted triple opens nothing)."""
    i = pos - 1
    while i >= 0 and ln[i] == "\\":
        i -= 1
    return (pos - i) % 2 == 0


def _advance_multiline_state(code: str, state: str | None) -> str | None:
    """Advance TOML multiline-string state across one line, position
    ordered. The first unescaped triple of either kind opens the string
    (a same-line triple of the other kind after the opener is literal
    content, not a competing opener); inside one only its own delimiter
    closes it; and the remainder after a close is fresh code that may
    open another string on the same line. In fresh code a ``#``/``;``
    starts a comment — triples inside it are text, never delimiters —
    and single-line quoted literals are skipped, so their quotes open
    nothing."""
    i = 0
    n = len(code)
    while i < n:
        if state is not None:
            if (
                i + 3 <= n
                and code.startswith(state, i)
                and (state == "'''" or not _odd_backslashes(code, i))
            ):
                quote = state[0]
                state = None
                i += 3
                # TOML lets one or two content quotes sit right against the
                # closing delimiter (``"""say "hi"""""``); they are string
                # content, not the start of fresh code. The run tells the two
                # grammars apart: in TOML a value's close can only be
                # followed by ``,`` ``]`` ``}`` a comment or the line end, so
                # trailing quotes are content only when the maximal run is
                # five or fewer AND such a follower comes next — otherwise
                # (Python's adjacent-literal concatenation, where the next
                # quote opens a new string) they are fresh code.
                # The count caps at three: the decision below only needs
                # two-or-fewer versus more, and scanning the whole maximal
                # run at every close re-reads the suffix once per open/close
                # cycle of a long quote run — quadratic.
                extra = 0
                while extra < 3 and i + extra < n and code[i + extra] == quote:
                    extra += 1
                if extra <= 2 and (i + extra >= n or code[i + extra] in ",]}#; \t"):
                    i += extra
                continue
            i += 1
            continue
        ch = code[i]
        if ch in "#;":
            break
        if ch == '"' and i + 3 <= n and code.startswith('"""', i):
            if not _odd_backslashes(code, i):
                state = '"""'
                i += 3
                continue
            i += 1
            continue
        if ch == "'" and i + 3 <= n and code.startswith("'''", i):
            state = "'''"
            i += 3
            continue
        if ch == '"':
            i += 1
            while i < n and code[i] != '"':
                i += 2 if code[i] == "\\" else 1
            i += 1
            continue
        if ch == "'":
            i += 1
            while i < n and code[i] != "'":
                i += 1
            i += 1
            continue
        i += 1
    return state

def _first_toml_multiline_opener_index(code: str) -> int | None:
    """First unescaped TOML multiline-string opener in fresh code, if any."""
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch in "#;":
            break
        if ch == '"' and i + 3 <= n and code.startswith('"""', i):
            if not _odd_backslashes(code, i):
                return i
            i += 1
            continue
        if ch == "'" and i + 3 <= n and code.startswith("'''", i):
            return i
        if ch == '"':
            i += 1
            while i < n and code[i] != '"':
                i += 2 if code[i] == "\\" else 1
            i += 1
            continue
        if ch == "'":
            i += 1
            while i < n and code[i] != "'":
                i += 1
            i += 1
            continue
        i += 1
    return None


_TOML_KEY_PART_RE = r'(?:[A-Za-z0-9_-]+|"(?:\\.|[^"\\\n])*"|\'[^\'\n]*\')'
_TOML_ASSIGNMENT_START_RE = re.compile(
    r"^\s*" + _TOML_KEY_PART_RE + r"(?:\s*\.\s*" + _TOML_KEY_PART_RE + r")*\s*="
)


def _line_can_open_toml_multiline(line: str) -> bool:
    """Whether a line contains a possible TOML multiline-string delimiter."""
    return '\"\"\"' in line or "'''" in line


def _mask_markdown_fenced_lines_naive(lines: list[str]) -> list[str]:
    """Input lines with Markdown fenced-code contents blanked, preserving indexes."""
    masked: list[str] = []
    fence: tuple[str, int] | None = None
    for line in lines:
        stripped = line.strip()
        if fence is None:
            opener = re.match(r"(`{3,}|~{3,})", stripped)
            if opener is not None:
                fence = (opener.group(1)[0], len(opener.group(1)))
                masked.append("")
                continue
            masked.append(line)
            continue
        closer = re.fullmatch(r"(`{3,}|~{3,})", stripped)
        if (
            closer is not None
            and closer.group(1)[0] == fence[0]
            and len(closer.group(1)) >= fence[1]
        ):
            fence = None
        masked.append("")
    return masked


def _has_toml_scan_context(lines: list[str]) -> bool:
    """Whether visible unfenced lines already look like TOML/INI assignments or sections."""
    has_section = any(
        re.match(r"^\s*(?:\[[^\[\]\n]+\]|\[\[[^\[\]\n]+\]\])\s*(?:#.*)?$", line)
        for line in lines
    )
    if has_section:
        return True
    if any(re.match(r"^#{1,6}\s+", line) for line in lines):
        return False
    return any(_TOML_ASSIGNMENT_START_RE.match(line) is not None for line in lines)


def _mask_markdown_fenced_lines(lines: list[str]) -> list[str]:
    """Input lines with Markdown fenced-code contents blanked, preserving indexes.

    Markdown input uses the naive fence mask directly. When unfenced lines already
    establish TOML/INI context, fence-shaped lines inside multiline strings are
    string content rather than Markdown structure.
    """
    naive = _mask_markdown_fenced_lines_naive(lines)
    if not _has_toml_scan_context(naive):
        return naive
    masked: list[str] = []
    fence: tuple[str, int] | None = None
    toml_string: str | None = None
    for line in lines:
        stripped = line.strip()
        if fence is None:
            opener = re.match(r"(`{3,}|~{3,})", stripped)
            if toml_string is None and opener is not None:
                fence = (opener.group(1)[0], len(opener.group(1)))
                masked.append("")
                continue
            masked.append(line)
            if toml_string is not None or _line_can_open_toml_multiline(line):
                toml_string = _advance_multiline_state(line, toml_string)
            continue
        closer = re.fullmatch(r"(`{3,}|~{3,})", stripped)
        if (
            closer is not None
            and closer.group(1)[0] == fence[0]
            and len(closer.group(1)) >= fence[1]
        ):
            fence = None
        masked.append("")
    return masked


def _has_multiline_array_value(lines: list[str]) -> bool:
    """Whether a TOML assignment opens an array literal that continues past its line.

    This lexical scan only needs conservatively correct depth: bracket-shaped
    string content and comments do not count, while array-of-tables headers are
    not assignments and never open the tracked value depth.
    """
    depth = 0
    quote: str | None = None
    for line in lines:
        escaped = False
        assignment = False
        index = 0
        while index < len(line):
            char = line[index]
            if quote is not None:
                if quote == '"' and char == "\\" and not escaped:
                    escaped = True
                    index += 1
                    continue
                if char == quote and not escaped:
                    quote = None
                escaped = False
                index += 1
                continue
            if char in {'"', "'"}:
                quote = char
            elif char == "#":
                break
            elif char == "=" and depth == 0:
                assignment = True
            elif char == "[":
                if depth > 0 or assignment:
                    depth += 1
            elif char == "]" and depth > 0:
                depth -= 1
            index += 1
        if depth > 0:
            return True
    return False


def _simple_toml_header(line: str, *, array: bool) -> str | None:
    match = (_TOML_ARRAY_HEAD_RE if array else _TOML_TABLE_HEAD_RE).match(line)
    if match is None:
        return None
    return re.sub(r"\s*\.\s*", ".", match.group(1))


@dataclass(frozen=True)
class _TomlArrayRecords:
    records: list[str]
    first_header: int
    ambiguous_reason: str | None = None


_TOML_DOTTED_KEY_RE = (
    _TOML_KEY_PART_RE + r"(?:\s*\.\s*" + _TOML_KEY_PART_RE + r")*"
)
_TOML_ARRAY_TABLE_HEADER_RE = re.compile(
    r"^\s*\[\[\s*" + _TOML_DOTTED_KEY_RE + r"\s*\]\]\s*(?:#.*)?$"
)
_TOML_TABLE_HEADER_RE = re.compile(
    r"^\s*\[\s*" + _TOML_DOTTED_KEY_RE + r"\s*\]\s*(?:#.*)?$"
)


def _scan_toml_value_fragment(
    fragment: str, state: str | None, depth: int
) -> tuple[str | None, int]:
    """Advance multiline-string and bracket depth across a TOML value fragment.

    This is a lexical evidence scan, not validation: quoted strings and comments
    do not affect depth, while bracketed array/inline-table continuations remain
    part of the value even when their contents are unusual.
    """
    i = 0
    n = len(fragment)
    while i < n:
        if state is not None:
            if (
                i + 3 <= n
                and fragment.startswith(state, i)
                and (state == "'''" or not _odd_backslashes(fragment, i))
            ):
                quote = state[0]
                state = None
                i += 3
                extra = 0
                while extra < 3 and i + extra < n and fragment[i + extra] == quote:
                    extra += 1
                if extra <= 2 and (i + extra >= n or fragment[i + extra] in ",]}#; \t"):
                    i += extra
                continue
            i += 1
            continue
        ch = fragment[i]
        if ch == "#":
            break
        if ch == '"' and i + 3 <= n and fragment.startswith('"""', i):
            if not _odd_backslashes(fragment, i):
                state = '"""'
                i += 3
                continue
            i += 1
            continue
        if ch == "'" and i + 3 <= n and fragment.startswith("'''", i):
            state = "'''"
            i += 3
            continue
        if ch == '"':
            i += 1
            while i < n and fragment[i] != '"':
                i += 2 if fragment[i] == "\\" else 1
            i += 1
            continue
        if ch == "'":
            i += 1
            while i < n and fragment[i] != "'":
                i += 1
            i += 1
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}" and depth:
            depth -= 1
        i += 1
    return state, depth


def _has_document_level_toml_array_evidence(lines: list[str]) -> bool:
    """Whether visible document structure remains TOML-like through the end.

    Indented Markdown examples can contain array-shaped lines, while valid TOML
    permits indentation. Do not decide at the first array header: prose after
    the example is document-level evidence that the input is Markdown. TOML
    comments are indistinguishable from Markdown headings, so the decision is
    based on whether any meaningful visible line is neither a TOML table,
    assignment, array header, nor bracketed-value continuation. Multiline-string
    contents are excluded.
    """
    saw_array_header = False
    toml_string: str | None = None
    value_depth = 0
    for line in _mask_markdown_fenced_lines(lines):
        if toml_string is not None:
            toml_string, value_depth = _scan_toml_value_fragment(line, toml_string, value_depth)
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if value_depth:
            toml_string, value_depth = _scan_toml_value_fragment(line, toml_string, value_depth)
            continue
        if _TOML_ARRAY_TABLE_HEADER_RE.match(line) is not None:
            saw_array_header = True
            continue
        if _TOML_TABLE_HEADER_RE.match(line) is not None:
            continue
        assignment = _TOML_ASSIGNMENT_START_RE.match(line)
        if assignment is not None:
            toml_string, value_depth = _scan_toml_value_fragment(
                line[assignment.end() :], toml_string, value_depth
            )
            continue
        return False
    return saw_array_header


def _repeated_toml_array_entries(lines: list[str]) -> bool:
    """Whether TOML array-of-tables ownership repeats or cannot be proven outside Markdown fences."""
    counts: dict[str, int] = {}
    array_headers = 0
    unclear = False
    for line in _mask_markdown_fenced_lines(lines):
        stripped = line.strip()
        if not stripped.startswith("[["):
            continue
        array_headers += 1
        name = _simple_toml_header(stripped, array=True)
        if name is None:
            unclear = True
        else:
            counts[name] = counts.get(name, 0) + 1
    return any(count > 1 for count in counts.values()) or unclear


def _toml_array_records(
    text: str, lines: list[str]
) -> _TomlArrayRecords | None:
    """Record strings for TOML repeated array-of-tables, plus preamble length.

    The INI section splitter cannot represent ``[[deps]]`` ownership: direct
    entry fields before the first ``[deps.sub]`` otherwise become unconditional
    preamble, while the subtable becomes a sibling record. Group each array
    header with its dotted child tables only when that ownership is contiguous
    and lexically clear. Quoted keys, nested arrays, header-shaped multiline
    content, multiline array values, non-contiguous subtables and other
    ambiguous spellings require the original document rather than the unsafe
    generic INI fallback.
    """
    scan_lines = _mask_markdown_fenced_lines(lines)
    scan_text = "\n".join(scan_lines)
    array_counts: dict[str, int] = {}
    array_header_count = 0
    has_unclear_array_header = False
    for line in scan_lines:
        stripped = line.strip()
        if not stripped.startswith("[["):
            continue
        array_header_count += 1
        array_name = _simple_toml_header(stripped, array=True)
        if array_name is None:
            has_unclear_array_header = True
        else:
            array_counts[array_name] = array_counts.get(array_name, 0) + 1

    def ambiguous(reason: str) -> _TomlArrayRecords:
        return _TomlArrayRecords([], -1, reason)

    if array_header_count == 0:
        return None
    if has_unclear_array_header:
        return ambiguous("quoted TOML array keys require the original document")

    simple_counts: dict[str, int] = {}
    for line in scan_lines:
        stripped = line.strip()
        if not stripped.startswith("["):
            continue
        array = _simple_toml_header(stripped, array=True)
        if array is not None:
            simple_counts[array] = simple_counts.get(array, 0) + 1
    if any(count > 1 for count in simple_counts.values()):
        return ambiguous("repeated TOML array entries require the original document")
    array_owners = set(simple_counts)
    if not array_owners:
        return ambiguous("TOML array keys require the original document")
    if chr(34) * 3 in scan_text or chr(39) * 3 in scan_text:
        return ambiguous("TOML multiline strings require the original document")
    if _has_multiline_array_value(scan_lines):
        return ambiguous("TOML multiline array values require the original document")

    spans: list[tuple[int, int]] = []
    current_start: int | None = None
    current_array: str | None = None
    first_header: int | None = None
    closed_arrays: set[str] = set()

    def close(before: int) -> None:
        nonlocal current_start, current_array
        if current_start is not None:
            spans.append((current_start, max(current_start, before)))
            current_start = None
            current_array = None

    for index, line in enumerate(scan_lines):
        stripped = line.strip()
        array = _simple_toml_header(stripped, array=True)
        table = _simple_toml_header(stripped, array=False) if array is None else None
        if array is None and table is None:
            if stripped.startswith("[") and _TOML_SECTIONISH_RE.match(stripped):
                return ambiguous("unrecognized TOML header spelling requires the original document")
            continue
        if first_header is None:
            first_header = index
        if array is not None:
            array_parts = array.split(".")
            if any(
                ".".join(array_parts[:length]) in array_owners
                for length in range(1, len(array_parts))
            ):
                return ambiguous("nested TOML arrays require the original document")
            if current_array is not None and array.startswith(current_array + "."):
                return ambiguous("nested TOML arrays require the original document")
            if array in closed_arrays:
                return ambiguous("non-contiguous TOML array entries require the original document")
            if current_array is not None and current_array != array:
                closed_arrays.add(current_array)
            close(index - 1)
            current_start = index
            current_array = array
        elif table is not None:
            if current_array is not None and table.startswith(current_array + "."):
                continue
            if current_array is not None and re.fullmatch(r"\d+(?:\.\d+)*", table):
                return ambiguous("array item shaped like a TOML table requires the original document")
            table_parts = table.split(".")
            if any(
                ".".join(table_parts[:length]) in array_owners
                for length in range(1, len(table_parts))
            ):
                return ambiguous("non-contiguous TOML array subtable ownership requires the original document")
            if current_array is not None:
                closed_arrays.add(current_array)
            close(index - 1)
            current_start = index
            current_array = None
    close(len(lines) - 1)
    if first_header is None or not spans:
        return ambiguous("TOML array ownership requires the original document")
    records = ["\n".join(lines[start:end + 1]).strip("\n") for start, end in spans]
    return _TomlArrayRecords(records, first_header)


def _has_bracketed_toml_multiline_content(lines: list[str]) -> bool:
    """Whether a line-shaped TOML section header occurs inside a multiline string."""
    state: str | None = None
    for line in _mask_markdown_fenced_lines(lines):
        scan_from = 0 if state is not None else None
        if scan_from is None:
            opener = _first_toml_multiline_opener_index(line)
            if opener is not None:
                scan_from = opener + 3
        if scan_from is not None:
            # U+2028/U+2029 are valid string content rather than TOML line
            # endings, but downstream line-oriented passes using splitlines()
            # still see them as boundaries. Treat fragments bounded by them as
            # line-shaped for the conservative string-content guard. On the
            # opener line the first fragment is preceded by the assignment,
            # not a line boundary, so only later fragments can be line-shaped.
            logical_lines = re.split("[\u2028\u2029]", line[scan_from:])
            if scan_from:
                logical_lines = logical_lines[1:]
            for logical_line in logical_lines:
                if re.match(r"^\s*\[[^\]]+\]\s*$", logical_line):
                    return True
        state = _advance_multiline_state(line, state)
    return False


def _adapt_ini(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    lines = _split_ascii_lines(text)
    array_records = _toml_array_records(text, lines)
    if array_records is not None:
        if array_records.ambiguous_reason is not None:
            return _decline(
                text,
                "ini",
                array_records.ambiguous_reason,
                preserve_original=True,
            )
        sections = array_records.records
        first_header = array_records.first_header
        limited = _record_limit_result(text, "ini", sections, limits)
        if limited is not None:
            return limited
        flags = [_contains_selector(section, selectors) for section in sections]
        if not any(flags):
            return _decline(text, "ini", "no selective section match", total_records=len(sections))
        kept = [section for section, hit in zip(sections, flags) if hit]
        if not kept or len(kept) == len(sections):
            return _decline(text, "ini", "no selective section match", total_records=len(sections))
        body = kept if gap_marker is None else _with_gaps(sections, flags, "\n\n", gap_marker, len(text))
        return FormatResult(
            format="ini",
            applied=True,
            text="\n".join([*lines[:first_header], "\n\n".join(body)]),
            total_records=len(sections),
            kept_records=len(kept),
            reason="exact matching INI/TOML sections",
        )
    if _has_bracketed_toml_multiline_content(lines):
        return _decline(
            text,
            "ini",
            "bracketed TOML multiline string content requires the original document",
            preserve_original=True,
        )
    starts = [index for index, line in enumerate(lines) if re.match(r"^\s*\[[^\]]+\]\s*$", line)]
    if len(starts) < 2:
        return _decline(text, "ini", "fewer than two complete sections")
    sections: list[str] = []
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        sections.append("\n".join(lines[start:end]).strip("\n"))
    limited = _record_limit_result(text, "ini", sections, limits)
    if limited is not None:
        return limited
    flags = [_contains_selector(section, selectors) for section in sections]
    if not any(flags):
        return _decline(text, "ini", "no selective section match", total_records=len(sections))
    flags = [hit or lines[start].strip() == "[DEFAULT]" for start, hit in zip(starts, flags)]
    kept = [section for section, hit in zip(sections, flags) if hit]
    if not kept or len(kept) == len(sections):
        return _decline(text, "ini", "no selective section match", total_records=len(sections))
    body = kept if gap_marker is None else _with_gaps(sections, flags, "\n\n", gap_marker, len(text))
    return FormatResult(
        format="ini",
        applied=True,
        text="\n".join([*lines[:starts[0]], "\n\n".join(body)]),
        total_records=len(sections),
        kept_records=len(kept),
        reason="exact matching INI/TOML sections",
    )


_HTML_OPEN_WRAPPER_RE = re.compile(r"^\s*(?:<!doctype\s+html\s*>|<html(?:\s[^>]*)?>|<body(?:\s[^>]*)?>)\s*$", re.IGNORECASE)
_HTML_CLOSE_WRAPPER_RE = re.compile(r"^\s*</(?:body|html)>\s*$", re.IGNORECASE)
_HTML_CHILD_RE = re.compile(r"^\s*<([A-Za-z][\w:-]*)(?:\s[^>]*)?>.*</\1>\s*$", re.IGNORECASE)


def _adapt_html(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    lines = [line for line in text.splitlines() if line.strip()]
    opening: list[str] = []
    closing: list[str] = []
    children: list[str] = []
    wrappers: list[str] = []
    for line in lines:
        if _HTML_OPEN_WRAPPER_RE.match(line):
            if children or closing:
                return _decline(text, "html", "wrappers are out of order", structurally_valid=False)
            lowered = line.strip().lower()
            if lowered.startswith("<!doctype"):
                if opening:
                    return _decline(text, "html", "doctype is out of order", structurally_valid=False)
            else:
                tag = "html" if lowered.startswith("<html") else "body"
                if (tag == "html" and wrappers) or (tag == "body" and wrappers not in ([], ["html"])):
                    return _decline(text, "html", "wrappers are not nested", structurally_valid=False)
                wrappers.append(tag)
            opening.append(line)
        elif _HTML_CLOSE_WRAPPER_RE.match(line):
            tag = line.strip()[2:-1].lower()
            if not wrappers or wrappers.pop() != tag:
                return _decline(text, "html", "wrappers are not balanced", structurally_valid=False)
            closing.append(line)
        elif _HTML_CHILD_RE.match(line):
            if not wrappers or closing:
                return _decline(text, "html", "child is outside wrappers", structurally_valid=False)
            children.append(line)
        else:
            return _decline(text, "html", "child spans multiple lines")
    if wrappers:
        return _decline(text, "html", "wrappers are not balanced", structurally_valid=False)
    if not opening or not closing or not children:
        return _decline(text, "html", "missing line-oriented wrappers or children")
    limited = _record_limit_result(text, "html", children, limits)
    if limited is not None:
        return limited
    flags = [_contains_selector(child, selectors) for child in children]
    kept = [child for child, hit in zip(children, flags) if hit]
    if not kept or len(kept) == len(children):
        return _decline(text, "html", "no selective child match", total_records=len(children))
    body = kept if gap_marker is None else _with_gaps(children, flags, "\n", gap_marker, len(text))
    return FormatResult(
        format="html",
        applied=True,
        text="\n".join([*opening, *body, *closing]),
        total_records=len(children),
        kept_records=len(kept),
        reason="HTML wrappers plus exact child elements",
    )


def _adapt_vertical(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    blocks = [block for block in re.split(r"(?:\r?\n){2,}", text) if block.strip()]
    limited = _record_limit_result(text, "vertical", blocks, limits)
    if limited is not None:
        return limited
    flags = [_contains_selector("".join(block.splitlines()), selectors) for block in blocks]
    kept = [block for block, hit in zip(blocks, flags) if hit]
    if not kept or len(kept) == len(blocks):
        return _decline(text, "vertical", "no selective vertical column match", total_records=len(blocks))
    body = kept if gap_marker is None else _with_gaps(blocks, flags, "\n\n", gap_marker, len(text))
    return FormatResult(
        format="vertical",
        applied=True,
        text="\n\n".join(body),
        total_records=len(blocks),
        kept_records=len(kept),
        reason="matching logical-order OCR columns",
    )


_GapMarker = Callable[[int, int], str] | None

_ADAPTERS: dict[str, Callable[..., FormatResult]] = {
    "ndjson": _adapt_ndjson,
    "csv": lambda text, selectors, limits, gap_marker=None: _adapt_delimited(
        text, selectors, limits, ",", "csv", gap_marker
    ),
    "tsv": lambda text, selectors, limits, gap_marker=None: _adapt_delimited(
        text, selectors, limits, "\t", "tsv", gap_marker
    ),
    "markdown": _adapt_markdown,
    "yaml": _adapt_yaml,
    "xml": _adapt_xml,
    "html": _adapt_html,
    "sql": _adapt_sql,
    "ini": _adapt_ini,
    "vertical": _adapt_vertical,
}


_PIPE_SEPARATOR_RE = re.compile(r"^\|(?:\s*:?-{3,}:?\s*\|)+$")
_PIPE_TOKEN_RE = re.compile(r"\\\\|\\\||\|")


def _split_pipe_row(line: str) -> list[str] | None:
    if not line.startswith("|") or not line.endswith("|") or len(line) < 2:
        return None
    if "\\" not in line:
        return line[1:-1].split("|")
    cells = []
    start = 1
    for token in _PIPE_TOKEN_RE.finditer(line, start):
        if token.group() == "|":
            cells.append(line[start:token.start()])
            start = token.end()
    return cells if start == len(line) else None


def _looks_pipe_table(text: str) -> bool:
    return _valid_pipe_table_lines([line.strip() for line in text.splitlines() if line.strip()])


def _valid_pipe_table_lines(lines: list[str]) -> bool:
    if len(lines) < 4:
        return False
    if not _PIPE_SEPARATOR_RE.match(lines[1]):
        return False
    header_cells = _split_pipe_row(lines[0])
    if not header_cells or any("\t" in cell for cell in header_cells):
        return False
    for line in lines[1:]:
        cells = _split_pipe_row(line)
        if cells is None or len(cells) != len(header_cells):
            return False
        if any("\t" in cell for cell in cells):
            return False
    return True


def _adapt_pipe_table_outliers(text, query, limits, gap_marker):
    lines = [line for line in text.splitlines() if line.strip()]
    if not _valid_pipe_table_lines([line.strip() for line in lines]):
        return _decline(text, "markdown_table", "invalid pipe table", structurally_valid=False)
    header = lines[0]
    separator = lines[1]
    data = lines[2:]

    total = len(data)
    if total > limits.max_records:
        return _decline(text, "markdown_table", "record limit exceeded", total_records=total)
    rows = [[cell.strip() for cell in (_split_pipe_row(line.strip()) or [])] for line in [header, *data]]
    width = len(rows[0])
    if width < 2 or width > limits.max_fields or any(
        sum(map(len, row)) + width - 1 > limits.max_record_chars for row in rows
    ):
        return _decline(text, "markdown_table", "invalid delimited record", total_records=total)
    search_text = "\n".join("\t".join(row) for row in rows) if query else ""
    kept_indices, reason = _select_table_outliers(search_text, query, "\t", rows[1:])
    if not kept_indices:
        return _decline(text, "markdown_table", reason, total_records=total)

    if gap_marker is None:
        out = [header, separator, *(data[index] for index in kept_indices)]
        out.append(f"... {total - len(kept_indices)} of {total} rows omitted")
    else:
        keep_flags = [False] * total
        for index in kept_indices:
            keep_flags[index] = True
        out = [header, separator]
        out.extend(_with_gaps(data, keep_flags, "\n", gap_marker, len(text)))

    return FormatResult(
        format="markdown_table",
        applied=True,
        text="\n".join(out),
        total_records=total,
        kept_records=len(kept_indices),
        reason="header plus outlier and matching records",
    )


def adapt_report(text: str, query: str, limits: FormatLimits | None = None,
                 *, gap_marker=None, selector_terms: tuple[str, ...] | None = None) -> FormatResult | None:
    """Run only the recognized report selectors; None when text is not a report."""
    value = str(text or "")
    stripped = value.lstrip()
    if not stripped.startswith(("{", "<", "\ufeff", "TN:", "SF:")):
        return None
    selectors = _query_selectors(query) if selector_terms is None else selector_terms
    resolved = _coerce_limits(limits) or FormatLimits()
    if stripped.startswith("{"):
        report = select_report(
            value, lambda record: _contains_selector(record, selectors),
            max_records=resolved.max_records,
            max_record_chars=resolved.max_record_chars,
            max_fields=resolved.max_fields,
            gap_marker=gap_marker,
        )
    elif stripped.startswith(('<', '\ufeff')):
        report = select_junit(
            value, lambda record: _contains_selector(record, selectors),
            max_records=resolved.max_records,
            max_record_chars=resolved.max_record_chars,
            max_fields=resolved.max_fields,
            gap_marker=gap_marker,
        )
    elif stripped.startswith(("TN:", "SF:")):
        report = select_lcov(
            value, lambda record: _contains_selector(record, selectors),
            max_records=resolved.max_records,
            max_record_chars=resolved.max_record_chars,
            gap_marker=gap_marker,
        )
    else:
        report = None
    if report is not None:
        return FormatResult(
            format=report.format, applied=report.text != value, text=report.text,
            total_records=report.total_records, kept_records=report.kept_records,
            structurally_valid=report.safe, reason=report.reason,
        )
    return None


def adapt_format(
    text: str,
    query: str,
    limits: FormatLimits | None = None,
    *,
    format_name: str | None = None,
    gap_marker: _GapMarker = None,
    allow_reports: bool = True,
    selector_terms: tuple[str, ...] | None = None,
) -> FormatResult:
    """Run the requested or detected format adapter.

    Ordinary adapters place ``gap_marker(omitted_chars, total_chars)`` at dropped
    runs. Whole-report selectors place an aggregate marker before the document
    so the retained records remain structurally intact.
    """
    if format_name is not None and not isinstance(format_name, str):
        raise TypeError(
            f"format_name must be str or None, got {type(format_name).__name__}"
        )
    limits = _coerce_limits(limits)
    value = str(text or "")
    if isinstance(limits, dict):
        # A kwargs dict spells the same limits object — the dataclass
        # constructor rejects unknown fields and __post_init__ the values.
        limits = FormatLimits(**limits)
    elif limits is not None and not isinstance(limits, FormatLimits):
        # A wrong-typed limits crashed on '.max_records' mid-adapter.
        raise TypeError(
            f"limits must be a FormatLimits instance or dict, got {type(limits).__name__}"
        )
    resolved_format = format_name or detect_format(value)

    if allow_reports:
        report = adapt_report(
            value, query, limits, gap_marker=gap_marker, selector_terms=selector_terms
        )
        if report is not None:
            return report

    selectors = _query_selectors(query) if selector_terms is None else selector_terms
    if resolved_format in {"csv", "tsv"}:
        if not selectors:
            return _adapt_delimited_outliers(
                value,
                query,
                limits or FormatLimits(),
                "," if resolved_format == "csv" else "\t",
                resolved_format,
                gap_marker,
            )
        adapter = _ADAPTERS.get(resolved_format)
        if adapter is None:
            return _decline(value, resolved_format, "no safe extractive adapter")
        result = adapter(value, selectors, limits or FormatLimits(), gap_marker)
        if (
            not result.applied
            and result.reason == "no selective record match"
            and not any(_selector_is_distinctive(selector) for selector in selectors)
        ):
            return _adapt_delimited_outliers(
                value,
                query,
                limits or FormatLimits(),
                "," if resolved_format == "csv" else "\t",
                resolved_format,
                gap_marker,
            )
        return result

    if resolved_format == "markdown_table":
        if not selectors or not any(_selector_is_distinctive(s) for s in selectors):
            return _adapt_pipe_table_outliers(value, query, limits or FormatLimits(), gap_marker)
        return _decline(value, resolved_format, "no safe extractive adapter")
    if resolved_format == 'yaml' and yaml_requires_original(value):
        return _decline(value, 'yaml', 'YAML anchors and aliases require the original document',
                        structurally_valid=False)
    if resolved_format == "yaml" and "---" in value and any(
        _YAML_DOCUMENT_START_RE.match(line) for line in value.splitlines()
    ):
        if not selectors:
            return _adapt_yaml_documents_outliers(value, gap_marker, limits or FormatLimits())
        return _adapt_yaml_documents(value, selectors, limits or FormatLimits(), gap_marker)
    if not selectors:
        return _decline(value, resolved_format, "query has no distinctive selectors")
    adapter = _ADAPTERS.get(resolved_format)
    if adapter is None:
        return _decline(value, resolved_format, "no safe extractive adapter")
    return adapter(value, selectors, limits or FormatLimits(), gap_marker)
