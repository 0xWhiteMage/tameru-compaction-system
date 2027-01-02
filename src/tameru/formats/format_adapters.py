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
from itertools import islice
from typing import Any, Callable, Mapping, TypedDict, cast

from ..agent_formats import (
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
from ..analysis.terms import FILLER_WORDS as FILLER_WORDS
from ..analysis.terms import GENERIC_WORDS, distinctive_query_terms
from ..error_lines import _outcome_is_error_line
from ..foundation.gap_kind import call_gap_marker
from ..foundation.regex_cache import cached_compile
from .coverage_reports import select_lcov
from .junit_reports import select_junit
from .structured_reports import (
    _decoded_match,
    _iter_json_records,
    _json_hex_array_shape,
    _json_literal_array_shape,
    _json_nonfinite_array_shape,
    _json_numeric_array_shape,
    _unique_object,
    select_report,
)
from ..foundation.unicode_profile import graphemes, matching_shadow, search_units


def _include_error_context(
    lines: list[str],
    selected: list[bool],
    error_flags: "list[bool] | None" = None,
) -> list[bool]:
    """Add the worthy row immediately preceding each selected failure line."""
    # compress_context owns the shared injection/secret/noise screen; the lazy
    # import avoids a module cycle because it already imports these adapters.
    from ..analysis.logscan import (
        _is_progress_bar,
        _LETTERS_RE,
        _log_fingerprint,
        _PROGRESS_BAR_RE,
        _PROGRESS_WORD_RE,
    )
    from ..analysis.outcome import (
        _OUTCOME_BAR_RE,
        _outcome_worthy,
    )

    def progress_noise(line: str) -> bool:
        if not _is_progress_bar(line):
            return False
        if _PROGRESS_WORD_RE.search(line):
            return True
        letters_outside = False
        position = 0
        matched = False
        for match in _PROGRESS_BAR_RE.finditer(line):
            matched = True
            if match.group(1) is not None:
                return True
            if not letters_outside and _LETTERS_RE.search(line, position, match.start()):
                letters_outside = True
            position = match.end()
        if not matched:
            return True
        if not letters_outside:
            letters_outside = _LETTERS_RE.search(line, position) is not None
        return not letters_outside

    fingerprint_counts: dict[str, int] = {}
    exact_counts: dict[str, int] = {}
    for line in lines:
        fingerprint = _log_fingerprint(line) or line
        fingerprint_counts[fingerprint] = fingerprint_counts.get(fingerprint, 0) + 1
        exact_counts[line] = exact_counts.get(line, 0) + 1
    flags = list(selected)
    errors = (
        error_flags
        if error_flags is not None
        else [_outcome_is_error_line(line) for line in lines]
    )
    for index, (hit, line) in enumerate(zip(selected, lines)):
        if index and hit and errors[index]:
            previous = lines[index - 1]
            fingerprint = _log_fingerprint(previous) or previous
            # Template frequency is meaningful only on a large enough sample;
            # in a small extract two rows that differ only by an identifier
            # otherwise collapse into a false majority on recompression.
            frequency_count = (
                fingerprint_counts[fingerprint] if len(lines) >= 10 else exact_counts[previous]
            )
            if (
                frequency_count * 2 <= len(lines)
                and not progress_noise(previous)
                and not _OUTCOME_BAR_RE.match(previous)
                and _outcome_worthy(previous, allow_short=True)
            ):
                flags[index - 1] = True
    return flags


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


def _coerce_limits(limits: "FormatLimits | Mapping[str, Any] | None") -> "FormatLimits | None":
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

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _decline(
    text: str,
    format_name: str,
    reason: str,
    *,
    total_records: int = 0,
    structurally_valid: bool = True,
) -> FormatResult:
    return FormatResult(
        format=format_name,
        applied=False,
        text=text,
        total_records=total_records,
        structurally_valid=structurally_valid,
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


def _json_loads(value: str) -> Any:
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


_NONPHYSICAL_JSON_SEPARATORS = "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
_NONPHYSICAL_JSON_SEPARATOR_RE = re.compile(f"[{_NONPHYSICAL_JSON_SEPARATORS}]")


def _ndjson_record_evidence(line: str) -> bool:
    # JSON text sequences (RFC 7464, `jq --seq`) frame each value with a leading
    # ASCII record separator. The separator is framing, not content — control
    # characters can never appear unescaped inside JSON — so validate the value
    # behind it rather than rejecting the stream.
    if line.startswith("\x1e"):
        line = line[1:]
    try:
        return json.loads(line) is not None
    except json.JSONDecodeError as exc:
        # A nonphysical separator between JSON values is malformed framing,
        # not grounds for sending an otherwise recognizable stream to text.
        if (exc.msg != "Extra data" or not line.lstrip(" \t").startswith(("{", "["))
                or line[exc.pos] not in _NONPHYSICAL_JSON_SEPARATORS):
            return False
        suffix = line[exc.pos + 1:].lstrip()
        if not suffix.startswith(("{", "[")):
            return False
        try:
            _, end = json.JSONDecoder().raw_decode(suffix)
        except json.JSONDecodeError:
            # A malformed suffix can still look like JSON rather than a tag.
            return _jsonl_candidate_line(
                _NONPHYSICAL_JSON_SEPARATOR_RE.split(suffix, maxsplit=1)[0], False
            )
        except (ValueError, RecursionError):
            return False
        trailing = suffix[end:].lstrip(" \t")
        return not trailing or trailing[0] in _NONPHYSICAL_JSON_SEPARATORS
    except (ValueError, RecursionError):
        return False


def _looks_ndjson(text: str) -> bool:
    lines = list(islice(_iter_json_records(text), 32))
    if len(lines) < 2:
        return False
    record_flags = [_ndjson_record_evidence(line) for line in lines]
    candidates = sum(_jsonl_candidate_line(line, parsed) for line, parsed in zip(lines, record_flags))
    return candidates >= max(2, len(lines) // 2) and any(record_flags)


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
        widths = [len(row or []) for row in parsed]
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


def _first_non_ws(text: str) -> str:
    head = text[:64].lstrip()
    if head:
        return head[0]
    for char in text[64:]:
        if not char.isspace():
            return char
    return ""


def _last_non_ws(text: str) -> str:
    tail = text[-64:].rstrip()
    if tail:
        return tail[-1]
    index = len(text) - 65
    while index >= 0:
        char = text[index]
        if not char.isspace():
            return char
        index -= 1
    return ""


def _detect_truncated_format(value: str, sample: str) -> str:
    """Detect format when ``sample`` is a head+tail splice of ``value``.

    Whole-document parsers (XML, JSON) fail on a mid-document splice, so check
    them against the full ``value`` in ``detect_format()`` precedence order
    before falling back to line-based heuristics on ``sample``.
    """
    first = _first_non_ws(value)
    if first == "<" and _last_non_ws(value) == ">":
        stripped_head = value.lstrip()
        if re.search(r"<!doctype\s+html|<html\b", stripped_head[:512], re.IGNORECASE):
            return "html"
        if _XML_DECLARATION_RE.search(value):
            return "xml"
        try:
            ET.fromstring(stripped_head)
        except (ET.ParseError, RecursionError, UnicodeError):
            pass
        else:
            return "xml"
    elif (
        (first == "{" and _last_non_ws(value) == "}")
        or (first == "[" and _last_non_ws(value) == "]")
    ):
        # Classify NDJSON from the full document, not the head+tail splice:
        # the splice can put a comma-free complete final object beside
        # partial lines and look like records even though ``value`` is one
        # JSON array/object.
        if _looks_ndjson(value):
            return "ndjson"
        if _json_loads(value) is not None:
            return "json"
    return detect_format(sample)


def detect_format(text: str, *, full_text: str | None = None) -> str:
    if full_text is not None:
        return _detect_truncated_format(full_text, str(text or ""))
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
    if (
        "[" in value
        and re.search(r"(?m)^[^\S\n]*[A-Za-z_][\w.-]*\s*=", value)
        and len(_scan_ini_sections(value.splitlines())[0]) >= 2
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
        # A heading-shaped YAML comment must not hide anchor/alias dependencies
        # or turn a pure YAML config file into a markdown document.
        and (
            not markdown
            or yaml_requires_original(value)
            or _looks_like_commented_yaml(value)
        )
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


_YAML_LINE_RE = re.compile(
    r"^(?:---|\.\.\.|[ \t]+(?:- .+|[^:\n]{1,120}:.*)|[^\s:#][^:\n]{0,120}:.*|- .+)$"
)
_MD_STRONG_RE = re.compile(r"(?m)^#{2,6}\s+|^```|^~~~")


def _looks_like_commented_yaml(text: str) -> bool:
    """True when markdown matched only single-``#`` YAML comments and every
    non-empty non-comment line is YAML structure (no fences, no ``##+``
    headings, no prose paragraphs)."""
    if _MD_STRONG_RE.search(text):
        return False
    seen = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped == "[…]":
            continue
        if _YAML_LINE_RE.match(line) is None:
            return False
        seen += 1
    return seen >= 2


def _adapt_ndjson(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    lines = list(_iter_json_records(text))
    if len(lines) > limits.max_records:
        return _decline(text, "ndjson", "record limit exceeded", total_records=len(lines))
    flags: list[bool] = []

    def checked_object(pairs: list[tuple[str, object]]) -> object:
        return _unique_object(pairs, limits.max_fields)

    def reject_constant(value: str) -> None:
        raise ValueError("non-finite JSON constant")

    def matches(value: str) -> bool:
        return _contains_selector(value, selectors)

    for line in lines:
        try:
            if len(line) > limits.max_record_chars:
                raise ValueError("record size limit exceeded")
            # A leading record separator is RFC 7464 framing, not content.
            parseable = line[1:] if line.startswith("\x1e") else line
            parsed = json.loads(parseable, object_pairs_hook=checked_object, parse_constant=reject_constant)
            if parsed is None:
                raise ValueError("null record is not selectable")
        except (ValueError, RecursionError):
            return _decline(
                text,
                "ndjson",
                "malformed JSON record",
                total_records=len(lines),
                structurally_valid=False,
            )
        hit = bool(selectors) and (
            matches(line) or ("\\" in parseable and _decoded_match(parsed, matches))
        )
        flags.append(hit)
    flags = _include_error_context(lines, flags)
    kept = [line for line, hit in zip(lines, flags) if hit]
    if not kept or len(kept) == len(lines):
        return _decline(text, "ndjson", "no selective record match", total_records=len(lines))
    out_lines = kept if gap_marker is None else _with_gaps(lines, flags, "\n", gap_marker, len(text))
    separator = _line_separator(text)
    # RFC 7464 frames every record with a trailing LF — including the last —
    # so `jq --seq` does not read a final top-level number as truncated.
    rendered = separator.join(out_lines)
    if any(line.startswith("\x1e") for line in lines):
        rendered += separator
    return FormatResult(
        format="ndjson",
        applied=True,
        text=rendered,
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
    if not text or not text.strip():
        return _decline(text, format_name, "empty input", structurally_valid=False)
    records = _split_delimited_records(text, delimiter)
    if records is None:
        return _decline(text, format_name, "unmatched quote", structurally_valid=False)
    if len(records) - 1 > limits.max_records:
        return _decline(text, format_name, "record limit exceeded", total_records=max(0, len(records) - 1))
    parsed = [_parse_delimited_record(record, delimiter, limits) for record in records]
    if not parsed or any(row is None for row in parsed):
        return _decline(text, format_name, "invalid delimited record", structurally_valid=False)
    width = len(parsed[0] or [])
    if width < 2 or any(len(row or []) != width for row in parsed[1:]):
        return _decline(text, format_name, "inconsistent field count", structurally_valid=False)
    flags = [
        _contains_selector("\t".join(row or []), selectors) for row in parsed[1:]
    ]
    # Field boundaries are the value terminators: a CSV column `failures=false`
    # is a complete inert field even though a comma follows it in the raw row,
    # so error classification runs per parsed field, not on the raw line. A
    # comma inside a parsed field is literal cell text (`"failures=false,
    # retrying"`), never a column boundary.
    error_flags = [
        any(_outcome_is_error_line(field, literal_commas=True) for field in (row or ()))
        for row in parsed[1:]
    ]
    flags = _include_error_context(records[1:], flags, error_flags=error_flags)
    kept = [record for record, hit in zip(records[1:], flags) if hit]
    total = max(0, len(records) - 1)
    if not kept or len(kept) == total:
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
        kept_records=len(kept),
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
    if not text or not text.strip():
        return _decline(text, format_name, "empty input", structurally_valid=False)
    records = _split_delimited_records(text, delimiter)
    if records is None:
        return _decline(text, format_name, "unmatched quote", structurally_valid=False)
    if len(records) - 1 > limits.max_records:
        return _decline(text, format_name, "record limit exceeded", total_records=max(0, len(records) - 1))
    parsed = [_parse_delimited_record(record, delimiter, limits) for record in records]
    if not parsed or any(row is None for row in parsed):
        return _decline(text, format_name, "invalid delimited record", structurally_valid=False)
    width = len(parsed[0] or [])
    if width < 2 or any(len(row or []) != width for row in parsed[1:]):
        return _decline(text, format_name, "inconsistent field count", structurally_valid=False)

    data_rows = [row for row in parsed[1:] if row is not None]
    total = len(data_rows)
    kept_indices, reason = _select_table_outliers(text, query, delimiter, data_rows)
    if not kept_indices:
        return _decline(text, format_name, reason, total_records=total)

    if gap_marker is None:
        kept_records = [records[1 + index] for index in kept_indices]
        omitted = total - len(kept_indices)
        result_records = [
            records[0],
            *kept_records,
            f"... {omitted} of {total} rows omitted",
        ]
    else:
        keep_flags = [False] * total
        for index in kept_indices:
            keep_flags[index] = True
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
        elif median == 0:
            positives = [number for number in numbers if number > 0]
            flagged = False
            if positives:
                pos_mid = len(positives) // 2
                if len(positives) % 2:
                    pos_median = positives[pos_mid]
                else:
                    pos_median = (positives[pos_mid - 1] + positives[pos_mid]) / 2
                threshold = 5 * pos_median
                for row_index, _, number in parsed_values:
                    if number >= threshold:
                        outlier_flags[row_index] = True
                        flagged = True
            if not flagged:
                zero_count = sum(1 for number in numbers if number == 0)
                if zero_count * 100 >= len(parsed_values) * 75:
                    for row_index, _, number in parsed_values:
                        if number != 0:
                            outlier_flags[row_index] = True
                elif positives and (len(parsed_values) - len(positives)) * 100 >= len(parsed_values) * 75:
                    for row_index, _, number in parsed_values:
                        if number > 0:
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

    row_lines = [delimiter.join(row or []) for row in data_rows]
    base_flags = [outlier_flags[index] or query_flags[index] for index in range(total)]
    selected_flags = _include_error_context(row_lines, base_flags)
    kept_indices = [index for index in range(total) if selected_flags[index]]
    if not kept_indices:
        return [], "no outliers"
    if sum(base_flags) * 5 > total:
        return [], "too many outliers"
    return kept_indices, ""


def _selector_is_distinctive(selector: str) -> bool:
    return any(ch.isdigit() or ch in "._:/-" or ord(ch) > 127 for ch in selector)


_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+")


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
        heading = None if in_fence else _MD_HEADING_RE.match(line)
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
    matched_headings = {
        start
        for (_, body, start), hit in zip(sections, flags)
        if hit and body and _MD_HEADING_RE.match(body[0])
    }
    if matched_headings:
        flags = [
            hit or any(parent_id in matched_headings for parent_id, _ in parents)
            for (parents, _, _), hit in zip(sections, flags)
        ]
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
        for heading_id, heading_line in parents:
            if heading_id not in seen_headings:
                output.append(heading_line)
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


def _yaml_skip_tag(line: str, pos: int) -> int:
    m = len(line)
    if pos < m and line[pos] == "!":
        while pos < m and line[pos] not in " \t":
            pos += 1
        while pos < m and line[pos] in " \t":
            pos += 1
    return pos


def _yaml_block_flow_start(line: str, start: int = 0) -> int | None:
    """Return the index where a block-level YAML line enters a flow collection (``[`` or ``{``), or None."""
    m = len(line)
    pos = start
    while pos < m and line[pos] in " \t":
        pos += 1
    if pos >= m or line[pos] == "#":
        return None
    while pos < m and line[pos] in "-?" and (pos + 1 == m or line[pos + 1] in " \t"):
        pos += 1
        while pos < m and line[pos] in " \t":
            pos += 1
    pos = _yaml_skip_tag(line, pos)
    if pos < m and line[pos] in "[{":
        return pos
    if pos < m and line[pos] in ('"', "'"):
        q = line[pos]
        pos += 1
        while pos < m:
            ch = line[pos]
            if q == '"':
                if ch == "\\":
                    pos += 2
                    continue
                if ch == '"':
                    pos += 1
                    break
            else:
                if ch == "'":
                    if pos + 1 < m and line[pos + 1] == "'":
                        pos += 2
                        continue
                    pos += 1
                    break
            pos += 1
        else:
            return None
        while pos < m and line[pos] in " \t":
            pos += 1
        if pos < m and line[pos] == ":" and (pos + 1 == m or line[pos + 1] in " \t"):
            pos += 1
            while pos < m and line[pos] in " \t":
                pos += 1
            pos = _yaml_skip_tag(line, pos)
            if pos < m and line[pos] in "[{":
                return pos
        return None
    j = pos
    while j < m:
        ch = line[j]
        if ch == "#" and j > pos and line[j - 1] in " \t":
            return None
        if ch == ":" and (j + 1 == m or line[j + 1] in " \t"):
            v = j + 1
            while v < m and line[v] in " \t":
                v += 1
            v = _yaml_skip_tag(line, v)
            if v < m and line[v] in "[{":
                return v
            return None
        j += 1
    return None


def _yaml_flow_spans(lines: list[str]) -> tuple[list[tuple[int, int] | None], bool]:
    """Identify multiline YAML flow collection spans ``(start, end)`` (half-open).

    Returns ``(flow_span, unbalanced)``. Each line ``i`` belonging to a multiline
    flow sequence ``[...]`` or mapping ``{...}`` maps to its enclosing atomic
    ``(start, end)`` span; single-line flow collections are left as ``None``.
    """
    n = len(lines)
    flow_span: list[tuple[int, int] | None] = [None] * n
    stack: list[str] = []
    quote: str | None = None
    open_line = -1
    for idx, line in enumerate(lines):
        m = len(line)
        if stack:
            pos = 0
        else:
            start_pos = _yaml_block_flow_start(line)
            if start_pos is None:
                continue
            pos = start_pos
        while pos < m:
            ch = line[pos]
            if quote is not None:
                if quote == '"':
                    if ch == "\\":
                        pos += 2
                        continue
                    if ch == '"':
                        quote = None
                else:
                    if ch == "'":
                        if pos + 1 < m and line[pos + 1] == "'":
                            pos += 2
                            continue
                        quote = None
                pos += 1
                continue
            if ch == "#" and (pos == 0 or line[pos - 1] in " \t"):
                break
            if ch in ('"', "'") and (pos == 0 or line[pos - 1] in " \t,[{:"):
                quote = ch
                pos += 1
                continue
            if ch == "[":
                if not stack:
                    open_line = idx
                stack.append("]")
            elif ch == "{":
                if not stack:
                    open_line = idx
                stack.append("}")
            elif ch in "]}":
                if not stack or stack[-1] != ch:
                    return flow_span, True
                stack.pop()
                if not stack:
                    if idx > open_line:
                        prev = flow_span[open_line]
                        span_start = prev[0] if prev is not None else open_line
                        span = (span_start, idx + 1)
                        for line_i in range(span_start, idx + 1):
                            flow_span[line_i] = span
                    open_line = -1
                    rest = pos + 1
                    while rest < m and line[rest] in " \t":
                        rest += 1
                    if rest < m and line[rest] == ":" and (rest + 1 == m or line[rest + 1] in " \t"):
                        rest += 1
                        while rest < m and line[rest] in " \t":
                            rest += 1
                        rest = _yaml_skip_tag(line, rest)
                        if rest < m and line[rest] in "[{":
                            pos = rest
                            continue
                    break
            pos += 1
    if stack or quote is not None:
        return flow_span, True
    return flow_span, False


def _yaml_document_bounds(lines: list[str]) -> list[tuple[int, int]]:
    starts = [0]
    starts.extend(i for i, line in enumerate(lines) if i and _YAML_DOCUMENT_START_RE.match(line))
    bounds = [
        (start, starts[i + 1] if i + 1 < len(starts) else len(lines))
        for i, start in enumerate(starts)
    ]
    return [
        (start, end)
        for start, end in bounds
        if any(
            line.strip()
            and not line.lstrip().startswith("#")
            and not _YAML_EMPTY_START_RE.fullmatch(line)
            for line in lines[start:end]
        )
    ]


def _adapt_yaml_documents(
    text: str, selectors: tuple[str, ...], limits: FormatLimits,
    gap_marker: Callable[[int, int], str] | None = None,
) -> FormatResult:
    lines = text.splitlines()
    if any(line.startswith("%") for line in lines):
        return _decline(text, "yaml", "document directives require the original stream")
    bounds = _yaml_document_bounds(lines)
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
    O(lines + matches log lines); ``tests/test_perf_regressions.py`` pins it against the previous
    implementation on randomised documents."""
    if _YAML_BLOCK_SCALAR_RE.search(text):
        return _decline(text, "yaml", "block scalars require whole-document selection")
    lines = text.splitlines()
    n = len(lines)
    nonblank = [index for index, line in enumerate(lines) if line.strip()]
    limited = _record_limit_result(text, "yaml", [lines[index] for index in nonblank], limits)
    if limited is not None:
        return limited
    flow_span, flow_unbalanced = _yaml_flow_spans(lines)
    if flow_unbalanced:
        return _decline(
            text,
            "yaml",
            "unbalanced YAML flow collection",
            total_records=len(nonblank),
            structurally_valid=False,
        )
    matches = [index for index in nonblank if _contains_selector(lines[index], selectors)]
    has_document_separator = any(line.rstrip() == "---" for line in lines)
    indents = [_indent(line) for line in lines]
    # content lines (what the backward scans look at): non-blank, not a comment,
    # and not a standalone gap marker emitted by a prior pass.
    content = [
        index for index in nonblank
        if not lines[index].lstrip().startswith("#") and lines[index].strip() != "[…]"
    ]
    is_flow_interior = [False] * n
    for index, span in enumerate(flow_span):
        if span is not None and span[0] < index:
            is_flow_interior[index] = True
    is_list = {
        index: (not is_flow_interior[index]) and re.match(r"^\s*-\s+", lines[index]) is not None
        for index in content
    }
    is_colon = {
        index: (not is_flow_interior[index]) and _ends_yaml_mapping_key(lines[index])
        for index in content
    }
    colon_nonblank = [
        index for index in nonblank
        if not is_flow_interior[index]
        and (is_colon.get(index) or (index not in is_colon and lines[index].rstrip().endswith(":")))
    ]
    separators = [index for index, line in enumerate(lines) if line.rstrip() == "---"] if has_document_separator else []
    # Next YAML content line (strictly after i, ignoring comments) whose indent
    # is <= indents[i]; n when none. Root-level comments must not close a parent
    # mapping's subtree before its indented children.
    is_content = set(content)
    next_le = [n] * n
    next_seq_end = [n] * n
    next_content = n
    stack: list[int] = []
    stack_indents: list[int] = []
    for index in reversed(nonblank):
        ind = indents[index]
        if index in is_content:
            while stack_indents and stack_indents[-1] > ind:
                stack_indents.pop()
                stack.pop()
            nxt = stack[-1] if stack else n
            next_le[index] = nxt
            if nxt < n and indents[nxt] == ind and is_list[nxt]:
                next_seq_end[index] = next_seq_end[nxt]
            else:
                next_seq_end[index] = nxt
            # YAML allows a mapping key's block sequence to start at the key's
            # indent; keep that sequence through its final item while stopping
            # at the next non-list sibling or any dedented content line.
            if (
                is_colon[index]
                and not is_list[index]
                and next_content < n
                and indents[next_content] == ind
                and is_list[next_content]
            ):
                next_le[index] = next_seq_end[index]
            stack.append(index)
            stack_indents.append(ind)
            next_content = index
        else:
            # Comments never mutate the boundary stack so a dedented comment
            # between deeper siblings cannot swallow the next sibling.
            pos = bisect.bisect_right(stack_indents, ind) - 1
            next_le[index] = stack[pos] if pos >= 0 else n

    selected: set[int] = set()
    spans: list[tuple[int, int]] = []
    prefix_anchor: dict[int, int] = {}  # anchor indent -> largest anchor seen (its ancestor keys are a prefix)
    list_stack: list[int] = []          # content list-item lines, strictly increasing indent bottom -> top
    list_indents: list[int] = []
    colon_stack: list[int] = []         # content colon lines, strictly increasing indent bottom -> top
    colon_indents: list[int] = []
    lpos = 0                            # next entry of `content` not yet pushed on the list stack
    cpos = 0                            # next entry of `content` not yet pushed on the colon stack
    for match in matches:
        match_flow = flow_span[match]
        match_line = match_flow[0] if match_flow is not None else match
        match_indent = indents[match_line]
        while lpos < len(content) and content[lpos] <= match_line:
            line_index = content[lpos]
            lpos += 1
            d = indents[line_index]
            # Any content line (list or non-list) at or above a list item's
            # indent ends that item, so later sibling keys are not anchored to
            # an earlier section's list.
            while list_indents and list_indents[-1] >= d:
                list_indents.pop()
                list_stack.pop()
            if is_list[line_index]:
                list_stack.append(line_index)
                list_indents.append(d)
        while cpos < len(content) and content[cpos] < match_line:
            line_index = content[cpos]
            cpos += 1
            if is_colon[line_index]:
                d = indents[line_index]
                while colon_indents and colon_indents[-1] >= d:
                    colon_indents.pop()
                    colon_stack.pop()
                colon_stack.append(line_index)
                colon_indents.append(d)
        anchor = match_line
        list_anchor_found = False
        # nearest list item at or before the match with indent <= match_indent
        k = bisect.bisect_right(list_indents, match_indent) - 1
        if k >= 0:
            anchor = list_stack[k]
            list_anchor_found = True
        if not list_anchor_found:
            # nearest content colon line before the match with indent < match_indent
            k = bisect.bisect_left(colon_indents, match_indent) - 1
            if k >= 0:
                anchor = colon_stack[k]
        anchor_indent = indents[anchor]
        if anchor_indent == 0 and has_document_separator:
            at = bisect.bisect_left(separators, match_line)
            doc_start = separators[at - 1] + 1 if at > 0 else 0
            at = bisect.bisect_right(separators, match_line)
            doc_end = separators[at] if at < len(separators) else n
            if doc_end - doc_start <= 60:
                selected.update(range(doc_start, doc_end))
                continue
        if prefix_anchor.get(anchor_indent, -1) < anchor:
            prefix_anchor[anchor_indent] = anchor
        span_end = max(anchor + 1, next_le[anchor], match_flow[1] if match_flow is not None else anchor + 1)
        while span_end < n:
            tail_flow = flow_span[span_end]
            if tail_flow is not None and tail_flow[0] < span_end:
                span_end = tail_flow[1]
            else:
                break
        spans.append((anchor, span_end))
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


class _YamlDoc(TypedDict, total=False):
    start: int
    end: int
    nonblank: list[str]
    template: tuple[tuple[int, str], ...]
    values: list[str]


def _adapt_yaml_documents_outliers(text: str, gap_marker: _GapMarker, limits: FormatLimits) -> FormatResult:
    if _YAML_BLOCK_SCALAR_RE.search(text):
        return _decline(text, "yaml", "block scalars cannot be compared line by line")
    lines = text.splitlines()
    if any(line.startswith("%") for line in lines):
        return _decline(text, "yaml", "document directives require the original stream")
    starts = [0]
    for idx, line in enumerate(lines):
        if _YAML_DOCUMENT_START_RE.match(line) and starts[-1] != idx:
            starts.append(idx)

    docs: list[_YamlDoc] = []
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

    def _template_and_values(nonblank_lines: list[str]) -> tuple[tuple[tuple[int, str], ...], list[str]]:
        template: list[tuple[int, str]] = []
        values: list[str] = []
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

    groups: dict[tuple[tuple[int, str], ...], list[int]] = {}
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
        dominant: dict[int, str] = {}
        has_non_dominant = False
        for pos in range(positions):
            counts: dict[str, int] = {}
            for idx in idxs:
                value = docs[idx]["values"][pos]
                counts[value] = counts.get(value, 0) + 1
            if len(counts) == group_size:
                continue
            best_value: str | None = None
            best_count = 0
            for value, count in counts.items():
                if count > best_count:
                    best_value = value
                    best_count = count
            if best_count * 5 >= group_size * 3:
                dominant[pos] = cast(str, best_value)  # best_count > 0 implies a value won
            else:
                has_non_dominant = True
                break

        if has_non_dominant:
            for idx in idxs:
                keep[idx] = True
            continue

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
    flags = _include_error_context(children, flags)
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
_SQL_TXN_AFTER_BEGIN = frozenset(
    {
        "",
        ";",
        "TRANSACTION",
        "TRAN",
        "WORK",
        "DEFERRED",
        "IMMEDIATE",
        "EXCLUSIVE",
        "ISOLATION",
        "READ",
        "DEFERRABLE",
        "DISTRIBUTED",
    }
)
_SQL_NON_BLOCK_AFTER_BEGIN = frozenset(
    {
        ";",
        ",",
        ")",
        "=",
        ".",
        "+",
        "-",
        "*",
        "/",
        "<",
        ">",
        "FROM",
        "WHERE",
        "GROUP",
        "ORDER",
        "HAVING",
        "LIMIT",
        "JOIN",
        "ON",
        "UNION",
        "AND",
        "OR",
        "AS",
    }
)
_SQL_EXPR_BEFORE_IDENT = frozenset(
    {
        ".",
        ",",
        "(",
        "=",
        "+",
        "-",
        "*",
        "/",
        "<",
        ">",
        "SELECT",
        "WHERE",
        "AND",
        "OR",
        "SET",
        "BY",
        "ON",
        "HAVING",
        "INTO",
        "VALUES",
        "FROM",
        "JOIN",
    }
)
_SQL_NON_END_AFTER_BLOCK_END = frozenset(
    {
        "=",
        ",",
        ".",
        "+",
        "-",
        "*",
        "/",
        "<",
        ">",
        ")",
        "FROM",
        "WHERE",
        "AND",
        "OR",
        "AS",
    }
)
_SQL_SUBBLOCK_AFTER_END = frozenset({"IF", "LOOP", "WHILE", "REPEAT", "FOR"})
_SQL_BEFORE_CASE_END_EXCL = _SQL_EXPR_BEFORE_IDENT | frozenset({"CASE", "WHEN", "THEN", "ELSE", "NOT"})
_SQL_NON_END_AFTER_CASE_END = frozenset(
    {"=", "<", ">", "!", "WHEN", "THEN", "ELSE", "IS", "IN", "LIKE", "BETWEEN"}
)
_SQL_STRING_PREFIXES = frozenset({"E", "B", "X", "N", "R", "RB", "BR"})


def _is_sql_quote_start(text: str, quote_pos: int, open_pos: int, quote_char: str) -> bool:
    """Return True if ``quote_char`` at ``quote_pos`` can start a SQL quoted literal/identifier."""
    if quote_pos <= open_pos + 1:
        return True
    prev = text[quote_pos - 1]
    if quote_char == "'":
        if prev == "&" and quote_pos - 2 > open_pos and text[quote_pos - 2] in "uU":
            before_u = quote_pos - 3
            return before_u <= open_pos or not (text[before_u].isalnum() or text[before_u] == "_")
        if prev.isalnum() or prev == "_":
            word_start = quote_pos - 1
            while word_start > open_pos + 1 and (
                text[word_start - 1].isalnum() or text[word_start - 1] == "_"
            ):
                word_start -= 1
            return text[word_start:quote_pos].upper() in _SQL_STRING_PREFIXES
        return True
    return not (prev.isalnum() or prev == "_")


def _scan_tsql_bracket_ident(text: str, start: int) -> int | None:
    """Scan a T-SQL ``[ident]`` span (with ``]]`` escapes) and return the end offset."""
    pos = start + 1
    n = len(text)
    while pos < n:
        if text[pos] == "]":
            if pos + 1 < n and text[pos + 1] == "]":
                pos += 2
                continue
            return pos + 1
        pos += 1
    return None


def _scan_sql_bracket(text: str, start: int, prev_sig: str) -> int | None:
    """Scan a SQL ``[...]`` array/subscript expression or T-SQL bracketed identifier."""
    n = len(text)
    pos = start + 1
    depth = 1
    paren_depth = 0
    saw_expr_syntax = prev_sig == "ARRAY"

    while pos < n:
        if text.startswith("--", pos):
            if pos + 2 >= n or text[pos + 2] not in " \t\r\n\v\f":
                return None
            saw_expr_syntax = True
            pos += 2
            while pos < n and text[pos] not in "\r\n":
                pos += 1
            continue
        if text.startswith("/*", pos):
            if text.startswith(("/*!", "/*M!"), pos):
                return None
            saw_expr_syntax = True
            pos += 2
            closed = False
            while pos < n:
                if text.startswith("/*", pos):
                    return None
                if text.startswith("*/", pos):
                    pos += 2
                    closed = True
                    break
                pos += 1
            if not closed:
                return None
            continue
        char = text[pos]
        if char in " \t\r\n\v\f":
            pos += 1
            continue
        if char in {"#", "\\"}:
            return None
        if char in "gGdD" and _SQL_CLIENT_LINE_RE.match(text, pos):
            before = pos
            while before and text[before - 1] in " \t":
                before -= 1
            if not before or text[before - 1] in "\r\n":
                return None
        if char in {"［", "《"}:
            marker = _NEUTRAL_MARKER_RE.match(text, pos)
            if marker:
                pos = marker.end()
                continue
            close_marker = "］" if char == "［" else "》"
            pos += 1
            while pos < n:
                if text[pos] == close_marker:
                    if pos + 1 < n and text[pos + 1] == close_marker:
                        pos += 2
                        continue
                    pos += 1
                    break
                pos += 1
            else:
                return None
            continue
        if char in {"'", '"', "`"}:
            if not _is_sql_quote_start(text, pos, start, char):
                return None if saw_expr_syntax else _scan_tsql_bracket_ident(text, start)
            q = char
            pos += 1
            closed = False
            while pos < n:
                if text[pos] == q:
                    backslashes = 0
                    probe = pos - 1
                    while probe >= 0 and text[probe] == "\\":
                        backslashes += 1
                        probe -= 1
                    if backslashes % 2:
                        return None
                    if pos + 1 < n and text[pos + 1] == q:
                        pos += 2
                        continue
                    if pos + 1 < n and (text[pos + 1].isalnum() or text[pos + 1] == "_"):
                        return None if saw_expr_syntax else _scan_tsql_bracket_ident(text, start)
                    pos += 1
                    closed = True
                    break
                pos += 1
            if not closed:
                return None
            saw_expr_syntax = True
            continue
        if char == "$":
            match = _SQL_DOLLAR_TAG_RE.match(text, pos)
            if match:
                if pos and text[pos - 1] not in " \t\r\n(,[:":
                    return None
                tag = match.group(0)
                close = text.find(tag, match.end())
                if close < 0:
                    return None
                saw_expr_syntax = True
                pos = close + len(tag)
                continue
        if char == "(":
            paren_depth += 1
            pos += 1
            continue
        if char == ")":
            if paren_depth > 0:
                paren_depth -= 1
            pos += 1
            continue
        if char == "[":
            depth += 1
            saw_expr_syntax = True
            pos += 1
            continue
        if char == "]":
            if depth == 1:
                if paren_depth != 0 or (pos + 1 < n and text[pos + 1] == "]"):
                    return None if saw_expr_syntax else _scan_tsql_bracket_ident(text, start)
                return pos + 1
            depth -= 1
            pos += 1
            continue
        if char == ";":
            return None if saw_expr_syntax else _scan_tsql_bracket_ident(text, start)
        pos += 1
    return None


def _peek_sql_token(text: str, pos: int) -> tuple[str, int]:
    """Return the next significant uppercase word or punctuation char and its end offset."""
    n = len(text)
    while pos < n:
        char = text[pos]
        if char in " \t\r\n\v\f":
            pos += 1
            continue
        if text.startswith("--", pos):
            if pos + 2 >= n or text[pos + 2] not in " \t\r\n\v\f":
                return ("?", pos)
            newline = text.find("\n", pos + 2)
            cr = text.find("\r", pos + 2)
            if newline < 0:
                pos = cr + 1 if cr >= 0 else n
            elif cr < 0:
                pos = newline + 1
            else:
                pos = min(newline, cr) + 1
            continue
        if text.startswith("/*", pos):
            if text.startswith(("/*!", "/*M!"), pos):
                return ("?", pos)
            close = text.find("*/", pos + 2)
            if close < 0:
                return ("?", pos)
            if text.find("/*", pos + 2, close) >= 0:
                return ("?", pos)
            pos = close + 2
            continue
        if char.isascii() and (char.isalpha() or char == "_"):
            end = pos + 1
            while end < n and text[end].isascii() and (text[end].isalnum() or text[end] == "_"):
                end += 1
            return (text[pos:end].upper(), end)
        return (char, pos + 1)
    return ("", n)


def _split_sql_statements(text: str) -> list[str] | None:
    statements: list[str] = []
    start = 0
    index = 0
    quote = ""
    line_comment = False
    block_comment = False
    paren_depth = 0
    block_stack: list[str] = []
    prev_sig = ""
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
                if quote not in {"］", "》"}:
                    backslashes = 0
                    probe = index - 1
                    while probe >= 0 and text[probe] == "\\":
                        backslashes += 1
                        probe -= 1
                    if backslashes % 2:
                        # SQL dialects disagree on backslash escapes. An odd
                        # run before a quote closes the literal under the
                        # standard-conforming reading but not under MySQL's
                        # default reading, so the boundary is unknowable.
                        return None
                if index + 1 < len(text) and text[index + 1] == quote:
                    index += 2
                    continue
                quote = ""
                prev_sig = "LITERAL"
            index += 1
            continue
        if text.startswith("--", index):
            if index + 2 >= len(text) or text[index + 2] not in " \t\r\n\v\f":
                # SQL treats every ``--`` as a comment, while MySQL requires
                # whitespace after it (``1--1`` is subtraction of a negative).
                return None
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
        if char in " \t\r\n\v\f":
            index += 1
            continue
        if char == "#":
            # ``#`` starts a MySQL comment but also starts SQL Server
            # temporary-table identifiers. The boundary grammar is therefore
            # dialect-dependent; retain the original rather than guessing.
            return None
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
                prev_sig = "LITERAL"
                index = marker.end()
                continue
            quote = "］" if char == "［" else "》"
            index += 1
            continue
        if char == "[":
            bracket_end = _scan_sql_bracket(text, index, prev_sig)
            if bracket_end is None:
                return None
            prev_sig = "]"
            index = bracket_end
            continue
        if char in {"'", '"', "`"}:
            quote = char
            index += 1
            continue
        if char == "$":
            match = _SQL_DOLLAR_TAG_RE.match(text, index)
            if match:
                if index and text[index - 1] not in " \t\r\n(,":
                    # PostgreSQL treats a tag immediately after an identifier
                    # as identifier text, not as a dollar-quote opener.
                    return None
                tag = match.group(0)
                close = text.find(tag, match.end())
                if close < 0:
                    return None
                prev_sig = "LITERAL"
                index = close + len(tag)
                continue
        if char == "(":
            paren_depth += 1
            prev_sig = "("
            index += 1
            continue
        if char == ")":
            if paren_depth > 0:
                paren_depth -= 1
            prev_sig = ")"
            index += 1
            continue
        if char.isascii() and (char.isalpha() or char == "_"):
            word_end = index + 1
            while (
                word_end < len(text)
                and text[word_end].isascii()
                and (text[word_end].isalnum() or text[word_end] == "_")
            ):
                word_end += 1
            word = text[index:word_end].upper()
            if word == "BEGIN" and paren_depth == 0 and prev_sig not in _SQL_EXPR_BEFORE_IDENT:
                next_tok, next_end = _peek_sql_token(text, word_end)
                is_txn = False
                if not block_stack and prev_sig == "":
                    if next_tok in _SQL_TXN_AFTER_BEGIN:
                        is_txn = True
                    elif next_tok == "NOT":
                        after_not, _ = _peek_sql_token(text, next_end)
                        is_txn = after_not == "DEFERRABLE"
                if not is_txn and next_tok not in _SQL_NON_BLOCK_AFTER_BEGIN:
                    block_stack.append("BEGIN")
            elif word == "CASE" and block_stack and prev_sig not in {".", "AS"}:
                next_tok, _ = _peek_sql_token(text, word_end)
                if next_tok not in {",", ")", ";", "=", ".", "FROM", "WHERE"}:
                    block_stack.append("CASE")
            elif word == "END" and block_stack and prev_sig not in {".", "AS"}:
                next_tok, next_end = _peek_sql_token(text, word_end)
                if block_stack[-1] == "CASE":
                    if next_tok == "CASE":
                        block_stack.pop()
                        word_end = next_end
                        word = "CASE"
                    elif next_tok in _SQL_SUBBLOCK_AFTER_END:
                        word_end = next_end
                        word = next_tok
                    elif (
                        prev_sig not in _SQL_BEFORE_CASE_END_EXCL
                        and next_tok not in _SQL_NON_END_AFTER_CASE_END
                    ):
                        block_stack.pop()
                elif next_tok in _SQL_SUBBLOCK_AFTER_END:
                    word_end = next_end
                    word = next_tok
                elif next_tok == "CASE":
                    return None  # Unbalanced END CASE without an open CASE.
                elif next_tok in {"TRY", "CATCH"}:
                    block_stack.pop()
                    word_end = next_end
                    word = next_tok
                elif (
                    paren_depth == 0
                    and prev_sig not in _SQL_EXPR_BEFORE_IDENT
                    and next_tok not in _SQL_NON_END_AFTER_BLOCK_END
                ):
                    block_stack.pop()
            prev_sig = word
            index = word_end
            continue
        if char == ";":
            if not block_stack and paren_depth == 0:
                statement = text[start : index + 1].strip()
                if statement:
                    statements.append(statement)
                start = index + 1
                prev_sig = ""
            else:
                prev_sig = ";"
            index += 1
            continue
        prev_sig = char
        index += 1
    if quote or block_comment or block_stack:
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


_TOML_AOT_KEY_SEG = r"""(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*'|[^\s.\[\]"'#;,=]+)"""
_INI_AOT_HEADER_RE = re.compile(
    rf"^[^\S\n]*\[\[[^\S\n]*(?P<name>{_TOML_AOT_KEY_SEG}(?:[^\S\n]*\.[^\S\n]*{_TOML_AOT_KEY_SEG})*)[^\S\n]*\]\][^\S\n]*(?:[#;].*)?$"
)
_INI_TABLE_HEADER_RE = re.compile(
    r"""^[^\S\n]*\[(?P<name>[^\[\]"'\r\n]*(?:(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*')[^\[\]"'\r\n]*)*)\][^\S\n]*(?:[#;].*)?$"""
)
_TOML_DOTTED_PART_RE = re.compile(
    r"""[^\S\n]*(?:"(?P<dq>[^"\\]*(?:\\.[^"\\]*)*)"|'(?P<sq>[^']*)'|(?P<bare>[^\s.\[\]"'#;]+))[^\S\n]*"""
)


def _decode_toml_basic_key(raw: str) -> str | None:
    """Decode TOML basic-string escapes in a quoted key; ``None`` if invalid."""
    escapes = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
    out: list[str] = []
    index = 0
    length = len(raw)
    while index < length:
        char = raw[index]
        if char != "\\":
            out.append(char)
            index += 1
            continue
        index += 1
        if index >= length:
            return None
        escape = raw[index]
        if escape in escapes:
            out.append(escapes[escape])
            index += 1
            continue
        if escape in ("u", "U"):
            width = 4 if escape == "u" else 8
            digits = raw[index + 1:index + 1 + width]
            if len(digits) != width or any(c not in "0123456789abcdefABCDEF" for c in digits):
                return None
            codepoint = int(digits, 16)
            if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                return None
            out.append(chr(codepoint))
            index += 1 + width
            continue
        return None
    return "".join(out)


def _split_toml_key_path(raw: str) -> tuple[str, ...] | None:
    parts: list[str] = []
    pos = 0
    length = len(raw)
    while pos < length:
        match = _TOML_DOTTED_PART_RE.match(raw, pos)
        if match is None:
            return None
        segment = match.group("dq")
        if segment is not None:
            segment = _decode_toml_basic_key(segment)
            if segment is None:
                return None
        if segment is None:
            segment = match.group("sq")
        if segment is None:
            segment = match.group("bare")
        parts.append(segment)
        pos = match.end()
        if pos == length:
            return tuple(parts)
        if raw[pos] != ".":
            return None
        pos += 1
    return None


def _parse_ini_header(line: str) -> tuple[bool, tuple[str, ...] | None] | None:
    aot = _INI_AOT_HEADER_RE.match(line)
    if aot is not None:
        return True, _split_toml_key_path(aot.group("name"))
    table = _INI_TABLE_HEADER_RE.match(line)
    if table is not None:
        raw = table.group("name").strip()
        if not raw:
            return None
        return False, _split_toml_key_path(raw)
    return None


def _odd_backslashes(text: str, pos: int) -> bool:
    count = 0
    index = pos - 1
    while index >= 0 and text[index] == "\\":
        count += 1
        index -= 1
    return count % 2 == 1


def _toml_triple_state(open_kind: str | None, line: str) -> str | None:
    """Return the still-open TOML triple-quote delimiter after ``line``, or ``None``.

    ``'''`` toggles unconditionally (TOML literal strings do not escape);
    ``\"\"\"`` toggles only when not preceded by an odd run of backslashes.
    Single-line quoted strings and comments outside an open multiline string
    are skipped so they never open a multiline literal. TOML starts ``#``
    comments anywhere outside strings; INI ``;`` comments only at line start
    or after blank space.
    """
    index = 0
    length = len(line)
    while index < length:
        if open_kind is not None:
            found = line.find(open_kind, index)
            if found < 0:
                return open_kind
            if open_kind == '"""' and _odd_backslashes(line, found):
                index = found + 1
                continue
            index = found + 3
            quote_char = open_kind[0]
            while index < length and line[index] == quote_char:
                index += 1
            open_kind = None
            continue
        char = line[index]
        if char == "#" or (char == ";" and (index == 0 or line[index - 1] in " \t")):
            return None
        if line.startswith('"""', index):
            open_kind = '"""'
            index += 3
            continue
        if line.startswith("'''", index):
            open_kind = "'''"
            index += 3
            continue
        if char == '"':
            index += 1
            while index < length:
                if line[index] == "\\":
                    index += 2
                    continue
                if line[index] == '"':
                    index += 1
                    break
                index += 1
            continue
        if char == "'":
            close = line.find("'", index + 1)
            if close < 0:
                return None
            index = close + 1
            continue
        index += 1
    return open_kind


def _scan_ini_sections(lines: list[str]) -> tuple[list[int], bool]:
    """Return INI/TOML section start line indices and whether a triple-quoted
    multiline string remains unterminated at EOF.

    Sub-tables (``[name.sub]`` / ``[[name.sub]]``) under an active ``[[name]]``
    array-of-tables element stay attached to that element so selective
    extraction never orphans a sub-table onto another array entry.
    """
    starts: list[int] = []
    tq: str | None = None
    active_aot: tuple[str, ...] | None = None
    for index, line in enumerate(lines):
        if tq is not None:
            tq = _toml_triple_state(tq, line)
            continue
        header = _parse_ini_header(line)
        if header is not None:
            is_aot, path = header
            if (
                active_aot is not None
                and path is not None
                and len(path) > len(active_aot)
                and path[: len(active_aot)] == active_aot
            ):
                continue
            starts.append(index)
            active_aot = path if is_aot else None
        else:
            tq = _toml_triple_state(None, line)
    return starts, tq is not None


def _adapt_ini(
    text: str, selectors: tuple[str, ...], limits: FormatLimits, gap_marker: Callable[[int, int], str] | None = None
) -> FormatResult:
    lines = text.splitlines()
    starts, unterminated = _scan_ini_sections(lines)
    if unterminated:
        return _decline(text, "ini", "unterminated multiline string", structurally_valid=False)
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
    flags = _include_error_context(children, flags)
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


def _adapt_pipe_table_outliers(text: str, query: str, limits: FormatLimits, gap_marker: _GapMarker) -> FormatResult:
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
                 *, gap_marker: _GapMarker = None) -> FormatResult | None:
    """Run only the recognized report selectors; None when text is not a report."""
    value = str(text or "")
    stripped = value.lstrip()
    if not stripped.startswith(("{", "<", "\ufeff", "TN:", "SF:")):
        return None
    selectors = _query_selectors(query)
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
        report = adapt_report(value, query, limits, gap_marker=gap_marker)
        if report is not None:
            return report

    selectors = _query_selectors(query)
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
        resolved_limits = limits or FormatLimits()
        if not selectors:
            return _adapt_yaml_documents_outliers(value, gap_marker, resolved_limits)
        lines = value.splitlines()
        if any(line.startswith("%") for line in lines) or len(_yaml_document_bounds(lines)) != 1:
            return _adapt_yaml_documents(value, selectors, resolved_limits, gap_marker)
    if not selectors:
        return _decline(value, resolved_format, "query has no distinctive selectors")
    adapter = _ADAPTERS.get(resolved_format)
    if adapter is None:
        return _decline(value, resolved_format, "no safe extractive adapter")
    return adapter(value, selectors, limits or FormatLimits(), gap_marker)
