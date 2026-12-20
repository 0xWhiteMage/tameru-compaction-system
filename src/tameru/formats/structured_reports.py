"""Whole-record extraction for structured reports, preserving source literals."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from itertools import islice
from typing import Any, Callable, Iterator, cast

from ..foundation.gap_kind import call_gap_marker

from .diff import GapMarker

_WS = re.compile(r"[ \t\r\n]*")


def _ws_end(text: str, pos: int) -> int:
    """End of the whitespace run at ``pos``; the ``*``-quantified pattern cannot fail."""
    return cast(re.Match[str], _WS.match(text, pos)).end()
_JSON_RECORD_RE = re.compile(r"[^\r\n]+")
_SARIF_VERSION = re.compile(r'"version"\s*:\s*"2\.1\.0"')


@dataclass(frozen=True)
class ReportSelection:
    format: str
    text: str
    total_records: int
    kept_records: int
    reason: str
    safe: bool = True


def _unique_object(pairs: list[tuple[str, Any]], max_fields: int | None = None) -> dict[str, Any]:
    if max_fields is not None and len(pairs) > max_fields:
        raise ValueError("field limit exceeded")
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise ValueError("non-finite JSON constant")


_DECODER = json.JSONDecoder(object_pairs_hook=_unique_object, parse_constant=_reject_constant)


def _literal_number(raw: str) -> int | float:
    value = float(raw) if any(ch in raw for ch in '.eE') else int(raw)
    if json.dumps(value, allow_nan=False) != raw:
        raise ValueError('JSON numeric literal would change during rewriting')
    return value


def loads_for_rewrite(text: str) -> Any:
    """Decode only when reserialization preserves numeric literals and unique fields."""
    return json.loads(text, parse_int=_literal_number, parse_float=_literal_number,
                      parse_constant=_reject_constant, object_pairs_hook=_unique_object)


def _members(text: str, start: int, limit: int) -> list[tuple[str | None, int, int, Any]]:
    """Direct object fields/array entries and their raw value spans in validated JSON."""
    if not 0 <= start < len(text):
        raise ValueError("expected JSON container")
    opening = text[start]
    if opening not in "[{":
        raise ValueError("expected JSON container")
    closing = "}" if opening == "{" else "]"
    cursor = _ws_end(text, start + 1)
    members: list[tuple[str | None, int, int, Any]] = []
    while True:
        if cursor >= len(text):
            raise ValueError("truncated JSON container")
        if text[cursor] == closing:
            break
        if len(members) >= limit:
            raise ValueError("record/field limit exceeded")
        key = None
        if opening == "{":
            key, cursor = _DECODER.raw_decode(text, cursor)
            cursor = _ws_end(text, cursor)
            if (cursor >= len(text) or not isinstance(key, str)
                    or text[cursor] != ":"):
                raise ValueError("invalid object field")
            cursor = _ws_end(text, cursor + 1)
        value_start = cursor
        value, cursor = _DECODER.raw_decode(text, cursor)
        members.append((key, value_start, cursor, value))
        cursor = _ws_end(text, cursor)
        if cursor >= len(text):
            raise ValueError("truncated JSON container")
        if text[cursor] == closing:
            break
        if text[cursor] != ",":
            raise ValueError("invalid container separator")
        cursor = _ws_end(text, cursor + 1)
    return members


def _fields(text: str, start: int, limit: int) -> dict[str, tuple[int, int, Any]]:
    return {cast(str, key): (first, last, value) for key, first, last, value in _members(text, start, limit)}


def _decoded_match(value: Any, matches: Callable[[str], bool]) -> bool:
    """True when ``matches`` hits anywhere in the decoded value: selectors see
    escaped strings while output keeps the original raw span."""
    # Iterative: decoded report values may nest far past the recursion limit.
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if matches(item):
                return True
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            for key, sub in item.items():
                if matches(key):
                    return True
                stack.append(sub)
    return False


def _select_sarif_records(
    text: str, root: dict[str, Any], matches: Callable[[str], bool], *,
    max_records: int, max_record_chars: int, max_fields: int,
    gap_marker: Callable[[int, int], str] | None = None,
) -> ReportSelection:
    """Select complete SARIF results from a decoded 2.1.0 document."""
    total = kept = 0
    try:
        if not isinstance(root["runs"], list):
            raise ValueError("runs is not an array")
        root_start = _ws_end(text, 0)
        runs_start, _, _ = _fields(text, root_start, max_fields)["runs"]
        edits: list[tuple[int, int, str]] = []
        for _, run_start, _, run in _members(text, runs_start, max_records):
            if not isinstance(run, dict):
                raise ValueError("run is not an object")
            if "results" not in run:
                continue
            if not isinstance(run["results"], list):
                raise ValueError("results is not an array")
            first, last, _ = _fields(text, run_start, max_fields)["results"]
            records = _members(text, first, max_records)
            total += len(records)
            if total > max_records:
                raise ValueError("result limit exceeded")
            selected = []
            note_kept = False
            for _, begin, end, record in records:
                if end - begin > max_record_chars or not isinstance(record, dict):
                    raise ValueError("unsupported result record")
                message = record.get("message")
                plain_note = (record.get("level") == "note" and isinstance(message, dict)
                              and isinstance(message.get("text"), str))
                retain = (not plain_note or not note_kept or matches(text[begin:end])
                          or _decoded_match(record, matches))
                if retain:
                    selected.append(text[begin:end])
                    kept += 1
                    note_kept = note_kept or plain_note
            if len(selected) < len(records):
                edits.append((first + 1, last - 1, ",".join(selected)))
        if not edits:
            return ReportSelection("sarif", text, total, kept, "complete result records preserved")
        chunks: list[str] = []
        cursor = 0
        for begin, end, replacement in edits:
            if begin < cursor:
                raise ValueError("overlapping report edits")
            chunks.extend((text[cursor:begin], replacement))
            cursor = end
        chunks.append(text[cursor:])
        output = "".join(chunks)
        omitted = len(text) - len(output)
        header = f"[tameru:report sarif kept {kept}/{total} result records]"
        if gap_marker is not None:
            marker = str(call_gap_marker(gap_marker, omitted, len(text), "records"))
            if getattr(gap_marker, "inline_short", False) and len(marker) >= omitted:
                return ReportSelection("sarif", text, total, total, "marker would exceed omitted content")
            header += "\n" + marker
        output = header + "\n" + output
        if len(output) >= len(text):
            return ReportSelection("sarif", text, total, total, "record extraction would not shrink")
        return ReportSelection("sarif", output, total, kept, "complete results; nonmatching notes omitted")
    except (ValueError, KeyError, IndexError, TypeError, RecursionError):
        return ReportSelection("sarif", text, 0, 0, "unsupported SARIF structure; original preserved", False)


def _select_notebook_records(
    text: str, root: dict[str, Any], matches: Callable[[str], bool], *, max_records: int, max_record_chars: int, max_fields: int, gap_marker: GapMarker | None = None
) -> ReportSelection | None:
    try:
        if root.get('nbformat', 4) != 4 or not isinstance(root['cells'], list):
            raise ValueError('unsupported notebook')
        first, last, _ = _fields(text, _ws_end(text, 0), max_fields)['cells']
        records = _members(text, first, max_records)
        selected, positions, seen = [], [], set()
        for index, (_, begin, end, cell) in enumerate(records):
            if not isinstance(cell, dict) or end - begin > max_record_chars:
                raise ValueError('unsupported cell')
            source = cell.get('source')
            if cell.get('cell_type') not in {'code', 'markdown', 'raw'} or not (
                isinstance(source, str) or isinstance(source, list) and all(isinstance(line, str) for line in source)
            ):
                raise ValueError('unsupported cell structure')
            if cell['cell_type'] == 'code' and not isinstance(cell.get('outputs'), list):
                raise ValueError('unsupported outputs')
            raw = text[begin:end]
            foldable = (cell['cell_type'] == 'code' and cell['outputs'] == []
                        and cell.get('execution_count') is None)
            if not foldable or raw not in seen or matches(raw):
                selected.append(raw)
                positions.append(index + 1)
            if foldable:
                seen.add(raw)
        total, kept = len(records), len(selected)
        if total == kept:
            return ReportSelection('notebook', text, total, kept, 'complete notebook cells preserved')
        body = text[:first + 1] + ','.join(selected) + text[last - 1:]
        omitted = len(text) - len(body)
        header = (f'[tameru:report notebook kept {kept}/{total} cells; original positions (1-based): '
                  + ','.join(map(str, positions)) + ']')
        if gap_marker is not None:
            marker = str(call_gap_marker(gap_marker, omitted, len(text), "records"))
            if getattr(gap_marker, 'inline_short', False) and len(marker) >= omitted:
                return ReportSelection('notebook', text, total, total, 'marker would exceed omitted content')
            header += '\n' + marker
        output = header + '\n' + body
        if len(output) >= len(text):
            return ReportSelection('notebook', text, total, total, 'record extraction would not shrink')
        return ReportSelection('notebook', output, total, kept, 'identical unexecuted empty-output cells omitted')
    except (ValueError, KeyError, IndexError, TypeError, RecursionError):
        return ReportSelection('notebook', text, 0, 0, 'unsupported notebook structure; original preserved', False)


def _preserve_graphql_records(
    text: str, root: dict[str, Any], matches: Callable[[str], bool], *, max_records: int, max_record_chars: int, max_fields: int, gap_marker: GapMarker | None = None
) -> ReportSelection | None:
    try:
        if not isinstance(root['errors'], list):
            raise ValueError('errors is not an array')
        first, _, _ = _fields(text, _ws_end(text, 0), max_fields)['errors']
        records = _members(text, first, max_records)
        for _, begin, end, error in records:
            if not isinstance(error, dict) or not isinstance(error.get('message'), str) or end - begin > max_record_chars:
                raise ValueError('unsupported error record')
        return ReportSelection('graphql', text, len(records), len(records), 'complete errors and response metadata preserved')
    except (ValueError, KeyError, IndexError, TypeError, RecursionError):
        return ReportSelection('graphql', text, 0, 0, 'unsupported GraphQL response; original preserved', False)


def _iter_json_records(text: str) -> Iterator[str]:
    """Yield nonblank records on CR/LF boundaries, not Unicode separators in JSON strings."""
    for match in _JSON_RECORD_RE.finditer(text):
        if (line := match.group()).strip():
            yield line


def _valid_json_lines(text: str, max_records: int, max_record_chars: int, max_fields: int) -> bool:
    """True when the whole text is a genuine JSONL document (validated, never rewritten here)."""
    lines = list(islice(_iter_json_records(text), min(max_records + 1, len(text))))
    if not 1 < len(lines) <= max_records:
        return False
    try:
        for line in lines:
            if len(line) > max_record_chars:
                return False
            value = json.loads(line, object_pairs_hook=lambda pairs: _unique_object(pairs, max_fields),
                               parse_constant=_reject_constant)
            if not isinstance(value, dict):
                return False
    except (ValueError, RecursionError):
        return False
    return True


REPORT_FORMATS = frozenset({'sarif', 'notebook', 'graphql', 'lcov', 'junit'})

# A document is a JSON report only when most of its lines are JSON records.
# Below this share it merely LEADS with JSON (a summary line before a log
# dump), and the report path must decline rather than fail the call open.
_REPORT_JSON_SHARE = 0.5


_JSON_KEY_LINE_RE = re.compile(r'"(?:\\.|[^"\\])*"\s*:')
_JSON_SCALAR_VALUE_RE = re.compile(
    r'(?:"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)'
)
_JSON_NONFINITE_TOKEN_RE = re.compile(r'[+-]?(?:nan|inf(?:inity)?)', re.IGNORECASE)
_JSON_NUMERIC_ARRAY_RE = re.compile(r'[+-]?(?:\d+(?:\.\d*)?(?:[eE][+-]?\d*)?|\.\d+)')
_JSON_LOCALIZED_DATE_RE = re.compile(
    r'\d{1,2}\.\s{1,8}\d{1,2}\.\s{1,8}\d{2,4}'
    r'(?:\s{0,8},?\s{0,8}\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?|\s{0,8}(?=\])|$)'
)
_JSON_LOGCAT_EPOCH_RE = re.compile(r'\d{9,13}(?:\.\d+)?\s+\d+\s+\d+\s+[VDIWEA]\b')
_JSON_HEX_ARRAY_RE = re.compile(r'[+-]?0x[0-9a-f]+', re.IGNORECASE)
_JSON_LOG_LEVELS = frozenset({
    "info", "error", "warn", "warning", "debug", "trace",
    "fatal", "critical", "panic", "notice",
})
_JSON_MONTH_DATE_RE = re.compile(
    r'\d{1,2}\s+(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|'
    r'jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s{1,8}\d{2,4}'
    r'(?:\s{0,8},?\s{0,8}\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?|\s{0,8}(?=\])|$)',
    re.IGNORECASE,
)


def _json_literal_array_shape(rest: str) -> bool:
    match = re.match(r'[A-Za-z]+', rest)
    if match is None:
        return False
    token = match.group().lower()
    literals = ('true', 'false', 'null')
    if not any(literal.startswith(token) or token.startswith(literal) for literal in literals):
        return False
    pos = match.end()
    return pos == len(rest) or rest[pos] in ',]' or rest[pos].isspace()


def _json_object_scan(text: str) -> tuple[int | None, bool]:
    """Locate an object close and whether it has a top-level comma."""
    depth = 0
    bracket_depth = 0
    quote = None
    escaped = False
    top_level_comma = False
    key_colons = 0
    for pos, ch in enumerate(text):
        if quote is not None:
            if escaped:
                escaped = False
            elif quote == '"' and ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                return pos, top_level_comma or key_colons > 1
        elif ch == '[':
            bracket_depth += 1
        elif ch == ']' and bracket_depth:
            bracket_depth -= 1
        elif ch == ',' and depth == 1 and bracket_depth == 0:
            top_level_comma = True
        elif ch == ':' and depth == 1 and bracket_depth == 0:
            key_colons += 1
    return None, False


def _json_tail_shape(tail: str) -> bool | None:
    """Classify a same-line structural tail; None means another candidate."""
    tail = tail.lstrip()
    if not tail or tail.startswith((']', '}')):
        return True
    if tail.startswith(','):
        following = tail[1:].lstrip()
        if not following or following.startswith((',', ']', '}')):
            return True
        if following.startswith(('[', '{')):
            return None
        if _JSON_SCALAR_VALUE_RE.match(following):
            return True
        return False
    if tail.startswith(('[', '{')):
        return None
    return False


def _json_candidate_tail(tail: str) -> str:
    pos = 0
    while pos < len(tail) and (tail[pos] == ',' or tail[pos].isspace()):
        pos += 1
    return tail[pos:]


def _json_adjacent_array_shape(text: str) -> bool:
    """Bounded lexical shape check for adjacent array/object candidates."""
    current = text
    scans = 0
    while current.startswith(('[', '{')) and scans < 8:
        scans += 1
        rest = current[1:].lstrip()
        if not rest:
            return True
        if current[0] == '{':
            key_match = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)\s*:", rest)
            bare_tag = False
            if key_match is None:
                bare_match = re.match(r"([A-Za-z]+)\s*}", rest)
                bare_tag = (bare_match is not None
                            and bare_match.group(1).isupper()
                            and bare_match.group(1).casefold() in _JSON_LOG_LEVELS)
            if not (rest[0] in '{["\'}]'
                    or _JSON_KEY_LINE_RE.match(rest) or key_match or bare_tag):
                return False
            bare_value = False
            if key_match is not None:
                value = rest[key_match.end():].lstrip()
                bare_match = re.match(r"([^\s,{}\[\]\"']+)\s*}", value)
                bare_token = bare_match.group(1) if bare_match is not None else ""
                bare_value = (
                    bare_match is not None
                    and bare_token[0] not in '+-0123456789.'
                    and re.fullmatch(r"(?:true|false|null|none|nil|undefined)", bare_token,
                                     re.IGNORECASE) is None
                    and re.fullmatch(r"[+-]?(?:nan|inf(?:inity)?)", bare_token,
                                     re.IGNORECASE) is None
                    and re.fullmatch(
                        r"[+-]?(?:0x[0-9a-f]+|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+)",
                        bare_token, re.IGNORECASE) is None)
            log_key = (bare_tag
                       or (key_match is not None
                           and bare_value
                           and key_match.group(1).isupper()
                           and key_match.group(1).casefold() in _JSON_LOG_LEVELS))
            close, multi_field = _json_object_scan(current)
            if close is None:
                return True
            if not log_key or multi_field:
                return True
            tail = current[close + 1:]
            if not tail.strip():
                return False
            shape = _json_tail_shape(tail)
            if shape is None:
                current = _json_candidate_tail(tail)
                continue
            return shape
        if rest[0] in '{["\'}]':
            return True
        token = _JSON_HEX_ARRAY_RE.match(rest)
        is_hex = token is not None
        if token is None:
            token = _JSON_NONFINITE_TOKEN_RE.match(rest)
            if (token is not None and token.end() < len(rest)
                    and rest[token.end()].isalpha()):
                token = None
        if token is not None:
            pos = token.end()
            if pos == len(rest) or rest[pos] == ',':
                return True
            if rest[pos] == ']':
                shape = _json_tail_shape(rest[pos + 1:])
                if shape is None:
                    current = _json_candidate_tail(rest[pos + 1:])
                    continue
                return shape
            if not rest[pos].isspace():
                if is_hex or rest[pos].isdigit() or rest[pos] in '.+-':
                    return True
                return False
            while pos < len(rest) and rest[pos] in ' \t':
                pos += 1
            if pos == len(rest) or rest[pos] == ',':
                return True
            if rest[pos] == ']':
                shape = _json_tail_shape(rest[pos + 1:])
                if shape is None:
                    current = _json_candidate_tail(rest[pos + 1:])
                    continue
                return shape
            return True
        if _json_literal_array_shape(rest):
            return True
        numeric = None
        if not (_same_line_match(_JSON_LOCALIZED_DATE_RE, rest)
                or _same_line_match(_JSON_LOGCAT_EPOCH_RE, rest)
                or _same_line_match(_JSON_MONTH_DATE_RE, rest)):
            numeric = _JSON_NUMERIC_ARRAY_RE.match(rest)
        if numeric is not None:
            pos = numeric.end()
            if pos == len(rest) or rest[pos] == ',':
                return True
            if rest[pos] == ']':
                if not re.fullmatch(r'[+-]?\d+', numeric.group()):
                    return True
                shape = _json_tail_shape(rest[pos + 1:])
                if shape is None:
                    current = _json_candidate_tail(rest[pos + 1:])
                    continue
                return shape
            if rest[pos].isspace():
                return True
            if rest[pos] in '.eE':
                return True
        close = current.find(']')
        if close >= 0:
            tail = _json_candidate_tail(current[close + 1:])
            if tail.startswith(('[', '{')):
                current = tail
                continue
        return False
    return True


def _json_closing_array_tail_shape(tail: str) -> bool:
    """Array evidence after `]`, considering only the same physical line."""
    line_end = len(tail)
    for newline in ("\n", "\r"):
        pos = tail.find(newline)
        if pos >= 0:
            line_end = min(line_end, pos)
    same_line = tail[:line_end].lstrip()
    if not same_line or same_line.startswith((',', ']', '}')):
        return True
    if same_line.startswith(('[', '{')):
        return _json_adjacent_array_shape(same_line)
    return False


def _json_hex_array_shape(rest: str) -> bool:
    match = _JSON_HEX_ARRAY_RE.match(rest)
    if match is None:
        return False
    pos = match.end()
    if pos == len(rest) or rest[pos] == ',':
        return True
    if rest[pos] == ']':
        # `[0xABCD] INFO ...` is a common log-tag shape, not a malformed array.
        # Once the bracket closes, only end-of-line or a comma continuation is
        # array evidence; same-line prose after the bracket stays log-shaped.
        tail = rest[pos + 1:]
        return _json_closing_array_tail_shape(tail)
    if not rest[pos].isspace():
        return False
    # Whitespace inside the brackets is malformed-array evidence even when the
    # missing separator is followed by prose. The log-tag exception begins only
    # after the closing bracket.
    while pos < len(rest) and rest[pos] in ' \t':
        pos += 1
    if pos == len(rest) or rest[pos] == ',':
        return True
    if rest[pos] == ']':
        tail = rest[pos + 1:]
        return _json_closing_array_tail_shape(tail)
    return True


def _same_line_match(pattern: re.Pattern[str], rest: str) -> re.Match[str] | None:
    """Regex match whose matched span does not cross a physical line."""
    match = pattern.match(rest)
    if match is None or '\r' in rest[:match.end()] or '\n' in rest[:match.end()]:
        return None
    return match


def _json_numeric_array_shape(rest: str) -> bool:
    if (_same_line_match(_JSON_LOCALIZED_DATE_RE, rest)
            or _same_line_match(_JSON_LOGCAT_EPOCH_RE, rest)
            or _same_line_match(_JSON_MONTH_DATE_RE, rest)):
        return False
    match = _JSON_NUMERIC_ARRAY_RE.match(rest)
    if match is None:
        return False
    pos = match.end()
    if pos == len(rest) or rest[pos] == ',':
        return True
    if rest[pos] == ']':
        if re.fullmatch(r'[+-]?\d+', match.group()):
            tail = rest[pos + 1:]
            if tail.strip() == ';':
                return True
            return _json_closing_array_tail_shape(tail)
        return True
    return rest[pos].isspace()


def _json_nonfinite_array_shape(rest: str) -> bool:
    match = _JSON_NONFINITE_TOKEN_RE.match(rest)
    if match is None:
        return False
    pos = match.end()
    while pos < len(rest) and rest[pos] in ' \t':
        pos += 1
    if pos == len(rest) or rest[pos] == ',':
        return True
    if rest[pos] == ']':
        return _json_closing_array_tail_shape(rest[pos + 1:])
    return bool(rest[pos].isspace())


def _jsonish_line(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and (
        stripped[0] in '{}[]'
        or _JSON_KEY_LINE_RE.match(stripped) is not None
        or _JSON_SCALAR_VALUE_RE.fullmatch(
            stripped[:-1].rstrip() if stripped.endswith(',') else stripped
        ) is not None
    )


def _json_structured_suffix(text: str) -> bool:
    """True when a suffix plausibly opens another JSON document.

    A leading bracket alone is not enough: log levels and timestamps use the
    same spelling. This is a lexical shape check only: it must not decode a
    pending record, since callers use it exactly at their record budget.
    """
    stripped = text.lstrip()
    if not stripped.startswith(('{', '[')):
        return False
    rest = stripped[1:].lstrip()
    if not rest:
        return True
    if rest[0] in '{["\'}]' or (stripped[0] == '{' and re.match(r"[A-Za-z_][A-Za-z0-9_-]*\s*:", rest)):
        return True
    if _json_nonfinite_array_shape(rest) or _json_literal_array_shape(rest):
        return True
    if _JSON_HEX_ARRAY_RE.match(rest):
        return _json_hex_array_shape(rest)
    if _JSON_NUMERIC_ARRAY_RE.match(rest):
        return _json_numeric_array_shape(rest)
    scalar = _JSON_SCALAR_VALUE_RE.match(rest)
    if scalar is None:
        return False
    return (scalar.end() == len(rest) or rest[scalar.end()] in ' \t\r\n,]}'
            or rest[scalar.end()].isalpha())


def _json_share(text: str) -> float:
    """Fraction of non-blank lines shaped like JSON structure.

    Pretty-printed property lines open with a quoted key rather than a brace,
    so counting only ``{``/``[`` mistakes a truncated notebook or SARIF report
    for JSON-leading prose. Scalar and key lines count only when they are
    JSON-shaped; ordinary numbered or quoted prose remains prose.
    """
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return 0.0
    jsonish = sum(1 for line in lines if _jsonish_line(line))
    return jsonish / len(lines)


def _evident_report_format(root: Any) -> str | None:
    kind = report_format(root)
    if kind == 'graphql':
        errors = root['errors']
        numeric_string = isinstance(errors, str) and re.fullmatch(r'[-+]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?', errors.strip())
        if errors == [] or isinstance(errors, (int, float)) or numeric_string:
            return None
    return kind


def _line_start_array_after(text: str, start: int) -> bool:
    """True when a later line opens with structured array evidence.

    This is deliberately lexical: callers use it exactly when the record
    budget is exhausted, so it must not decode another record.
    """
    pos = start
    while pos < len(text):
        line_end = pos
        while line_end < len(text) and text[line_end] not in '\r\n':
            line_end += 1
        line = text[pos:line_end].lstrip()
        if line.startswith('[') and _json_structured_suffix(line):
            return True
        if line_end >= len(text):
            break
        pos = line_end + 1
        if text[line_end] == '\r' and pos < len(text) and text[pos] == '\n':
            pos += 1
    return False


def _line_start_report_after(text: str, start: int, hint: str, max_records: int,
                             already_scanned: int, max_fields: int) -> bool | None:
    """True when a recognized report object starts a later line.

    The contiguous prefix scan stops at prose. Report formats are atomic,
    so probe only line-leading object openings after that stop, within the
    same record budget; arbitrary braces inside log text are not decoded.
    ``None`` means that budget ran out before a later object opening could
    be classified, so the caller must fail open.
    """
    if hint == 'json':
        return False
    decoder = json.JSONDecoder(
        object_pairs_hook=lambda pairs: _unique_object(pairs, max_fields),
        parse_constant=_reject_constant,
    )
    scanned = already_scanned
    pos = start
    while pos < len(text):
        line_end = pos
        while line_end < len(text) and text[line_end] not in '\r\n':
            line_end += 1
        line_start = pos
        while line_start < line_end and text[line_start].isspace():
            line_start += 1
        if line_start < line_end and text[line_start] == '{':
            if scanned >= max_records:
                return None
            scanned += 1
            try:
                root, _end = decoder.raw_decode(text, line_start)
            except json.JSONDecodeError:
                pass
            except (ValueError, RecursionError):
                return None
            else:
                if _evident_report_format(root) is not None:
                    return True
                # Only physical line starts are record candidates. Resume after
                # the decoded object's line so a concatenated object cannot
                # consume another scan slot.
                pos = _end
                while pos < len(text) and text[pos] not in '\r\n':
                    pos += 1
                if pos < len(text):
                    pos += 1
                    if text[pos - 1] == '\r' and pos < len(text) and text[pos] == '\n':
                        pos += 1
                continue
        if line_end >= len(text):
            break
        pos = line_end + 1
        if text[line_end] == '\r' and pos < len(text) and text[pos] == '\n':
            pos += 1
    return False


def select_report(
    text: str, matches: Callable[[str], bool], *, max_records: int, max_record_chars: int, max_fields: int, gap_marker: GapMarker | None = None
) -> ReportSelection | None:
    if not text.lstrip().startswith('{'):
        return None
    hint = ('sarif' if '"runs"' in text and _SARIF_VERSION.search(text) else
            'notebook' if '"cells"' in text and ('"cell_type"' in text or '"nbformat"' in text) else
            'graphql' if '"errors"' in text and '"message"' in text else 'json')
    try:
        root = json.loads(text, object_pairs_hook=lambda pairs: _unique_object(pairs, max_fields),
                          parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        # A complete JSON document followed by prose or logs is JSON-leading
        # text, not a malformed report. Decode the prefix directly; the line
        # share below is only for input whose JSON itself is incomplete or
        # malformed.
        try:
            first = len(text) - len(text.lstrip())
            prefix_root, prefix_end = json.JSONDecoder().raw_decode(text, first)
        except json.JSONDecodeError:
            pass
        except (ValueError, RecursionError):
            return ReportSelection(hint, text, 0, 0,
                                   'ambiguous or excessive JSON structure; original preserved', False)
        else:
            trailing = text[prefix_end:]
            if trailing.strip():
                candidate_lines = sum(1 for _ in islice(_iter_json_records(text), min(max_records + 1, len(text))))
                if (candidate_lines <= max_records
                        and _valid_json_lines(text, max_records, max_record_chars, max_fields)):
                    return None  # retain the existing JSONL path before decoding records
                try:
                    report_in_prefix = _evident_report_format(prefix_root) is not None
                    scanned_values = 1
                    scan_pos = prefix_end
                    decoder = json.JSONDecoder()
                    while scanned_values < max_records:
                        while scan_pos < len(text) and text[scan_pos].isspace():
                            scan_pos += 1
                        if scan_pos >= len(text):
                            break
                        try:
                            suffix_root, scan_pos = decoder.raw_decode(text, scan_pos)
                        except json.JSONDecodeError:
                            break
                        scanned_values += 1
                        if _evident_report_format(suffix_root) is not None:
                            report_in_prefix = True
                    while scan_pos < len(text) and text[scan_pos].isspace():
                        scan_pos += 1
                    scan_suffix = scan_pos < len(text) and _json_structured_suffix(text[scan_pos:])
                    if scanned_values >= max_records and not scan_suffix:
                        scan_suffix = _line_start_array_after(text, scan_pos)
                    scan_budget_exhausted = scanned_values >= max_records and scan_suffix
                except (ValueError, RecursionError):
                    return ReportSelection(hint, text, 0, 0,
                                           'ambiguous or excessive JSON structure; original preserved', False)
                if scan_budget_exhausted:
                    return ReportSelection(hint, text, 0, 0,
                                           'JSON prefix scan record limit reached; original preserved', False)
                if not report_in_prefix:
                    line_report = _line_start_report_after(
                        text, scan_pos, hint, max_records, scanned_values, max_fields
                    )
                    if line_report is None:
                        return ReportSelection(hint, text, 0, 0,
                                               'later JSON object could not be classified; original preserved', False)
                    report_in_prefix = line_report
                if report_in_prefix:
                    return ReportSelection(hint, text, 0, 0,
                                           'recognized report has trailing output; original preserved', False)
                if not scan_suffix:
                    return None
        if _json_share(text) < _REPORT_JSON_SHARE:
            return None
        if exc.msg == 'Extra data':
            candidate_lines = sum(1 for _ in islice(_iter_json_records(text), min(max_records + 1, len(text))))
            if candidate_lines > max_records:
                return ReportSelection(hint, text, 0, 0,
                                       'JSONL validation record limit exceeded; original preserved', False)
            if _valid_json_lines(text, max_records, max_record_chars, max_fields):
                return None  # retain the existing JSONL path
            return ReportSelection(hint, text, 0, 0, 'malformed JSON record; original preserved', False)
        return ReportSelection(hint, text, 0, 0, 'unsafe JSON syntax; original preserved', False)
    except (ValueError, RecursionError):
        if _json_share(text) < _REPORT_JSON_SHARE:
            return None
        return ReportSelection(hint, text, 0, 0, 'ambiguous or excessive JSON structure; original preserved', False)
    kind = report_format(root)
    if kind == 'graphql' and root['errors'] == []:
        return None
    handlers = {'sarif': _select_sarif_records, 'notebook': _select_notebook_records,
                'graphql': _preserve_graphql_records}
    handler = handlers.get(kind) if kind is not None else None
    if handler is None:
        return None
    return handler(text, root, matches, max_records=max_records,
                   max_record_chars=max_record_chars, max_fields=max_fields, gap_marker=gap_marker)


def report_format(root: Any) -> str | None:
    """Classify a decoded document as a recognized report shape, else None."""
    if not isinstance(root, dict):
        return None
    if root.get('version') == '2.1.0' and 'runs' in root:
        return 'sarif'
    if 'cells' in root and ('nbformat' in root or (isinstance(root['cells'], list)
            and any(isinstance(cell, dict) and 'cell_type' in cell for cell in root['cells']))):
        return 'notebook'
    if 'errors' in root and ('data' in root or set(root) <= {'errors', 'extensions'}):
        return 'graphql'
    return None
