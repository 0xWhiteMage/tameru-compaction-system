"""Deterministic structured codecs (C18a, WP-P3-03).

Three byte-stable serialisations of :class:`StructuredPayload`, each with a
strict decoder that fails closed on tampering: ``canonical_en`` (labelled
plain-English lines), ``minified_json`` (sorted-key compact JSON with a
duplicate-key guard) and ``typed_kv_s06`` (line-oriented typed key-value).

Verbatim spans are the hard invariant: their ``value`` must appear
byte-exact in the rendered text — ``verify_verbatim_spans`` is the check
the qualification registry applies before any opt-in codec may render.
Codecs that cannot honour that for a given payload are declined there,
never silently mutated here.
"""
from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ...foundation.unicode_profile import is_default_ignorable

CODEC_VERSION = "1"

# Evidence classes that must cross a codec boundary byte-exact: a codec may
# restructure everything else, never these.
EXCLUDED_CLASSES: tuple[str, ...] = (
    "raw_log",
    "code",
    "tool_protocol",
    "exact_pin",
    "filename",
    "hash",
    "numeric_value",
    "unit",
    "quotation",
    "error_signature",
    "permission_constraint",
)

_EN_HEADER = "codec=tameru.codec.en/1"
_KV_HEADER = "schema=tameru.codec.kv/1"
_BARE_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/@:+-]*")
_SPAN_HEADER = re.compile(r"- kind=(\S+) chars=([0-9]+)")

# Characters that break or reorder line-oriented parsing and rendering:
# U+2028/U+2029/NEL are line terminators for str.splitlines() but not for
# the codecs' split-on-"\n" cursors; C1 controls are invisible in most
# renderers; bidirectional-override and zero-width format characters
# reorder or hide display.  The shared Unicode Default_Ignorable_Code_Point
# table also covers non-Cf invisibles (combining grapheme joiner, variation
# selectors, Hangul fillers).  None of them may ever appear raw in codec
# output — inside JSON strings they escape as \uXXXX, and bare-token
# positions fall back to JSON form.  ZWJ/ZWNJ are exempt: they carry
# legitimate meaning in emoji sequences and Indic shaping.
_JOINER_EXEMPT = frozenset({chr(0x200C), chr(0x200D)})


def _is_line_spoof_char(ch: str) -> bool:
    code = ord(ch)
    if code in (0x85, 0x2028, 0x2029) or 0x7F <= code <= 0x9F:
        return True
    if ch in _JOINER_EXEMPT:
        return False
    return unicodedata.category(ch) == "Cf" or is_default_ignorable(ch)


def _escape_json_line(raw: str) -> str:
    """Post-process json.dumps output: chars that JSON tolerates raw
    inside strings but that break line-orientation or reorder display
    become canonical \\uXXXX escapes — surrogate pairs for
    supplementary-plane characters, since JSON \\u escapes are exactly
    four hex digits."""
    if not any(_is_line_spoof_char(ch) for ch in raw):
        return raw
    out: list[str] = []
    for ch in raw:
        if _is_line_spoof_char(ch):
            # json.dumps with ensure_ascii=True emits correct \uXXXX
            # forms, including surrogate pairs above the BMP.
            out.append(json.dumps(ch, ensure_ascii=True)[1:-1])
        else:
            out.append(ch)
    return "".join(out)


def _json_slice_clean(raw: str) -> bool:
    """Whether a raw JSON input slice is free of characters the encoder
    always escapes: one appearing RAW inside wire JSON is non-canonical
    tampered input, even though json.loads would accept it.  Raw C0
    controls (including CR/TAB JSON whitespace between tokens) are
    rejected too: str.splitlines() treats CR as a line break while the
    codec cursor does not, and canonical output never holds raw C0."""
    return not any(
        ord(ch) < 0x20 or _is_line_spoof_char(ch) for ch in raw
    )


def _canonical_uint(raw: str) -> int:
    """Strict non-negative integer: ASCII digits only (``str.isdigit``
    also accepts Arabic-Indic digits, which ``int()`` then reparses —
    a wire-canonical form never contains either those or leading zeros)."""
    if not raw or not raw.isascii() or not raw.isdigit():
        raise ValueError("expected canonical ASCII digits")
    if len(raw) > 1 and raw.startswith("0"):
        raise ValueError("leading zeros are not canonical")
    return int(raw)


_PAYLOAD_FIELDS = (
    "checkpoint_id",
    "branch",
    "revision",
    "goal",
    "constraints",
    "decisions",
    "open_tasks",
    "evidence_refs",
    "verbatim_spans",
    "extra_fields",
)
_TUPLE_FIELDS = ("constraints", "decisions", "open_tasks", "evidence_refs")
_TG_HEADER = "t1 "
_TG_TUPLE_TAGS = (
    ("C", "constraints"),
    ("D", "decisions"),
    ("T", "open_tasks"),
    ("E", "evidence_refs"),
)
_TG_TAG_INDEX = {tag: (idx, field) for idx, (tag, field) in enumerate(_TG_TUPLE_TAGS)}


@dataclass(frozen=True)
class VerbatimSpan:
    """One excluded-class evidence fragment carried byte-exact."""

    kind: str
    value: str

    def __post_init__(self) -> None:
        if self.kind not in EXCLUDED_CLASSES:
            raise ValueError(f"unknown excluded class: {self.kind!r}")
        if not isinstance(self.value, str):
            raise ValueError("verbatim span values are strings")


@dataclass(frozen=True)
class StructuredPayload:
    """The canonical structured checkpoint a codec renders."""

    checkpoint_id: str
    branch: str
    revision: int
    goal: str
    constraints: tuple[str, ...] = ()
    decisions: tuple[str, ...] = ()
    open_tasks: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    verbatim_spans: tuple[VerbatimSpan, ...] = ()
    extra_fields: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if (
            isinstance(self.revision, bool)
            or not isinstance(self.revision, int)
            or self.revision < 0
        ):
            raise ValueError("revision is a non-negative int")
        for name in ("checkpoint_id", "branch", "goal"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} is a string")
        for name in _TUPLE_FIELDS:
            value = getattr(self, name)
            if not isinstance(value, tuple) or not all(
                isinstance(item, str) for item in value
            ):
                raise ValueError(f"{name} is a tuple of strings")
        if not isinstance(self.verbatim_spans, tuple) or not all(
            isinstance(span, VerbatimSpan) for span in self.verbatim_spans
        ):
            raise ValueError("verbatim_spans is a tuple of VerbatimSpan")
        if not isinstance(self.extra_fields, tuple):
            raise ValueError("extra_fields is a tuple of pairs")
        seen: set[str] = set()
        for entry in self.extra_fields:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not all(isinstance(item, str) for item in entry)
            ):
                raise ValueError("extra_fields entries are (str, str) pairs")
            if not entry[0] or entry[0] in seen:
                raise ValueError("extra_fields keys are unique and non-empty")
            seen.add(entry[0])


class _CharCursor:
    """Position reader over rendered text; span values may hold newlines."""

    __slots__ = ("text", "pos", "end")

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.end = len(text)

    def read_line(self) -> str:
        if self.pos > self.end:
            raise ValueError("truncated text")
        nl = self.text.find("\n", self.pos)
        if nl < 0:
            line = self.text[self.pos :]
            self.pos = self.end
            return line
        line = self.text[self.pos : nl]
        self.pos = nl + 1
        return line

    def read_chars(self, count: int) -> str:
        if count < 0 or self.pos + count > self.end:
            raise ValueError("truncated verbatim span value")
        value = self.text[self.pos : self.pos + count]
        self.pos += count
        return value

    def expect_newline(self) -> None:
        if self.pos >= self.end or self.text[self.pos] != "\n":
            raise ValueError("malformed verbatim span block")
        self.pos += 1

    def at_line_start(self, prefix: str) -> bool:
        return self.text.startswith(prefix, self.pos)

    @property
    def finished(self) -> bool:
        return self.pos == self.end


def _json_str(value: str) -> str:
    return _escape_json_line(json.dumps(value, ensure_ascii=False))


def _json_list(values: tuple[str, ...]) -> str:
    return _escape_json_line(
        json.dumps(list(values), ensure_ascii=False, separators=(",", ":"))
    )


def _payload_dict(payload: StructuredPayload) -> dict[str, Any]:
    return {
        "checkpoint_id": payload.checkpoint_id,
        "branch": payload.branch,
        "revision": payload.revision,
        "goal": payload.goal,
        "constraints": list(payload.constraints),
        "decisions": list(payload.decisions),
        "open_tasks": list(payload.open_tasks),
        "evidence_refs": list(payload.evidence_refs),
        "verbatim_spans": [
            {"kind": span.kind, "value": span.value}
            for span in payload.verbatim_spans
        ],
        "extra_fields": [list(pair) for pair in payload.extra_fields],
    }


def _span_records(spans: tuple[VerbatimSpan, ...]) -> list[str]:
    return [
        f"- kind={span.kind} chars={len(span.value)}\n{span.value}"
        for span in spans
    ]


def encode_canonical_en(payload: StructuredPayload) -> str:
    """Deterministic labelled-line rendering; span values stay byte-exact."""
    records = [_EN_HEADER]
    records.append(f"checkpoint_id: {_json_str(payload.checkpoint_id)}")
    records.append(f"branch: {_json_str(payload.branch)}")
    records.append(f"revision: {payload.revision}")
    records.append(f"goal: {_json_str(payload.goal)}")
    for name in _TUPLE_FIELDS:
        records.append(f"{name}:")
        records.extend(
            f"- {_json_str(item)}" for item in getattr(payload, name)
        )
    records.append("verbatim_spans:")
    records.extend(_span_records(payload.verbatim_spans))
    records.append("extra_fields:")
    records.extend(
        f"- {_escape_json_line(json.dumps(list(pair), ensure_ascii=False))}"
        for pair in payload.extra_fields
    )
    return "\n".join(records)


def _json_strict(raw: str) -> str:
    """Parse exactly one JSON string spanning ALL of ``raw``: leading or
    trailing whitespace/junk is non-canonical and rejected, as is any
    RAW line-break/bidi/format character inside the string — the encoder
    always escapes those, so they can only arrive via tampering."""
    if not _json_slice_clean(raw):
        raise ValueError("raw line-spoof characters in JSON input")
    try:
        value, end = json.JSONDecoder().raw_decode(raw)
    except RecursionError:
        raise ValueError("JSON nesting too deep") from None
    if end != len(raw):
        raise ValueError("trailing content after JSON string")
    if not isinstance(value, str):
        raise ValueError("expected a JSON string")
    return value


def _json_strict_value(raw: str) -> Any:
    """Like ``_json_strict`` but any JSON value type (caller validates)."""
    if not _json_slice_clean(raw):
        raise ValueError("raw line-spoof characters in JSON input")
    try:
        value, end = json.JSONDecoder().raw_decode(raw)
    except RecursionError:
        raise ValueError("JSON nesting too deep") from None
    if end != len(raw):
        raise ValueError("trailing content after JSON value")
    return value


def decode_canonical_en(text: str) -> StructuredPayload:
    """Strict inverse of :func:`encode_canonical_en`; tampering raises."""
    if text.endswith("\n"):
        raise ValueError("trailing newline is not canonical")
    cur = _CharCursor(text)
    if cur.read_line() != _EN_HEADER:
        raise ValueError("wrong canonical_en header")

    def labelled(prefix: str) -> str:
        line = cur.read_line()
        if not line.startswith(prefix):
            raise ValueError(f"expected {prefix!r} line")
        return line[len(prefix) :]

    checkpoint_id = _json_strict(labelled("checkpoint_id: "))
    branch = _json_strict(labelled("branch: "))
    revision = _canonical_uint(labelled("revision: "))
    goal = _json_strict(labelled("goal: "))

    tuples: dict[str, tuple[str, ...]] = {}
    for name in _TUPLE_FIELDS:
        if cur.read_line() != f"{name}:":
            raise ValueError(f"expected {name} section")
        items: list[str] = []
        while cur.at_line_start("- "):
            value = _json_strict_value(cur.read_line()[2:])
            if not isinstance(value, str):
                raise ValueError("tuple items are strings")
            items.append(value)
        tuples[name] = tuple(items)

    if cur.read_line() != "verbatim_spans:":
        raise ValueError("expected verbatim_spans section")
    spans: list[VerbatimSpan] = []
    while cur.at_line_start("- kind="):
        header = cur.read_line()
        match = _SPAN_HEADER.fullmatch(header)
        if match is None:
            raise ValueError("malformed verbatim span header")
        kind, count = match.group(1), _canonical_uint(match.group(2))
        value = cur.read_chars(count)
        cur.expect_newline()
        spans.append(VerbatimSpan(kind=kind, value=value))

    if cur.read_line() != "extra_fields:":
        raise ValueError("expected extra_fields section")
    extra: list[tuple[str, str]] = []
    while cur.at_line_start("- "):
        value = _json_strict_value(cur.read_line()[2:])
        if (
            not isinstance(value, list)
            or len(value) != 2
            or not all(isinstance(item, str) for item in value)
        ):
            raise ValueError("extra_fields entries are [key, value] pairs")
        extra.append((value[0], value[1]))

    if not cur.finished:
        raise ValueError("trailing content after extra_fields")
    payload = StructuredPayload(
        checkpoint_id=checkpoint_id,
        branch=branch,
        revision=revision,
        goal=goal,
        constraints=tuples["constraints"],
        decisions=tuples["decisions"],
        open_tasks=tuples["open_tasks"],
        evidence_refs=tuples["evidence_refs"],
        verbatim_spans=tuple(spans),
        extra_fields=tuple(extra),
    )
    if encode_canonical_en(payload) != text:
        # A closed canonical line format: alternate JSON escapes/spacing
        # (e.g. "\u0061" for "a") decode to the same value but are not
        # canonical wire forms the encoder can ever produce.
        raise ValueError("non-canonical canonical_en encoding")
    return payload


def _duplicate_key_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def encode_minified_json(payload: StructuredPayload) -> str:
    """Sorted-key compact JSON; the decoder rejects duplicate keys."""
    return _escape_json_line(
        json.dumps(
            _payload_dict(payload),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    )


def _expect_keys(data: dict[str, Any]) -> None:
    if set(data) != set(_PAYLOAD_FIELDS):
        raise ValueError("unknown or missing payload keys")


def _as_str_tuple(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) for item in value
    ):
        raise ValueError(f"{name} is a list of strings")
    return tuple(value)


def _as_spans(value: Any) -> tuple[VerbatimSpan, ...]:
    if not isinstance(value, list):
        raise ValueError("verbatim_spans is a list")
    spans: list[VerbatimSpan] = []
    for entry in value:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"kind", "value"}
            or not isinstance(entry["kind"], str)
            or not isinstance(entry["value"], str)
        ):
            raise ValueError("verbatim span entries are {kind, value}")
        spans.append(VerbatimSpan(kind=entry["kind"], value=entry["value"]))
    return tuple(spans)


def _as_extra(value: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list):
        raise ValueError("extra_fields is a list of pairs")
    pairs: list[tuple[str, str]] = []
    for entry in value:
        if (
            not isinstance(entry, list)
            or len(entry) != 2
            or not all(isinstance(item, str) for item in entry)
        ):
            raise ValueError("extra_fields entries are [key, value] pairs")
        pairs.append((entry[0], entry[1]))
    return tuple(pairs)


def _payload_from_dict(data: dict[str, Any]) -> StructuredPayload:
    _expect_keys(data)
    revision = data["revision"]
    if isinstance(revision, bool) or not isinstance(revision, int):
        raise ValueError("revision is an int")
    for name in ("checkpoint_id", "branch", "goal"):
        if not isinstance(data[name], str):
            raise ValueError(f"{name} is a string")
    return StructuredPayload(
        checkpoint_id=data["checkpoint_id"],
        branch=data["branch"],
        revision=revision,
        goal=data["goal"],
        constraints=_as_str_tuple(data["constraints"], "constraints"),
        decisions=_as_str_tuple(data["decisions"], "decisions"),
        open_tasks=_as_str_tuple(data["open_tasks"], "open_tasks"),
        evidence_refs=_as_str_tuple(
            data["evidence_refs"], "evidence_refs"
        ),
        verbatim_spans=_as_spans(data["verbatim_spans"]),
        extra_fields=_as_extra(data["extra_fields"]),
    )


def decode_minified_json(text: str) -> StructuredPayload:
    """Strict inverse of :func:`encode_minified_json`; tampering raises."""
    if not text.startswith("{") or not text.endswith("}"):
        raise ValueError("non-canonical padding around JSON payload")
    if not _json_slice_clean(text):
        raise ValueError("raw line-spoof characters in JSON input")
    try:
        data = json.loads(text, object_pairs_hook=_duplicate_key_hook)
    except RecursionError:
        raise ValueError("JSON nesting too deep") from None
    if not isinstance(data, dict):
        raise ValueError("payload is a JSON object")
    payload = _payload_from_dict(data)
    if encode_minified_json(payload) != text:
        # minified_json is a closed machine format with exactly one
        # canonical rendering — anything else (separator whitespace,
        # unsorted keys, non-canonical escapes) is tampered input.
        raise ValueError("non-canonical JSON encoding")
    return payload


def _kv_scalar(value: str) -> str:
    if _BARE_TOKEN.fullmatch(value):
        return value
    return _json_str(value)


def _kv_scalar_decode(raw: str) -> str:
    if raw.startswith('"'):
        return _json_strict(raw)
    if not _BARE_TOKEN.fullmatch(raw):
        raise ValueError("malformed scalar value")
    return raw


def encode_typed_kv_s06(payload: StructuredPayload) -> str:
    """Compact ``key=value`` lines; span values ride raw in counted blocks."""
    lines = [_KV_HEADER]
    lines.append(f"checkpoint_id={_kv_scalar(payload.checkpoint_id)}")
    lines.append(f"branch={_kv_scalar(payload.branch)}")
    lines.append(f"revision={payload.revision}")
    lines.append(f"goal={_kv_scalar(payload.goal)}")
    for name in _TUPLE_FIELDS:
        lines.append(f"{name}={_json_list(getattr(payload, name))}")
    lines.append(f"verbatim_spans.count={len(payload.verbatim_spans)}")
    for index, span in enumerate(payload.verbatim_spans):
        lines.append(f"verbatim_spans.{index}.kind={_kv_scalar(span.kind)}")
        lines.append(f"verbatim_spans.{index}.chars={len(span.value)}")
        lines.append(span.value)
    lines.append(
        "extra_fields="
        + _escape_json_line(
            json.dumps(
                [list(pair) for pair in payload.extra_fields],
                ensure_ascii=False,
                separators=(",", ":"),
            )
        )
    )
    return "\n".join(lines)


def decode_typed_kv_s06(text: str) -> StructuredPayload:
    """Strict inverse of :func:`encode_typed_kv_s06`; tampering raises."""
    if text.endswith("\n"):
        raise ValueError("trailing newline is not canonical")
    cur = _CharCursor(text)
    if cur.read_line() != _KV_HEADER:
        raise ValueError("wrong typed_kv_s06 schema header")

    def expect(key: str) -> str:
        line = cur.read_line()
        prefix = f"{key}="
        if not line.startswith(prefix):
            raise ValueError(f"expected {key}= line, got {line[:40]!r}")
        return line[len(prefix) :]

    checkpoint_id = _kv_scalar_decode(expect("checkpoint_id"))
    branch = _kv_scalar_decode(expect("branch"))
    revision = _canonical_uint(expect("revision"))
    goal = _kv_scalar_decode(expect("goal"))

    tuples: dict[str, tuple[str, ...]] = {}
    for name in _TUPLE_FIELDS:
        tuples[name] = _as_str_tuple(_json_strict_value(expect(name)), name)

    count = _canonical_uint(expect("verbatim_spans.count"))
    spans: list[VerbatimSpan] = []
    for index in range(count):
        kind = _kv_scalar_decode(expect(f"verbatim_spans.{index}.kind"))
        chars = _canonical_uint(expect(f"verbatim_spans.{index}.chars"))
        value = cur.read_chars(chars)
        cur.expect_newline()
        spans.append(VerbatimSpan(kind=kind, value=value))

    extra = _as_extra(_json_strict_value(expect("extra_fields")))
    if not cur.finished:
        raise ValueError("trailing content after extra_fields")
    payload = StructuredPayload(
        checkpoint_id=checkpoint_id,
        branch=branch,
        revision=revision,
        goal=goal,
        constraints=tuples["constraints"],
        decisions=tuples["decisions"],
        open_tasks=tuples["open_tasks"],
        evidence_refs=tuples["evidence_refs"],
        verbatim_spans=tuple(spans),
        extra_fields=extra,
    )
    if encode_typed_kv_s06(payload) != text:
        raise ValueError("non-canonical typed_kv_s06 encoding")
    return payload


def _tg_bare_hostile(value: str) -> bool:
    """Characters that force JSON form in bare telegraphic positions:
    C0 controls (invisible or terminal-breaking), line-break-class
    characters, bidirectional-override and zero-width format characters."""
    return any(
        ord(ch) < 0x20 or _is_line_spoof_char(ch) for ch in value
    )


def _tg_goal(value: str) -> str:
    if (
        value
        and "\n" not in value
        and "\r" not in value
        and not value.startswith('"')
        and not _tg_bare_hostile(value)
    ):
        return value
    return _json_str(value)


def _tg_item(value: str) -> str:
    if (
        value
        and value == value.strip()
        and not any(ch in value for ch in '\n\r;"')
        and not _tg_bare_hostile(value)
    ):
        return value
    return _json_str(value)


def _tg_bare_clean(value: str) -> bool:
    """Whether a bare-decoded telegraphic item is canonical: the encoder
    JSON-escapes every line-breaking, invisible, or display-reordering
    character, so one appearing raw in a bare position is tampered input."""
    return not _tg_bare_hostile(value)


def _tg_key(value: str) -> str:
    if "=" not in value and _BARE_TOKEN.fullmatch(value):
        return value
    return _json_str(value)


def _raw_json_str(line: str, pos: int) -> tuple[str, int]:
    try:
        value, end = json.JSONDecoder().raw_decode(line, pos)
    except RecursionError:
        raise ValueError("JSON nesting too deep") from None
    if not isinstance(value, str):
        raise ValueError("expected JSON string")
    if not _json_slice_clean(line[pos:end]):
        raise ValueError("raw line-spoof characters in JSON string")
    return value, end


def _read_tg_scalar(line: str, pos: int) -> tuple[str, int]:
    if pos >= len(line):
        raise ValueError("truncated scalar")
    if line[pos] == '"':
        return _raw_json_str(line, pos)
    end = line.find(" ", pos)
    if end < 0:
        end = len(line)
    raw = line[pos:end]
    if not _BARE_TOKEN.fullmatch(raw):
        raise ValueError(f"malformed telegraphic scalar: {raw!r}")
    return raw, end


def _read_tg_key(line: str, pos: int) -> tuple[str, int]:
    if pos >= len(line):
        raise ValueError("truncated extra key")
    if line[pos] == '"':
        return _raw_json_str(line, pos)
    eq = line.find("=", pos)
    if eq < 0:
        raise ValueError("missing '=' in extra_fields entry")
    raw = line[pos:eq]
    if "=" in raw or not _BARE_TOKEN.fullmatch(raw):
        raise ValueError(f"malformed telegraphic key: {raw!r}")
    return raw, eq


def _decode_tg_items(rest: str) -> tuple[str, ...]:
    if not rest:
        raise ValueError("empty telegraphic tuple line")
    items: list[str] = []
    pos = 0
    n = len(rest)
    while True:
        if pos >= n:
            raise ValueError("trailing separator in telegraphic tuple line")
        if rest[pos] == '"':
            val, pos = _raw_json_str(rest, pos)
        else:
            semi = rest.find(";", pos)
            if semi < 0:
                val, pos = rest[pos:], n
            else:
                val, pos = rest[pos:semi], semi
            if (
                not val
                or val != val.strip()
                or any(ch in val for ch in '\n\r;"')
                or not _tg_bare_clean(val)
            ):
                raise ValueError(f"malformed telegraphic item: {val!r}")
        items.append(val)
        if pos == n:
            return tuple(items)
        if not rest.startswith("; ", pos):
            raise ValueError("expected '; ' separator in telegraphic tuple line")
        pos += 2


def _decode_tg_extra(rest: str) -> tuple[tuple[str, str], ...]:
    if not rest:
        raise ValueError("empty telegraphic extra_fields line")
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    pos = 0
    n = len(rest)
    while True:
        key, pos = _read_tg_key(rest, pos)
        if pos >= n or rest[pos] != "=":
            raise ValueError("expected '=' in telegraphic extra_fields entry")
        if key in seen:
            raise ValueError(f"duplicate extra_fields key: {key!r}")
        seen.add(key)
        val, pos = _read_tg_scalar(rest, pos + 1)
        pairs.append((key, val))
        if pos == n:
            return tuple(pairs)
        if rest[pos] != " " or pos + 1 >= n:
            raise ValueError("expected single space between extra_fields entries")
        pos += 1


def encode_telegraphic_en(payload: StructuredPayload) -> str:
    """Compact deterministic checkpoint encoding; empty sections omitted, spans raw."""
    lines = [
        f"{_TG_HEADER}{_kv_scalar(payload.checkpoint_id)} "
        f"{_kv_scalar(payload.branch)} {payload.revision}",
        f"G:{_tg_goal(payload.goal)}",
    ]
    for tag, field in _TG_TUPLE_TAGS:
        vals: tuple[str, ...] = getattr(payload, field)
        if vals:
            lines.append(f"{tag}:" + "; ".join(_tg_item(v) for v in vals))
    if payload.extra_fields:
        lines.append(
            "X:" + " ".join(f"{_tg_key(k)}={_kv_scalar(v)}" for k, v in payload.extra_fields)
        )
    for span in payload.verbatim_spans:
        lines.append(f"V:{_kv_scalar(span.kind)} {len(span.value)}\n{span.value}")
    return "\n".join(lines)


def decode_telegraphic_en(text: str) -> StructuredPayload:
    """Strict inverse of :func:`encode_telegraphic_en`; tampering raises."""
    cur = _CharCursor(text)
    head = cur.read_line()
    if not head.startswith(_TG_HEADER):
        raise ValueError("wrong telegraphic_en header")
    pos = len(_TG_HEADER)
    checkpoint_id, pos = _read_tg_scalar(head, pos)
    if pos >= len(head) or head[pos] != " ":
        raise ValueError("expected space after checkpoint_id")
    branch, pos = _read_tg_scalar(head, pos + 1)
    if pos >= len(head) or head[pos] != " ":
        raise ValueError("expected space after branch")
    revision = _canonical_uint(head[pos + 1 :])

    goal_line = cur.read_line()
    if not goal_line.startswith("G:"):
        raise ValueError("expected G: goal line")
    goal_raw = goal_line[2:]
    if not goal_raw:
        raise ValueError("empty goal line")
    if goal_raw.startswith('"'):
        goal = _json_strict(goal_raw)
    else:
        if not _tg_bare_clean(goal_raw):
            raise ValueError("non-canonical characters in bare goal")
        goal = goal_raw

    tuples: dict[str, tuple[str, ...]] = {name: () for name in _TUPLE_FIELDS}
    extra: tuple[tuple[str, str], ...] = ()
    spans: list[VerbatimSpan] = []
    stage = -1
    span_terminal = False
    while not cur.finished:
        line = cur.read_line()
        if len(line) < 2 or line[1] != ":":
            raise ValueError(f"malformed telegraphic section line: {line[:40]!r}")
        tag = line[0]
        rest = line[2:]
        if tag in _TG_TAG_INDEX:
            idx, field = _TG_TAG_INDEX[tag]
            if idx <= stage:
                raise ValueError(f"duplicate or out-of-order section {tag}:")
            stage = idx
            tuples[field] = _decode_tg_items(rest)
        elif tag == "X":
            if stage >= 4:
                raise ValueError("duplicate or out-of-order section X:")
            stage = 4
            extra = _decode_tg_extra(rest)
        elif tag == "V":
            stage = 5
            kind, sp_pos = _read_tg_scalar(rest, 0)
            if sp_pos >= len(rest) or rest[sp_pos] != " ":
                raise ValueError("expected space before verbatim span length")
            chars = _canonical_uint(rest[sp_pos + 1 :])
            value = cur.read_chars(chars)
            span_terminal = cur.finished
            if not span_terminal:
                cur.expect_newline()
                if cur.finished:
                    raise ValueError("trailing newline after verbatim span")
            spans.append(VerbatimSpan(kind=kind, value=value))
        else:
            raise ValueError(f"unknown telegraphic section tag: {tag!r}")
        if tag != "V":
            span_terminal = False

    if not span_terminal and text.endswith("\n"):
        raise ValueError("trailing newline is not canonical")

    payload = StructuredPayload(
        checkpoint_id=checkpoint_id,
        branch=branch,
        revision=revision,
        goal=goal,
        constraints=tuples["constraints"],
        decisions=tuples["decisions"],
        open_tasks=tuples["open_tasks"],
        evidence_refs=tuples["evidence_refs"],
        verbatim_spans=tuple(spans),
        extra_fields=extra,
    )
    if encode_telegraphic_en(payload) != text:
        raise ValueError("non-canonical telegraphic_en encoding")
    return payload


_BIDI_EMBED_OPEN = frozenset({0x202A, 0x202B, 0x202D, 0x202E})
_BIDI_ISOLATE_OPEN = frozenset({0x2066, 0x2067, 0x2068})
_BIDI_PDF = 0x202C
_BIDI_PDI = 0x2069
_PARAGRAPH_BREAKS = frozenset("\n\r\x85\u2028\u2029")
_EXTENDED_COLOR_CODES = frozenset({38, 48, 58})
_EXTENDED_COLOR_MODES = {2: 3, 5: 1}
_MAX_SGR_PARAM_DIGITS = 9


def _parse_sgr_uint(token: str, *, max_value: int | None = None) -> int | None:
    """Parse a bounded ASCII-decimal SGR parameter token.

    Returns ``None`` for empty or non-ASCII/non-digit tokens, digit runs
    longer than ``_MAX_SGR_PARAM_DIGITS`` (well below Python's default
    4300-digit int-string limit, so overlong input fails closed
    identically on every supported runtime) and values above
    ``max_value``.
    """
    if (
        not token
        or len(token) > _MAX_SGR_PARAM_DIGITS
        or not token.isascii()
        or not token.isdigit()
    ):
        return None
    try:
        value = int(token)
    except ValueError:
        return None
    if max_value is not None and value > max_value:
        return None
    return value


def _apply_sgr_params(params: str, active: bool) -> bool | None:
    """Apply one complete SGR parameter string to ``active``.

    Returns the resulting styling state, or ``None`` when the parameter
    grammar is unsupported so callers fail closed.  Empty and ``0``
    parameters reset styling; every other top-level code activates it.
    Extended-colour arguments (``38``/``48``/``58`` with ``5;n`` or
    ``2;r;g;b``) are consumed as part of their code so zero colour
    components never act as resets; colon subparameters form one
    non-reset parameter."""
    tokens = params.split(";")
    pos = 0
    while pos < len(tokens):
        token = tokens[pos]
        if ":" in token:
            parts = token.split(":")
            leading = _parse_sgr_uint(parts[0])
            if leading is None or leading == 0 or any(
                part and _parse_sgr_uint(part) is None
                for part in parts[1:]
            ):
                return None
            active = True
            pos += 1
            continue
        if token == "":
            active = False
            pos += 1
            continue
        value = _parse_sgr_uint(token)
        if value is None:
            return None
        if value == 0:
            active = False
            pos += 1
            continue
        if value in _EXTENDED_COLOR_CODES:
            pos += 1
            if pos >= len(tokens):
                return None
            mode = _parse_sgr_uint(tokens[pos])
            if mode is None:
                return None
            arg_count = _EXTENDED_COLOR_MODES.get(mode)
            if arg_count is None:
                return None
            pos += 1
            for _ in range(arg_count):
                if pos >= len(tokens):
                    return None
                if _parse_sgr_uint(tokens[pos], max_value=255) is None:
                    return None
                pos += 1
            active = True
            continue
        active = True
        pos += 1
    return active


def _is_span_flank_hostile(ch: str) -> bool:
    """Characters that can hide, join or reorder a span occurrence: C0
    controls (ESC included, but not the structural ``\\n`` line
    separator that legitimately bounds raw span blocks), DEL/C1, line
    breaks, format chars and the whole default-ignorable set — including
    ZWJ/ZWNJ, which content escaping keeps for emoji/Indic text but which
    never belong at a verified span boundary."""
    if ch == "\n":
        return False
    code = ord(ch)
    if code < 0x20 or 0x7F <= code <= 0x9F:
        return True
    if ch in _PARAGRAPH_BREAKS:
        return True
    return unicodedata.category(ch) == "Cf" or is_default_ignorable(ch)


def _span_prefix_context_hostile(text: str, end: int) -> bool:
    """Whether the prefix ``text[:end]`` leaves an active display state
    at ``end``: an unclosed bidi embedding/override/isolate within the
    current paragraph, active ANSI SGR styling, or an unterminated,
    non-SGR or malformed escape sequence.  This catches non-adjacent
    flanks such as RLO + "x" + value.  ANSI styling persists across
    newlines until an actual SGR reset; only bidi state is paragraph
    scoped."""
    bidi_stack: list[str] = []
    ansi_active = False
    pos = 0
    while pos < end:
        code = ord(text[pos])
        if code == 0x1B:
            if pos + 1 < end and text[pos + 1] == "[":
                scan = pos + 2
                while scan < end and 0x30 <= ord(text[scan]) <= 0x3F:
                    scan += 1
                param_end = scan
                while scan < end and 0x20 <= ord(text[scan]) <= 0x2F:
                    scan += 1
                if (
                    scan < end
                    and scan == param_end
                    and text[scan] == "m"
                ):
                    applied = _apply_sgr_params(
                        text[pos + 2 : scan], ansi_active)
                    if applied is None:
                        return True
                    ansi_active = applied
                    pos = scan + 1
                    continue
            return True
        if text[pos] in _PARAGRAPH_BREAKS:
            bidi_stack.clear()
        elif code in _BIDI_EMBED_OPEN:
            bidi_stack.append("e")
        elif code in _BIDI_ISOLATE_OPEN:
            bidi_stack.append("i")
        elif code == _BIDI_PDF:
            if bidi_stack and bidi_stack[-1] == "e":
                bidi_stack.pop()
        elif code == _BIDI_PDI:
            if bidi_stack and bidi_stack[-1] == "i":
                bidi_stack.pop()
        pos += 1
    return bool(bidi_stack) or ansi_active


def verify_verbatim_spans(
    rendered: str, spans: tuple[VerbatimSpan, ...]
) -> tuple[str, ...]:
    """Kinds of spans whose exact value is not verifiably present.

    Count-aware and non-overlapping: a payload pinning the same value
    twice needs two distinct occurrences; an empty span value is never
    verifiable (the empty string is trivially "present" everywhere, so
    accepting it would hollow the check); an occurrence flanked by C0/
    escape/format/default-ignorable characters — or sitting inside an
    active bidi or ANSI styling state — does not count: the value may
    render visually scrambled or hidden while matching byte-wise."""
    needed: dict[str, int] = {}
    kinds: dict[str, str] = {}
    empty_kinds: list[str] = []
    for span in spans:
        if not span.value:
            empty_kinds.append(span.kind)
            continue
        needed[span.value] = needed.get(span.value, 0) + 1
        kinds.setdefault(span.value, span.kind)
    missing: list[str] = list(empty_kinds)
    for value, count in needed.items():
        available = 0
        start = 0
        while available < count:
            idx = rendered.find(value, start)
            if idx < 0:
                break
            before = rendered[idx - 1] if idx > 0 else ""
            after_end = idx + len(value)
            after = rendered[after_end] if after_end < len(rendered) else ""
            if (
                (before and _is_span_flank_hostile(before))
                or (after and _is_span_flank_hostile(after))
                or _span_prefix_context_hostile(rendered, idx)
            ):
                # spoof-flanked occurrences do not count — advance one
                # char so an unflanked overlapping occurrence is still found
                start = idx + 1
                continue
            available += 1
            start = idx + len(value)
        if available < count:
            missing.append(kinds[value])
    return tuple(missing)


CODECS: dict[
    str,
    tuple[
        Callable[[StructuredPayload], str],
        Callable[[str], StructuredPayload],
    ],
] = {
    "canonical_en": (encode_canonical_en, decode_canonical_en),
    "minified_json": (encode_minified_json, decode_minified_json),
    "typed_kv_s06": (encode_typed_kv_s06, decode_typed_kv_s06),
    "telegraphic_en": (encode_telegraphic_en, decode_telegraphic_en),
}
