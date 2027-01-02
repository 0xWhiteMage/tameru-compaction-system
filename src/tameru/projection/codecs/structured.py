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
_SPAN_HEADER = re.compile(r"- kind=(\S+) chars=(\d+)")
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
    return json.dumps(value, ensure_ascii=False)


def _json_list(values: tuple[str, ...]) -> str:
    return json.dumps(list(values), ensure_ascii=False, separators=(",", ":"))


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
        f"- {json.dumps(list(pair), ensure_ascii=False)}"
        for pair in payload.extra_fields
    )
    return "\n".join(records)


def _json_strict(raw: str) -> str:
    value = json.loads(raw)
    if not isinstance(value, str):
        raise ValueError("expected a JSON string")
    return value


def decode_canonical_en(text: str) -> StructuredPayload:
    """Strict inverse of :func:`encode_canonical_en`; tampering raises."""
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
    revision_raw = labelled("revision: ")
    if not revision_raw.isdigit():
        raise ValueError("revision is a non-negative integer")
    revision = int(revision_raw)
    goal = _json_strict(labelled("goal: "))

    tuples: dict[str, tuple[str, ...]] = {}
    for name in _TUPLE_FIELDS:
        if cur.read_line() != f"{name}:":
            raise ValueError(f"expected {name} section")
        items: list[str] = []
        while cur.at_line_start("- "):
            value = json.loads(cur.read_line()[2:])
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
        kind, count = match.group(1), int(match.group(2))
        value = cur.read_chars(count)
        cur.expect_newline()
        spans.append(VerbatimSpan(kind=kind, value=value))

    if cur.read_line() != "extra_fields:":
        raise ValueError("expected extra_fields section")
    extra: list[tuple[str, str]] = []
    while cur.at_line_start("- "):
        value = json.loads(cur.read_line()[2:])
        if (
            not isinstance(value, list)
            or len(value) != 2
            or not all(isinstance(item, str) for item in value)
        ):
            raise ValueError("extra_fields entries are [key, value] pairs")
        extra.append((value[0], value[1]))

    if not cur.finished:
        raise ValueError("trailing content after extra_fields")
    return StructuredPayload(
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


def _duplicate_key_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def encode_minified_json(payload: StructuredPayload) -> str:
    """Sorted-key compact JSON; the decoder rejects duplicate keys."""
    return json.dumps(
        _payload_dict(payload),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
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
    data = json.loads(text, object_pairs_hook=_duplicate_key_hook)
    if not isinstance(data, dict):
        raise ValueError("payload is a JSON object")
    return _payload_from_dict(data)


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
        + json.dumps(
            [list(pair) for pair in payload.extra_fields],
            ensure_ascii=False,
            separators=(",", ":"),
        )
    )
    return "\n".join(lines)


def decode_typed_kv_s06(text: str) -> StructuredPayload:
    """Strict inverse of :func:`encode_typed_kv_s06`; tampering raises."""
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
    revision_raw = expect("revision")
    if not revision_raw.isdigit():
        raise ValueError("revision is a non-negative integer")
    revision = int(revision_raw)
    goal = _kv_scalar_decode(expect("goal"))

    tuples: dict[str, tuple[str, ...]] = {}
    for name in _TUPLE_FIELDS:
        tuples[name] = _as_str_tuple(json.loads(expect(name)), name)

    count_raw = expect("verbatim_spans.count")
    if not count_raw.isdigit():
        raise ValueError("verbatim_spans.count is a non-negative integer")
    spans: list[VerbatimSpan] = []
    for index in range(int(count_raw)):
        kind = _kv_scalar_decode(expect(f"verbatim_spans.{index}.kind"))
        chars_raw = expect(f"verbatim_spans.{index}.chars")
        if not chars_raw.isdigit():
            raise ValueError("span chars is a non-negative integer")
        value = cur.read_chars(int(chars_raw))
        cur.expect_newline()
        spans.append(VerbatimSpan(kind=kind, value=value))

    extra = _as_extra(json.loads(expect("extra_fields")))
    if not cur.finished:
        raise ValueError("trailing content after extra_fields")
    return StructuredPayload(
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


def _tg_goal(value: str) -> str:
    if value and "\n" not in value and "\r" not in value and not value.startswith('"'):
        return value
    return _json_str(value)


def _tg_item(value: str) -> str:
    if (
        value
        and value == value.strip()
        and not any(ch in value for ch in '\n\r;"')
    ):
        return value
    return _json_str(value)


def _tg_key(value: str) -> str:
    if "=" not in value and _BARE_TOKEN.fullmatch(value):
        return value
    return _json_str(value)


def _raw_json_str(line: str, pos: int) -> tuple[str, int]:
    value, end = json.JSONDecoder().raw_decode(line, pos)
    if not isinstance(value, str):
        raise ValueError("expected JSON string")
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
            if not val or val != val.strip() or any(ch in val for ch in '\n\r;"'):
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
    revision_raw = head[pos + 1 :]
    if not revision_raw.isdigit():
        raise ValueError("revision is a non-negative integer")
    revision = int(revision_raw)

    goal_line = cur.read_line()
    if not goal_line.startswith("G:"):
        raise ValueError("expected G: goal line")
    goal_raw = goal_line[2:]
    if not goal_raw:
        raise ValueError("empty goal line")
    goal = _json_strict(goal_raw) if goal_raw.startswith('"') else goal_raw

    tuples: dict[str, tuple[str, ...]] = {name: () for name in _TUPLE_FIELDS}
    extra: tuple[tuple[str, str], ...] = ()
    spans: list[VerbatimSpan] = []
    stage = -1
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
            chars_raw = rest[sp_pos + 1 :]
            if not chars_raw.isdigit():
                raise ValueError("span chars is a non-negative integer")
            value = cur.read_chars(int(chars_raw))
            if not cur.finished:
                cur.expect_newline()
                if cur.finished:
                    raise ValueError("trailing newline after verbatim span")
            spans.append(VerbatimSpan(kind=kind, value=value))
        else:
            raise ValueError(f"unknown telegraphic section tag: {tag!r}")

    return StructuredPayload(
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


# ---------------------------------------------------------------------------
# modal_telegraphic_en (wire header ``m1``) — atomic-line modal codec.
#
# One item per line, section tags ``C``/``D``/``T``/``E`` in canonical order,
# modal operators (``MUST``/``NOT``/``IF``/``AFTER``/``DONE``/``HYP``/
# ``INVALID``/``REF``) carried verbatim as content prefixes produced by the
# intent bridge — never parsed or reordered by the codec itself.  Born
# strict: line breaks (incl. U+2028/U+2029/NEL), C0/C1 controls, bidi
# controls and format characters (Cf, except ZWJ/ZWNJ) force JSON string
# form where they are emitted as ``\uXXXX`` escapes, so ``str.splitlines``
# and ``split("\n")`` always agree and no invisible spoofing rides bare
# text.  Decoding enforces the single canonical encoding of every string:
# a value that renders bare must be bare, a JSON string must match the
# exact canonical escape form, digits are ASCII with no leading zeros.
# ---------------------------------------------------------------------------

_MODAL_HEADER = "m1 "
_MODAL_LINE_TAGS = {"C": 0, "D": 1, "T": 2, "E": 3}
_MODAL_BIDI = frozenset(
    (0x061C, 0x200E, 0x200F)
    + tuple(range(0x202A, 0x202F))
    + tuple(range(0x2066, 0x206A))
)


def _modal_char_needs_escape(ch: str) -> bool:
    code = ord(ch)
    if code < 0x20 or 0x7F <= code <= 0x9F:
        return True
    if 0xD800 <= code <= 0xDFFF:  # lone surrogate: invalid UTF-8 if emitted raw
        return True
    if code in (0x2028, 0x2029) or code in _MODAL_BIDI:
        return True
    return unicodedata.category(ch) == "Cf" and code not in (0x200C, 0x200D)


def _modal_json_escape(value: str) -> str:
    """Canonical JSON string form with every structural char escaped —
    surrogate pairs for supplementary-plane characters, since JSON
    ``\\u`` escapes are exactly four hex digits."""
    out: list[str] = []
    for ch in json.dumps(value, ensure_ascii=False):
        if _modal_char_needs_escape(ch):
            # json.dumps with ensure_ascii=True emits correct \uXXXX
            # forms, including surrogate pairs above the BMP.
            out.append(json.dumps(ch, ensure_ascii=True)[1:-1])
        else:
            out.append(ch)
    return "".join(out)


def _modal_bare_ok(value: str) -> bool:
    return bool(
        value
        and value == value.strip()
        and not value.startswith('"')
        and not any(_modal_char_needs_escape(ch) for ch in value)
    )


def _modal_text(value: str) -> str:
    """Item/goal encoding: bare when safe, canonical JSON string otherwise."""
    if _modal_bare_ok(value):
        return value
    return _modal_json_escape(value)


def _modal_scalar(value: str) -> str:
    """Token encoding for header fields, extra keys/values and span kinds."""
    if _BARE_TOKEN.fullmatch(value):
        return value
    return _modal_json_escape(value)


def _modal_key(value: str) -> str:
    if "=" not in value and _BARE_TOKEN.fullmatch(value):
        return value
    return _modal_json_escape(value)


def _modal_uint(raw: str, what: str) -> int:
    if not re.fullmatch(r"[0-9]+", raw, re.ASCII) or raw != str(int(raw)):
        raise ValueError(f"{what} is a canonical ASCII non-negative integer")
    return int(raw)


def _decode_modal_value(rest: str) -> str:
    """Decode one end-of-line item/goal value, enforcing canonical form."""
    if not rest:
        raise ValueError("empty modal value")
    if rest.startswith('"'):
        value, end = json.JSONDecoder().raw_decode(rest, 0)
        if not isinstance(value, str):
            raise ValueError("expected JSON string")
        if end != len(rest):
            raise ValueError("trailing content after JSON string")
        if _modal_text(value) != rest[:end]:
            raise ValueError("non-canonical modal string encoding")
        return value
    if not _modal_bare_ok(rest):
        raise ValueError("malformed bare modal value")
    return rest


def _scan_modal_token(
    line: str, pos: int, prefer: Callable[[str], str]
) -> tuple[str, int]:
    """Read one space-delimited scalar enforcing its canonical encoding."""
    if pos >= len(line):
        raise ValueError("truncated modal scalar")
    if line[pos] == '"':
        value, end = json.JSONDecoder().raw_decode(line, pos)
        if not isinstance(value, str):
            raise ValueError("expected JSON string")
        if prefer(value) != line[pos:end]:
            raise ValueError("non-canonical modal scalar encoding")
        return value, end
    end = pos
    while end < len(line) and line[end] not in (" ", "="):
        end += 1
    raw = line[pos:end]
    if not _BARE_TOKEN.fullmatch(raw):
        raise ValueError(f"malformed modal scalar: {raw!r}")
    return raw, end


def _decode_modal_extra(rest: str) -> tuple[tuple[str, str], ...]:
    if not rest:
        raise ValueError("empty modal extra_fields line")
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    pos = 0
    n = len(rest)
    while True:
        key, pos = _scan_modal_token(rest, pos, _modal_key)
        if pos >= n or rest[pos] != "=":
            raise ValueError("expected '=' in modal extra_fields entry")
        if key in seen:
            raise ValueError(f"duplicate extra_fields key: {key!r}")
        seen.add(key)
        val, pos = _scan_modal_token(rest, pos + 1, _modal_scalar)
        pairs.append((key, val))
        if pos == n:
            return tuple(pairs)
        if rest[pos] != " " or pos + 1 >= n:
            raise ValueError("expected single space between extra_fields entries")
        pos += 1


def encode_modal_telegraphic_en(payload: StructuredPayload) -> str:
    """Atomic-line modal encoding; empty sections omitted, spans raw.

    Verbatim spans ride unescaped in counted trailing blocks — exact pins,
    filenames, hashes, units, quotations, error signatures and tool protocol
    bytes are never normalised, translated or re-tokenised.  Empty spans are
    not representable: they carry no information and weaken the registry's
    verbatim-span verification, so encoding declines by raising.
    """
    lines = [
        f"{_MODAL_HEADER}{_modal_scalar(payload.checkpoint_id)} "
        f"{_modal_scalar(payload.branch)} {payload.revision}",
        f"G:{_modal_text(payload.goal)}",
    ]
    for tag, field in _TG_TUPLE_TAGS:
        for item in getattr(payload, field):
            lines.append(f"{tag}:{_modal_text(item)}")
    if payload.extra_fields:
        lines.append(
            "X:" + " ".join(
                f"{_modal_key(k)}={_modal_scalar(v)}"
                for k, v in payload.extra_fields
            )
        )
    for span in payload.verbatim_spans:
        if not span.value:
            raise ValueError("empty verbatim spans are not representable")
        lines.append(f"V:{_modal_scalar(span.kind)} {len(span.value)}\n{span.value}")
    return "\n".join(lines)


def decode_modal_telegraphic_en(text: str) -> StructuredPayload:
    """Strict inverse of :func:`encode_modal_telegraphic_en`; tampering raises."""
    cur = _CharCursor(text)
    head = cur.read_line()
    if not head.startswith(_MODAL_HEADER):
        raise ValueError("wrong modal_telegraphic_en header")
    pos = len(_MODAL_HEADER)
    checkpoint_id, pos = _scan_modal_token(head, pos, _modal_scalar)
    if pos >= len(head) or head[pos] != " ":
        raise ValueError("expected space after checkpoint_id")
    branch, pos = _scan_modal_token(head, pos + 1, _modal_scalar)
    if pos >= len(head) or head[pos] != " ":
        raise ValueError("expected space after branch")
    revision = _modal_uint(head[pos + 1 :], "revision")

    goal_line = cur.read_line()
    if not goal_line.startswith("G:"):
        raise ValueError("expected G: goal line")
    goal = _decode_modal_value(goal_line[2:])

    tuples: dict[str, list[str]] = {field: [] for _, field in _TG_TUPLE_TAGS}
    extra: tuple[tuple[str, str], ...] = ()
    spans: list[VerbatimSpan] = []
    stage = -1
    span_terminal = False
    while not cur.finished:
        line = cur.read_line()
        if len(line) < 2 or line[1] != ":":
            raise ValueError(f"malformed modal line: {line[:40]!r}")
        tag = line[0]
        rest = line[2:]
        if tag in _MODAL_LINE_TAGS:
            idx = _MODAL_LINE_TAGS[tag]
            if idx < stage:
                raise ValueError(f"out-of-order modal section {tag}:")
            stage = idx
            field = dict(_TG_TUPLE_TAGS)[tag]
            tuples[field].append(_decode_modal_value(rest))
        elif tag == "X":
            if stage >= 4:
                raise ValueError("duplicate or out-of-order section X:")
            stage = 4
            extra = _decode_modal_extra(rest)
        elif tag == "V":
            stage = 5
            kind, sp_pos = _scan_modal_token(rest, 0, _modal_scalar)
            if sp_pos >= len(rest) or rest[sp_pos] != " ":
                raise ValueError("expected space before verbatim span length")
            chars = _modal_uint(rest[sp_pos + 1 :], "span chars")
            if chars == 0:
                raise ValueError("empty verbatim spans are not representable")
            value = cur.read_chars(chars)
            span_terminal = cur.finished
            if not span_terminal:
                cur.expect_newline()
                if cur.finished:
                    raise ValueError("trailing newline after verbatim span")
            spans.append(VerbatimSpan(kind=kind, value=value))
        else:
            raise ValueError(f"unknown modal section tag: {tag!r}")
        if tag != "V":
            span_terminal = False

    if not span_terminal and text.endswith("\n"):
        raise ValueError("trailing newline is not canonical")

    return StructuredPayload(
        checkpoint_id=checkpoint_id,
        branch=branch,
        revision=revision,
        goal=goal,
        constraints=tuple(tuples["constraints"]),
        decisions=tuple(tuples["decisions"]),
        open_tasks=tuple(tuples["open_tasks"]),
        evidence_refs=tuple(tuples["evidence_refs"]),
        verbatim_spans=tuple(spans),
        extra_fields=extra,
    )


def verify_verbatim_spans(
    rendered: str, spans: tuple[VerbatimSpan, ...]
) -> tuple[str, ...]:
    """Kinds of spans whose exact value is absent from ``rendered``."""
    return tuple(span.kind for span in spans if span.value not in rendered)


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
    "modal_telegraphic_en": (
        encode_modal_telegraphic_en,
        decode_modal_telegraphic_en,
    ),
}
